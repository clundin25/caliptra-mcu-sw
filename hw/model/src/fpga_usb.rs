// Licensed under the Apache-2.0 license

//! Linux kernel USB host controller (`caliptra_fpga_hcd`) lifecycle and
//! `libusb` recovery integration for [`crate::ModelFpgaRealtime`].
//!
//! On Caliptra 2.2 ("Architecture B") FPGA bitstreams, the wrapper exposes an
//! in-fabric 60 MHz ULPI USB 2.0 High-Speed host controller at `0xA401_4000`
//! (`S_AXI_WRAPPER + 0x4000`). Rather than driving USB packets from userspace
//! over `/dev/uio0`, the standard `caliptra_fpga_hcd.ko` Linux kernel module
//! (packaged at `/home/runner/caliptra_fpga_hcd.ko` in the `caliptra-sw` FPGA
//! SD image) registers a USB 2.0 High-Speed root hub under Linux `usbcore` so
//! enumeration and `libusb` (`caliptra-mcu-usb-recovery`) use the stock OS USB
//! stack.
//!
//! Because `caliptra_fpga_hcd` polls `0xA401_4008` every 100 ms from a kernel
//! workqueue, [`unload_hcd_if_loaded`] MUST run before any `Control::AxiReset`
//! or FPGA bitstream reload to prevent AXI bus collisions during hardware reset.

use anyhow::{bail, ensure, Context, Result};
use caliptra_mcu_ocp::protocol::RecoveryCommand;
use caliptra_mcu_usb_recovery::libusb::{DeviceSelector, LibusbTransport};
use caliptra_mcu_usb_recovery::{
    Discovery, RecoveryAgent, RecoveryImages, RecoveryOptions, RecoveryOutcome, RecoveryTransport,
    CONTROL_MAX_BYTES,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::{McuHwModel, ModelFpgaRealtime};

/// Byte offset of `caliptra_fpga_ulpi_host` within `S_AXI_WRAPPER` (`0xA401_0000`).
pub const ULPI_HOST_OFFSET: usize = 0x4000;

/// Expected value of `CFHCD_MAGIC` (`0xA401_4000`, `"USBH"`).
pub const ULPI_HOST_MAGIC: u32 = 0x5553_4248;

/// Kernel module name in `/sys/module/` and `rmmod`.
pub const FPGA_HCD_MODULE: &str = "caliptra_fpga_hcd";

/// Returns `true` if `caliptra_fpga_hcd` is currently loaded in the Linux kernel.
pub fn is_hcd_loaded() -> bool {
    Path::new(&format!("/sys/module/{FPGA_HCD_MODULE}")).exists()
}

fn find_sbin_tool(name: &str) -> PathBuf {
    for prefix in [
        "/sbin",
        "/usr/sbin",
        "/bin",
        "/usr/bin",
        "/run/current-system/sw/bin",
    ] {
        let candidate = Path::new(prefix).join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

fn run_kmod_command(tool: &str, arg: &std::ffi::OsStr) -> Result<()> {
    let bin = find_sbin_tool(tool);
    let is_root = unsafe { libc::geteuid() == 0 };
    let status = if is_root {
        Command::new(&bin)
            .arg(arg)
            .status()
            .with_context(|| format!("failed to spawn {}", bin.display()))?
    } else {
        Command::new("sudo")
            .arg(&bin)
            .arg(arg)
            .status()
            .with_context(|| format!("failed to spawn sudo {}", bin.display()))?
    };
    ensure!(
        status.success(),
        "{} {} exited with {}",
        bin.display(),
        arg.to_string_lossy(),
        status
    );
    Ok(())
}

/// Unload `caliptra_fpga_hcd` if it is currently loaded.
///
/// Called automatically by [`ModelFpgaRealtime`] before `Control::AxiReset`,
/// `warm_reset`, and `Drop` so background root-hub polling never touches AXI
/// while the FPGA wrapper or subsystem is in hardware reset.
pub fn unload_hcd_if_loaded() -> Result<()> {
    if !is_hcd_loaded() {
        return Ok(());
    }
    run_kmod_command("rmmod", std::ffi::OsStr::new(FPGA_HCD_MODULE))?;
    // Allow any final kernel MMIO read to retire before asserting AXI reset.
    std::thread::sleep(Duration::from_micros(10));
    Ok(())
}

/// Locate `caliptra_fpga_hcd.ko` on the FPGA target filesystem.
pub fn find_hcd_ko() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(path) = std::env::var("CPTRA_FPGA_HCD_KO") {
        candidates.push(PathBuf::from(path));
    }
    candidates.push(PathBuf::from(format!("/home/runner/{FPGA_HCD_MODULE}.ko")));
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(Path::new(&home).join(format!("{FPGA_HCD_MODULE}.ko")));
    }
    for dir in ["./", "../", "/root/"] {
        candidates.push(PathBuf::from(format!("{dir}{FPGA_HCD_MODULE}.ko")));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// RAII handle that keeps `caliptra_fpga_hcd.ko` loaded for the lifetime of a
/// USB session and automatically unloads it on drop.
pub struct FpgaLinuxUsbHost {
    ko_path: PathBuf,
}

impl FpgaLinuxUsbHost {
    pub(crate) fn load_fresh() -> Result<Self> {
        unload_hcd_if_loaded()?;
        let ko_path = find_hcd_ko().context(
            "caliptra_fpga_hcd.ko not found (expected at /home/runner/caliptra_fpga_hcd.ko \
             from the caliptra-sw FPGA image, or set CPTRA_FPGA_HCD_KO)",
        )?;
        run_kmod_command("insmod", ko_path.as_os_str())?;
        ensure!(
            is_hcd_loaded(),
            "{FPGA_HCD_MODULE} did not remain loaded after insmod {}",
            ko_path.display()
        );
        Ok(Self { ko_path })
    }

    /// Path of the `.ko` file that was loaded.
    pub fn module_path(&self) -> &Path {
        &self.ko_path
    }
}

impl Drop for FpgaLinuxUsbHost {
    fn drop(&mut self) {
        let _ = unload_hcd_if_loaded();
    }
}

/// Metadata reported by Linux `usbcore` in `/sys/bus/usb/devices/` once a
/// Caliptra USB device has been enumerated and configured (`bConfigurationValue == 1`).
#[derive(Clone, Debug)]
pub struct EnumeratedLinuxUsbDevice {
    pub sysfs_path: PathBuf,
    pub bus_num: u8,
    pub dev_num: u8,
    pub speed_mbps: u32,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_device: u16,
    pub num_interfaces: u8,
    pub manufacturer: String,
    pub product: String,
    pub raw_descriptors: Vec<u8>,
}

fn recent_dmesg_tail(lines: usize) -> String {
    Command::new("dmesg")
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .rev()
                .take(lines)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// [`RecoveryTransport`] adapter around [`LibusbTransport`] that steps
/// [`ModelFpgaRealtime`] around transfers and waits so MCU/Caliptra UART logs
/// and cycle counters stay live during USB recovery.
pub struct FpgaLibusbRecoveryTransport<'a> {
    hw: &'a mut ModelFpgaRealtime,
    inner: LibusbTransport,
}

impl FpgaLibusbRecoveryTransport<'_> {
    /// Release the claimed OCP USB interface cleanly.
    pub fn close(self) -> Result<()> {
        self.inner.close()
    }
}

impl RecoveryTransport for FpgaLibusbRecoveryTransport<'_> {
    fn read(
        &mut self,
        command: RecoveryCommand,
        response: &mut [u8; CONTROL_MAX_BYTES],
        timeout: Duration,
    ) -> Result<usize> {
        self.hw.step();
        self.inner.read(command, response, timeout)
    }

    fn write(&mut self, command: RecoveryCommand, data: &[u8], timeout: Duration) -> Result<()> {
        self.hw.step();
        self.inner.write(command, data, timeout)
    }

    fn wait(&mut self, duration: Duration) -> Result<()> {
        let start = Instant::now();
        while start.elapsed() < duration {
            self.hw.step();
            std::thread::sleep(Duration::from_millis(1).min(duration));
        }
        Ok(())
    }
}

impl ModelFpgaRealtime {
    /// Read the 32-bit magic register at `S_AXI_WRAPPER + 0x4000` (`0xA401_4000`).
    pub fn fpga_usb_host_magic(&self) -> u32 {
        unsafe {
            self.base
                .wrapper
                .ptr
                .add(ULPI_HOST_OFFSET / core::mem::size_of::<u32>())
                .read_volatile()
        }
    }

    /// Returns `true` if the programmed FPGA bitstream includes the
    /// `caliptra_fpga_ulpi_host` USB 2.0 High-Speed host engine (`0xA401_4000`).
    pub fn has_fpga_usb_host(&self) -> bool {
        self.fpga_usb_host_magic() == ULPI_HOST_MAGIC
    }

    /// Load `caliptra_fpga_hcd.ko` so Linux `usbcore` manages VBUS, High-Speed
    /// bus reset/chirp, `Auto-SOF`, and USB Chapter 9 enumeration.
    ///
    /// Call this *before* or shortly after releasing the MCU into USB
    /// initialization; the returned [`FpgaLinuxUsbHost`] guard automatically
    /// unloads the kernel module when dropped.
    pub fn enable_linux_usb_host(&self) -> Result<FpgaLinuxUsbHost> {
        let magic = self.fpga_usb_host_magic();
        ensure!(
            magic == ULPI_HOST_MAGIC,
            "FPGA bitstream does not expose caliptra_fpga_ulpi_host at 0xA401_4000 \
             (expected magic 0x{ULPI_HOST_MAGIC:08x}, read 0x{magic:08x})"
        );
        FpgaLinuxUsbHost::load_fresh()
    }

    /// Step the hardware model until Linux `usbcore` has enumerated and
    /// configured (`bConfigurationValue == 1`) the target USB `vendor_id:product_id`.
    pub fn wait_for_usb_enumeration(
        &mut self,
        vendor_id: u16,
        product_id: u16,
        timeout: Duration,
    ) -> Result<EnumeratedLinuxUsbDevice> {
        let expected_vid = format!("{vendor_id:04x}");
        let expected_pid = format!("{product_id:04x}");
        let deadline = Instant::now() + timeout;

        loop {
            for entry in std::fs::read_dir("/sys/bus/usb/devices")
                .into_iter()
                .flatten()
            {
                let Ok(entry) = entry else { continue };
                let dir = entry.path();
                let rd = |name: &str| {
                    std::fs::read_to_string(dir.join(name))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default()
                };
                if rd("idVendor").eq_ignore_ascii_case(&expected_vid)
                    && rd("idProduct").eq_ignore_ascii_case(&expected_pid)
                    && rd("bConfigurationValue") == "1"
                {
                    let bus_num = rd("busnum").parse::<u8>().unwrap_or(0);
                    let dev_num = rd("devnum").parse::<u8>().unwrap_or(0);
                    let speed_mbps = rd("speed").parse::<u32>().unwrap_or(0);
                    let bcd_device = u16::from_str_radix(&rd("bcdDevice"), 16).unwrap_or(0);
                    let num_interfaces = rd("bNumInterfaces").parse::<u8>().unwrap_or(0);
                    let manufacturer = rd("manufacturer");
                    let product = rd("product");
                    let raw_descriptors =
                        std::fs::read(dir.join("descriptors")).unwrap_or_default();
                    return Ok(EnumeratedLinuxUsbDevice {
                        sysfs_path: dir,
                        bus_num,
                        dev_num,
                        speed_mbps,
                        vendor_id,
                        product_id,
                        bcd_device,
                        num_interfaces,
                        manufacturer,
                        product,
                        raw_descriptors,
                    });
                }
            }

            if Instant::now() >= deadline {
                bail!(
                    "Linux usbcore did not enumerate+configure {vendor_id:04x}:{product_id:04x} \
                     within {timeout:?}; recent dmesg:\n{}",
                    recent_dmesg_tail(40)
                );
            }

            for _ in 0..50 {
                self.step();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Open a `libusb`-backed [`RecoveryTransport`] for an enumerated Caliptra
    /// USB device (`vendor_id:product_id`), stepping `self` around each transfer.
    pub fn open_usb_recovery_transport(
        &mut self,
        vendor_id: u16,
        product_id: u16,
    ) -> Result<FpgaLibusbRecoveryTransport<'_>> {
        let inner = LibusbTransport::open(DeviceSelector {
            vendor_id,
            product_id,
            bus: None,
            address: None,
        })?;
        Ok(FpgaLibusbRecoveryTransport { hw: self, inner })
    }

    /// Probe and stream a complete 3-image OCP USB Recovery v1.1 boot over
    /// Linux `usbcore` + `libusb`, releasing the USB interface upon completion.
    pub fn boot_usb_recovery(
        &mut self,
        vendor_id: u16,
        product_id: u16,
        images: &RecoveryImages<'_>,
        options: RecoveryOptions,
    ) -> Result<(Discovery, RecoveryOutcome)> {
        let transport = self.open_usb_recovery_transport(vendor_id, product_id)?;
        let mut agent = RecoveryAgent::new(transport, options)?;
        let discovery = agent.probe()?;
        let outcome = agent.run(images);
        let close_res = agent.into_transport().close();
        let outcome = outcome?;
        close_res?;
        Ok((discovery, outcome))
    }
}
