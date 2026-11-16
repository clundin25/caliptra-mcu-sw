// Licensed under the Apache-2.0 license

//! End-to-end hardware verification on VCK-190 FPGA for Caliptra 2.2 USB
//! ("Architecture B") using the standard Linux kernel USB stack:
//! `caliptra_fpga_hcd.ko` + Linux `usbcore` + `caliptra-mcu-usb-recovery`
//! (`libusb`).

#[cfg(test)]
mod test {
    use crate::test::TEST_LOCK;
    use caliptra_image_types::FwVerificationPqcKeyType;
    use caliptra_mcu_builder::FirmwareBinaries;
    use caliptra_mcu_hw_model::{new, new_unbooted, Fuses, InitParams, McuHwModel};
    use caliptra_mcu_romtime::McuBootMilestones;
    use caliptra_mcu_usb_recovery::{RecoveryImages, RecoveryOptions, RecoveryOutcome};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    const CALIPTRA_USB_VID: u16 = 0xffff;
    const CALIPTRA_USB_PID: u16 = 0xffff;

    /// `CPTRA_USB_POLL_INTERVAL_US` overrides the `RecoveryAgent` status poll
    /// interval (default 5 ms).
    fn poll_interval_from_env() -> Duration {
        std::env::var("CPTRA_USB_POLL_INTERVAL_US")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(Duration::from_micros)
            .unwrap_or(Duration::from_millis(5))
    }

    fn vendor_pk_hash_words(bytes: &[u8; 48]) -> [u32; 12] {
        let mut out = [0u32; 12];
        for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
            out[idx] = u32::from_be_bytes(chunk.try_into().unwrap());
        }
        out
    }

    fn log_lsusb_if_available() {
        for lsusb in [
            "lsusb",
            "/usr/bin/lsusb",
            "/run/current-system/sw/bin/lsusb",
        ] {
            if let Ok(out) = std::process::Command::new(lsusb).output() {
                if !out.stdout.is_empty() {
                    println!(
                        "[fpga-usb] lsusb:\n{}",
                        String::from_utf8_lossy(&out.stdout)
                    );
                    break;
                }
            }
        }
    }

    /// Verify High-Speed (480 Mb/s) USB 2.0 ULPI PHY initialization, Chirp
    /// handshake, Chapter 9 enumeration, and OCP Recovery interface discovery
    /// through Linux `usbcore` (`caliptra_fpga_hcd.ko`) and `libusb`.
    #[test]
    fn test_fpga_usb_arch_b_enumeration() {
        let lock = TEST_LOCK.lock().unwrap();
        let binaries = FirmwareBinaries::from_env().expect("CPTRA_FIRMWARE_BUNDLE must be set");
        assert!(
            binaries.has_test_feature_rom("test-lpcip-usb-enumeration"),
            "all-fw.zip missing prebuilt test-lpcip-usb-enumeration MCU ROM"
        );
        let mcu_rom = binaries.test_feature_rom("test-lpcip-usb-enumeration");
        let vpk = binaries
            .vendor_pk_hash()
            .expect("missing vendor_pk_hash in firmware bundle");

        let mut hw = new_unbooted(InitParams {
            fuses: Fuses {
                fuse_pqc_key_type: FwVerificationPqcKeyType::LMS as u32,
                vendor_pk_hash: vendor_pk_hash_words(&vpk),
                ..Default::default()
            },
            caliptra_rom: &binaries.caliptra_rom,
            mcu_rom: &mcu_rom,
            vendor_pk_hash: Some(vpk),
            vendor_pqc_type: Some(FwVerificationPqcKeyType::LMS),
            active_mode: true,
            enable_mcu_uart_log: true,
            check_booted_to_runtime: false,
            ..Default::default()
        })
        .expect("Failed to initialize ModelFpgaRealtime for USB enumeration");

        assert!(
            hw.has_fpga_usb_host(),
            "Expected Architecture B ULPI USB host at 0xA401_4000"
        );

        // Hold the subsystem in reset while loading `caliptra_fpga_hcd` so
        // `usbcore` completes root-hub reset and asserts steady VBUS before the
        // enumeration-only MCU ROM immediately enters `LpcipUsbDriver::initialize()`.
        hw.set_subsystem_reset(true);
        let usb_host = hw
            .enable_linux_usb_host()
            .expect("Failed to load caliptra_fpga_hcd.ko");
        println!(
            "[fpga-usb-enum] Loaded {} (host magic = 0x{:08x})",
            usb_host.module_path().display(),
            hw.fpga_usb_host_magic()
        );
        std::thread::sleep(Duration::from_millis(10));
        hw.set_subsystem_reset(false);

        let dev = hw
            .wait_for_usb_enumeration(CALIPTRA_USB_VID, CALIPTRA_USB_PID, Duration::from_secs(20))
            .expect("Linux usbcore failed to enumerate Caliptra 2.2 USB device");
        println!(
            "[fpga-usb-enum] Enumerated {} (bus={} dev={} speed={} Mb/s bcdDevice=0x{:04x} ifcs={} product={:?} desc_len={})",
            dev.sysfs_path.display(),
            dev.bus_num,
            dev.dev_num,
            dev.speed_mbps,
            dev.bcd_device,
            dev.num_interfaces,
            dev.product,
            dev.raw_descriptors.len()
        );
        log_lsusb_if_available();

        assert_eq!(
            dev.speed_mbps, 480,
            "Expected USB 2.0 High-Speed (480 Mb/s)"
        );
        assert_eq!(dev.vendor_id, CALIPTRA_USB_VID);
        assert_eq!(dev.product_id, CALIPTRA_USB_PID);
        assert_eq!(dev.bcd_device, 0x0100);
        assert_eq!(dev.num_interfaces, 1);
        assert_eq!(dev.product, "OCP Recovery");
        assert!(
            dev.raw_descriptors.len() >= 46,
            "Expected >= 46 bytes of cached Device + Configuration + OCP descriptors, got {}",
            dev.raw_descriptors.len()
        );

        // Also verify `LibusbTransport::open` validates the OCP Recovery
        // interface and functional descriptor via libusb.
        let transport = hw
            .open_usb_recovery_transport(CALIPTRA_USB_VID, CALIPTRA_USB_PID)
            .expect("Failed to claim OCP Recovery interface via libusb");
        transport
            .close()
            .expect("Failed to release OCP Recovery interface");

        assert_eq!(
            hw.mci_fw_fatal_error(),
            None,
            "MCU ROM reported fatal error during Linux USB enumeration"
        );

        lock.fetch_add(1, Ordering::Relaxed);
    }

    /// End-to-end 3-image signed OCP USB Recovery v1.1 boot where Linux
    /// `usbcore` (`caliptra_fpga_hcd.ko`) performs High-Speed enumeration and
    /// `caliptra-mcu-usb-recovery`'s `libusb` transport streams Caliptra
    /// FMC+Runtime, SoC Manifest, and MCU Runtime into execution.
    #[test]
    fn test_fpga_usb_arch_b_ocp_recovery_boot() {
        let lock = TEST_LOCK.lock().unwrap();
        let binaries = FirmwareBinaries::from_env().expect("CPTRA_FIRMWARE_BUNDLE must be set");
        assert!(
            binaries.has_test_feature_rom("test-lpcip-usb-ocp-recovery"),
            "all-fw.zip missing prebuilt test-lpcip-usb-ocp-recovery MCU ROM"
        );
        let mcu_rom = binaries.test_feature_rom("test-lpcip-usb-ocp-recovery");
        let vpk = binaries
            .vendor_pk_hash()
            .expect("missing vendor_pk_hash in firmware bundle");

        // Pass empty firmware slices + `flash_boot: false` so `ModelFpgaRealtime::boot()`
        // configures `mci_generic_input_wires` without starting I3C recovery,
        // letting Linux `usbcore` + `libusb` drive the entire USB recovery flow.
        let mut hw = new(InitParams {
            fuses: Fuses {
                fuse_pqc_key_type: FwVerificationPqcKeyType::LMS as u32,
                vendor_pk_hash: vendor_pk_hash_words(&vpk),
                ..Default::default()
            },
            caliptra_rom: &binaries.caliptra_rom,
            mcu_rom: &mcu_rom,
            caliptra_firmware: &[],
            soc_manifest: &[],
            mcu_firmware: &[],
            vendor_pk_hash: Some(vpk),
            vendor_pqc_type: Some(FwVerificationPqcKeyType::LMS),
            active_mode: true,
            enable_mcu_uart_log: true,
            flash_boot: false,
            check_booted_to_runtime: false,
            ..Default::default()
        })
        .expect("Failed to boot ModelFpgaRealtime into USB OCP recovery mode");

        let _usb_host = hw
            .enable_linux_usb_host()
            .expect("Failed to load caliptra_fpga_hcd.ko");

        let dev = hw
            .wait_for_usb_enumeration(CALIPTRA_USB_VID, CALIPTRA_USB_PID, Duration::from_secs(60))
            .expect("Linux usbcore failed to enumerate Caliptra USB recovery device");
        println!(
            "[fpga-usb-recovery] Linux enumerated {} at {} Mb/s (bus={} dev={})",
            dev.sysfs_path.display(),
            dev.speed_mbps,
            dev.bus_num,
            dev.dev_num
        );
        assert_eq!(
            dev.speed_mbps, 480,
            "Expected USB 2.0 High-Speed (480 Mb/s)"
        );
        log_lsusb_if_available();

        let images = RecoveryImages {
            caliptra_fmc_rt: &binaries.caliptra_fw,
            soc_manifest: &binaries.soc_manifest,
            mcu_runtime: &binaries.mcu_runtime,
        };
        let options = RecoveryOptions {
            cms: 0,
            transfer_timeout: Duration::from_secs(5),
            progress_timeout: Duration::from_secs(45),
            overall_timeout: Duration::from_secs(180),
            poll_interval: poll_interval_from_env(),
        };

        println!(
            "[fpga-usb-recovery] Streaming 3 signed images via Linux usbcore + libusb: caliptra_fw={}B, soc_manifest={}B, mcu_runtime={}B",
            images.caliptra_fmc_rt.len(),
            images.soc_manifest.len(),
            images.mcu_runtime.len()
        );
        let start = Instant::now();
        let (discovery, outcome) = hw
            .boot_usb_recovery(CALIPTRA_USB_VID, CALIPTRA_USB_PID, &images, options)
            .expect("OCP USB Recovery v1.1 over Linux usbcore + libusb failed");
        let elapsed = start.elapsed();
        println!(
            "[fpga-usb-recovery] Discovery={discovery:?}, outcome={outcome:?} in {elapsed:.2?}"
        );
        assert_eq!(outcome, RecoveryOutcome::Confirmed);

        let boot_deadline = Instant::now() + Duration::from_secs(20);
        hw.step_until(|m| {
            m.mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE)
                || Instant::now() >= boot_deadline
        });
        assert_eq!(
            hw.mci_fw_fatal_error(),
            None,
            "MCU reported fatal error after Linux USB recovery"
        );
        assert!(
            hw.mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE),
            "Expected FIRMWARE_BOOT_FLOW_COMPLETE after Linux USB OCP Recovery; milestones=0x{:04x}",
            u16::from(hw.mci_boot_milestones())
        );
        println!(
            "[fpga-usb-recovery] SUCCESS! Caliptra FMC+RT + SoC Manifest + MCU Runtime booted end-to-end over Linux usbcore + libusb!"
        );

        lock.fetch_add(1, Ordering::Relaxed);
    }
}
