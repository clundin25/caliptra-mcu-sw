// Licensed under the Apache-2.0 license

//! Proof of concept: OCP LOCK key release into plain SRAM with the MCU
//! firmware acting as a mock Encryption Engine (EE). Targets Caliptra SS 2.1.
//!
//! The SS RTL is unmodified. MCU ROM points `SS_KEY_RELEASE_BASE_ADDR` at the
//! MCI **MCU mailbox 1 SRAM** (`MCI + 0x80_0000`). Caliptra then drives the EE
//! register window at that address exactly as it would a real EE SFR block:
//!
//! ```text
//!   +0x00  MEK   (64 B, DMA from KV23 for LOAD_MEK, AHB FIFO for LOAD_KAT_MEK)
//!   +0x40  METD  (20 B)
//!   +0x60  AUX   (32 B)
//!   +0x80  CTRL  bit0=EXE bit1=DONE bits5:2=CMD bits19:16=ERR bit31=RDY
//! ```
//!
//! Why the mailbox SRAM: on 2.1, `mcu_mbox.sv` lets the lock holder, the root
//! user (MCU) *and* the configured target user access `MBOX_SRAM` while the
//! lock is held. The MCU takes the lock as root, programs Caliptra's DMA AXI
//! user as the mailbox target and leaves the lock held for the session, so:
//!   * Caliptra's DMA passes the MCI filter (target user),
//!   * the MCU can read/write the window (root / lock holder),
//!   * every other AXI master is rejected by MCI, and
//!   * releasing the mailbox (`EXECUTE` 1->0) makes MCI zeroize the SRAM.
//! No RTL change and no special-casing in Caliptra core firmware is needed.
//!
//! Because the window is plain SRAM, the MCU has to emulate the two hardware
//! behaviours Caliptra relies on:
//!   * CTRL.RDY must read as 1 when Caliptra runs `check_ready()`.
//!   * CTRL.DONE must be set after Caliptra writes CTRL.EXE, within the
//!     command's `cmd_timeout`.
//!
//! Two MCU-side strategies are implemented, selected by `RDY_SPIN_REASSERT`:
//!
//! * `true`  ("option 1", unmodified Caliptra driver): Caliptra's
//!   `clear_ctrl()` writes `0x0000_0002` (clobbering RDY) and immediately
//!   samples RDY once, so the MCU blindly re-asserts RDY with back-to-back
//!   byte stores while the command is in flight and retries on
//!   `OCP_LOCK_ENGINE_NOT_READY`. Measured on FPGA: ~40 % of attempts still
//!   lose the race (a single MCU AXI access costs ~75 cycles).
//! * `false` ("option 2", patched Caliptra driver: `check_ready()` polls RDY
//!   for up to `cmd_timeout` instead of sampling it once): the MCU polls CTRL
//!   lazily (every `LAZY_POLL_CYCLES`); when it sees Caliptra's DONE
//!   acknowledge (`0x0000_0002`, RDY cleared) it re-arms RDY, and it answers
//!   EXE with DONE. Caliptra only reads CTRL while waiting for RDY, so the
//!   full-word re-arm cannot race its EXE write. No retries are expected.

use crate::MCU_MEMORY_MAP;
use caliptra_api::calc_checksum;
use caliptra_api::mailbox::{
    CommandId, MailboxReqHeader, OcpLockGenerateMekReq, OcpLockGenerateMekResp,
    OcpLockInitializeMekSecretReq, OcpLockLoadKatMekReq, OcpLockLoadMekReq, WrappedKey,
    OCP_LOCK_ENCRYPTION_ENGINE_AUX_SIZE, OCP_LOCK_ENCRYPTION_ENGINE_MAX_MEK_SIZE,
    OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE,
};
use caliptra_api::CaliptraApiError;
use caliptra_mcu_registers_generated::mci;
use caliptra_mcu_romtime::{println, CaliptraSoC, StaticRef};
use tock_registers::interfaces::{Readable, Writeable};
use zerocopy::{FromBytes, IntoBytes};

/// Offset of the MCU mailbox 1 SRAM inside the MCI address space.
const MCI_MCU_MBOX1_SRAM_OFFSET: u32 = 0x0080_0000;
/// Caliptra soc_ifc `SS_CALIPTRA_DMA_AXI_USER` strap register (latched copy
/// of the AXI user Caliptra's DMA engine puts on the fabric).
const SOC_IFC_SS_CALIPTRA_DMA_AXI_USER_OFFSET: u32 = 0x534;
/// `MBOX1_VALID_AXI_USER` slot used for Caliptra's DMA user (ROM configures
/// and locks slots 0 and 1 on the FPGA).
const MBOX1_CALIPTRA_VALID_USER_SLOT: usize = 2;

const MEK_OFFSET: usize = 0x00;
const METD_OFFSET: usize = 0x40;
const AUX_OFFSET: usize = 0x60;
const CTRL_OFFSET: usize = 0x80;
/// Number of 32-bit words covered by the EE register window (0x00..=0x80).
const EE_WINDOW_WORDS: usize = CTRL_OFFSET / 4 + 1;

const MEK_WORDS: usize = OCP_LOCK_ENCRYPTION_ENGINE_MAX_MEK_SIZE / 4;
const METD_WORDS: usize = OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE / 4;
const AUX_WORDS: usize = OCP_LOCK_ENCRYPTION_ENGINE_AUX_SIZE / 4;

const CTRL_EXE: u32 = 1 << 0;
const CTRL_DONE: u32 = 1 << 1;
const CTRL_CMD_SHIFT: u32 = 2;
const CTRL_CMD_MASK: u32 = 0xF;
const CTRL_RDY: u32 = 1 << 31;

const EE_CMD_LOAD_MEK: u32 = 1;
const EE_CMD_LOAD_KAT_MEK: u32 = 4;

/// Upper bound on spin iterations per command before giving up.
const SPIN_LIMIT: u32 = 50_000_000;
/// How often (in spin iterations) to sample CTRL for an EXE request.
const CTRL_SAMPLE_INTERVAL_MASK: u32 = 0x7;
/// How often (in spin iterations) to poll the (slower) mailbox status.
const MBOX_POLL_INTERVAL_MASK: u32 = 0x3F;
/// Select the MCU-side RDY strategy (see module docs).
const RDY_SPIN_REASSERT: bool = false;
/// Option-2 mode: MCU cycles between CTRL samples, to prove the handshake
/// tolerates an ordinary (timer-driven) poller rather than a tight spin.
const LAZY_POLL_CYCLES: u32 = 20_000;
/// After the MCU-driven self-test passes, stay resident as the EE so the host
/// can issue its own OCP LOCK commands to Caliptra and check the released MEK
/// against a value it derived independently (known-answer test).
const SERVE_AFTER_SELF_TEST: bool = true;

/// KAT MEK fixed by the OCP L.O.C.K. specification (see
/// `caliptra-sw/runtime/src/ocp_lock/load_kat_mek.rs`).
const KAT_MEK: [u32; MEK_WORDS] = [
    0x0000_0000,
    0x0000_0000,
    0x0000_0000,
    0x0000_0000,
    0x1111_1111,
    0x1111_1111,
    0x1111_1111,
    0x1111_1111,
    0x2222_2222,
    0x2222_2222,
    0x2222_2222,
    0x2222_2222,
    0x3333_3333,
    0x3333_3333,
    0x3333_3333,
    0x3333_3333,
];

const TEST_METADATA: [u8; OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE] = [
    0x4d, 0x45, 0x54, 0x44, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14,
];
const TEST_AUX: [u8; OCP_LOCK_ENCRYPTION_ENGINE_AUX_SIZE] = [
    0x41, 0x55, 0x58, 0x5f, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0,
    0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0,
];
const TEST_SEK: [u8; 32] = [0xAB; 32];
const TEST_DPK: [u8; 32] = [0xCD; 32];
/// Generous EE command timeout (milliseconds) handed to Caliptra.
const CMD_TIMEOUT_MS: u32 = 5_000;

/// What the mock EE observed when Caliptra set CTRL.EXE.
#[derive(Clone, Copy)]
struct EeCapture {
    cmd: u32,
    mek: [u32; MEK_WORDS],
    metd: [u32; METD_WORDS],
    aux: [u32; AUX_WORDS],
}

#[derive(Default)]
struct EeStats {
    /// CTRL samples in which RDY was observed clear (Caliptra's `clear_ctrl()`
    /// or EXE write landed since our last blind re-assert).
    ready_rearms: u32,
    /// Times we serviced an EXE request.
    executes: u32,
    /// Spin iterations spent while the mailbox command was in flight.
    spins: u32,
}

struct MockEe {
    base: *mut u32,
    mci: StaticRef<mci::regs::Mci>,
}

impl MockEe {
    fn new() -> Self {
        let base = (MCU_MEMORY_MAP.mci_offset + MCI_MCU_MBOX1_SRAM_OFFSET) as *mut u32;
        // Safety: MCI register block at its platform base address.
        let mci = unsafe { StaticRef::new(MCU_MEMORY_MAP.mci_offset as *const mci::regs::Mci) };
        Self { base, mci }
    }

    #[inline(always)]
    fn word(&self, byte_offset: usize) -> *mut u32 {
        // Safety: byte_offset is always within the EE window, which lies
        // inside the MCU mailbox 1 SRAM.
        unsafe { self.base.add(byte_offset / 4) }
    }

    #[inline(always)]
    fn read_ctrl(&self) -> u32 {
        unsafe { self.word(CTRL_OFFSET).read_volatile() }
    }

    #[inline(always)]
    fn write_ctrl(&self, val: u32) {
        unsafe { self.word(CTRL_OFFSET).write_volatile(val) }
    }

    /// Take MBOX1 as root/lock holder and admit Caliptra's DMA user as the
    /// mailbox target, so both parties (and nobody else) can access the SRAM.
    fn claim_mailbox(&self) -> Result<(), &'static str> {
        let mcu_user = self.mci.mci_reg_mcu_lsu_axi_user.get();
        let caliptra_dma_user = unsafe {
            ((MCU_MEMORY_MAP.soc_offset + SOC_IFC_SS_CALIPTRA_DMA_AXI_USER_OFFSET) as *const u32)
                .read_volatile()
        };
        println!(
            "[mock-ee] MCU LSU AXI user {:#x}, Caliptra DMA AXI user {:#x}",
            mcu_user, caliptra_dma_user
        );
        if caliptra_dma_user == mcu_user {
            println!("[mock-ee] WARNING: Caliptra DMA and MCU share an AXI user; MCI target filtering is not exercised");
        }

        // Reading MBOX_LOCK acquires it when free (returns the previous value).
        // A lock that reads as set with MBOX_USER == 0 is a release in
        // progress (MCI is still zeroizing the SRAM); wait for it to clear.
        let start = mcycle();
        let was_locked = loop {
            let was_locked = self
                .mci
                .mcu_mbox1_csr_mbox_lock
                .is_set(mci::bits::MboxLock::Lock);
            let owner = self.mci.mcu_mbox1_csr_mbox_user.get();
            if !was_locked || owner == mcu_user {
                break was_locked;
            }
            if owner != 0 {
                println!("[mock-ee] MBOX1 already locked by AXI user {:#x}", owner);
                return Err("MBOX1 held by another AXI user");
            }
            if mcycle().wrapping_sub(start) > 50_000_000 {
                return Err("MBOX1 release did not complete");
            }
        };
        let owner = self.mci.mcu_mbox1_csr_mbox_user.get();
        println!(
            "[mock-ee] MBOX1 lock {} (MBOX_USER={:#x})",
            if was_locked {
                "already held by MCU"
            } else {
                "acquired"
            },
            owner
        );

        // Caliptra's DMA user must be in the mailbox's valid-user list for MCI
        // to accept its requests at all. ROM configures/locks slots 0 and 1.
        let slot = MBOX1_CALIPTRA_VALID_USER_SLOT;
        let valid = &self.mci.mci_reg_mbox1_valid_axi_user[slot];
        let lock = &self.mci.mci_reg_mbox1_axi_user_lock[slot];
        if valid.get() != caliptra_dma_user {
            if lock.is_set(mci::bits::MboxxAxiUserLock::Lock) {
                println!(
                    "[mock-ee] MBOX1_VALID_AXI_USER[{}]={:#x} is locked",
                    slot,
                    valid.get()
                );
                return Err("cannot admit Caliptra DMA user to MBOX1");
            }
            valid.set(caliptra_dma_user);
            lock.write(mci::bits::MboxxAxiUserLock::Lock::SET);
        }
        if valid.get() != caliptra_dma_user {
            return Err("MBOX1_VALID_AXI_USER write did not stick");
        }

        // Root programs the target: from now on Caliptra DMA passes the SRAM
        // filter (`valid_requester_target_req`) for as long as we hold the lock.
        self.mci
            .mcu_mbox1_csr_mbox_target_user
            .set(caliptra_dma_user);
        self.mci
            .mcu_mbox1_csr_mbox_target_user_valid
            .write(mci::bits::MboxTargetUserValid::Valid::SET);
        if self.mci.mcu_mbox1_csr_mbox_target_user.get() != caliptra_dma_user
            || !self
                .mci
                .mcu_mbox1_csr_mbox_target_user_valid
                .is_set(mci::bits::MboxTargetUserValid::Valid)
        {
            return Err("MBOX1 target user programming failed (not root?)");
        }
        println!(
            "[mock-ee] MBOX1 target user = {:#x} (valid), EE window at {:#010x}",
            caliptra_dma_user, self.base as u32
        );
        Ok(())
    }

    /// Release MBOX1: MCI zeroizes `MBOX_SRAM[0..DLEN)` and then drops the
    /// lock. Returns once the SRAM has been wiped and verified.
    fn release_mailbox(&self) -> Result<(), &'static str> {
        // Leave a recognisable pattern so the wipe is observable.
        for i in 0..EE_WINDOW_WORDS {
            unsafe { self.base.add(i).write_volatile(0xDEAD_0000 | i as u32) };
        }
        self.mci
            .mcu_mbox1_csr_mbox_dlen
            .set((EE_WINDOW_WORDS * 4) as u32);
        // EXECUTE written to 0 by the requester = release (+ HW zeroization).
        self.mci
            .mcu_mbox1_csr_mbox_execute
            .write(mci::bits::MboxExecute::Execute::CLEAR);
        // The target configuration is cleared immediately on release ...
        if self
            .mci
            .mcu_mbox1_csr_mbox_target_user_valid
            .is_set(mci::bits::MboxTargetUserValid::Valid)
        {
            return Err("MBOX1 release did not clear the target user");
        }
        // ... and the lock only once zeroization completed. Wait for it, then
        // re-take the (now free) lock to inspect the SRAM.
        let start = mcycle();
        loop {
            if !self
                .mci
                .mcu_mbox1_csr_mbox_lock
                .is_set(mci::bits::MboxLock::Lock)
            {
                break; // lock was free: this read re-acquired it
            }
            if mcycle().wrapping_sub(start) > 50_000_000 {
                return Err("MBOX1 lock not released after zeroization");
            }
        }
        for i in 0..EE_WINDOW_WORDS {
            let w = unsafe { self.base.add(i).read_volatile() };
            if w != 0 {
                println!("[mock-ee] MBOX1 word {} = {:#010x} after release", i, w);
                return Err("MBOX1 SRAM not zeroized by MCI on release");
            }
        }
        println!("[mock-ee] MBOX1 released: MCI zeroized the EE window");
        // Hand the mailbox back: set a tiny DLEN so the second wipe is cheap.
        self.mci.mcu_mbox1_csr_mbox_dlen.set(4);
        self.mci
            .mcu_mbox1_csr_mbox_execute
            .write(mci::bits::MboxExecute::Execute::CLEAR);
        Ok(())
    }

    /// Verify the SRAM window is reachable for MCU data accesses, then zero it
    /// and pre-arm RDY.
    fn init(&self) -> Result<(), &'static str> {
        self.claim_mailbox()?;
        for i in 0..EE_WINDOW_WORDS {
            let pattern = 0xA5A5_0000u32.wrapping_add(i as u32);
            unsafe { self.base.add(i).write_volatile(pattern) };
            let readback = unsafe { self.base.add(i).read_volatile() };
            if readback != pattern {
                println!(
                    "[mock-ee] SRAM self-test FAILED at word {}: wrote {:#010x} read {:#010x}",
                    i, pattern, readback
                );
                return Err("MBOX1 SRAM not accessible from MCU");
            }
        }
        for i in 0..EE_WINDOW_WORDS {
            unsafe { self.base.add(i).write_volatile(0) };
        }
        self.write_ctrl(CTRL_RDY);

        // Latency diagnostic (MCU cycles) for one CTRL word read.
        let t0 = mcycle();
        let v = self.read_ctrl();
        let t1 = mcycle();
        println!(
            "[mock-ee] latency: CTRL read={} cycles, CTRL={:#010x}",
            t1 - t0,
            v
        );
        Ok(())
    }

    /// Re-assert CTRL.RDY without touching the low bytes (option-1 mode only).
    ///
    /// NOTE: MCI mailbox SRAM does not support byte-strobed writes
    /// (`ERR_MCU_MBOX_NO_STRB_TO_SRAM`), so in the MBOX1 configuration this
    /// has to be a full-word write and can race Caliptra's EXE write. It is
    /// kept only for the `RDY_SPIN_REASSERT = true` experiment.
    #[inline(always)]
    fn reassert_rdy(&self) {
        self.write_ctrl(CTRL_RDY);
    }

    /// One pass of EE emulation. Returns a capture if an EXE request was serviced.
    #[inline(always)]
    fn service(&self, stats: &mut EeStats) -> Option<EeCapture> {
        let ctrl = self.read_ctrl();
        if ctrl & (CTRL_RDY | CTRL_EXE) == 0 {
            // Caliptra's clear_ctrl() (DONE acknowledge, 0x0000_0002) wiped
            // RDY and no new command has been issued: re-arm. Caliptra only
            // *reads* CTRL between its clear and its next EXE write (the
            // patched check_ready() polls for RDY), so this full-word write
            // cannot clobber an EXE request.
            self.write_ctrl(CTRL_RDY);
            stats.ready_rearms += 1;
            return None;
        }
        if ctrl & (CTRL_EXE | CTRL_DONE) != CTRL_EXE {
            return None;
        }

        let mut capture = EeCapture {
            cmd: (ctrl >> CTRL_CMD_SHIFT) & CTRL_CMD_MASK,
            mek: [0; MEK_WORDS],
            metd: [0; METD_WORDS],
            aux: [0; AUX_WORDS],
        };
        for (i, w) in capture.mek.iter_mut().enumerate() {
            *w = unsafe { self.word(MEK_OFFSET + i * 4).read_volatile() };
        }
        for (i, w) in capture.metd.iter_mut().enumerate() {
            *w = unsafe { self.word(METD_OFFSET + i * 4).read_volatile() };
        }
        for (i, w) in capture.aux.iter_mut().enumerate() {
            *w = unsafe { self.word(AUX_OFFSET + i * 4).read_volatile() };
        }
        // A real EE consumes the MEK into its key slot; here we just make sure
        // the plaintext does not linger in SRAM.
        for i in 0..MEK_WORDS {
            unsafe { self.word(MEK_OFFSET + i * 4).write_volatile(0) };
        }
        // Signal completion (no error code) and keep RDY asserted.
        self.write_ctrl(CTRL_RDY | CTRL_DONE);
        stats.executes += 1;
        Some(capture)
    }
}

fn fill_req_checksum(cmd: u32, req: &mut [u8]) {
    let hdr = core::mem::size_of::<MailboxReqHeader>();
    let chksum = calc_checksum(cmd, &req[hdr..]);
    req[..hdr].copy_from_slice(&chksum.to_ne_bytes());
}

#[inline(always)]
fn mcycle() -> u32 {
    let v: u32;
    unsafe { core::arch::asm!("csrr {}, mcycle", out(reg) v) };
    v
}

/// Caliptra error returned when `check_ready()` lost the race against our RDY
/// re-arm. It is raised before Caliptra touches METD/AUX/KV, so the command
/// can simply be re-issued.
const CALIPTRA_OCP_LOCK_ENGINE_NOT_READY: u32 = 0x000b_0061;
/// How many times a command is re-issued after losing the RDY race.
const NOT_READY_RETRIES: u32 = 3;

/// Run a Caliptra mailbox command that is expected to touch the EE window,
/// emulating the EE for the whole time the command is in flight.
fn run_ee_cmd(
    soc: &mut CaliptraSoC,
    ee: &MockEe,
    cmd: CommandId,
    req: &mut [u8],
    resp: &mut [u8],
) -> Result<(usize, Option<EeCapture>, EeStats), CaliptraApiError> {
    let cmd: u32 = cmd.into();
    fill_req_checksum(cmd, req);
    let mut attempt = 0;
    loop {
        match run_ee_cmd_once(soc, ee, cmd, req, resp) {
            Err(CaliptraApiError::MailboxCmdFailed(CALIPTRA_OCP_LOCK_ENGINE_NOT_READY))
                if RDY_SPIN_REASSERT && attempt < NOT_READY_RETRIES =>
            {
                attempt += 1;
                println!(
                    "[mock-ee] cmd {:#010x}: lost RDY race (ENGINE_NOT_READY), retry {}",
                    cmd, attempt
                );
                ee.write_ctrl(CTRL_RDY);
            }
            other => return other,
        }
    }
}

#[inline(always)]
fn delay_cycles(cycles: u32) {
    let start = mcycle();
    while mcycle().wrapping_sub(start) < cycles {
        core::hint::spin_loop();
    }
}

fn run_ee_cmd_once(
    soc: &mut CaliptraSoC,
    ee: &MockEe,
    cmd: u32,
    req: &[u8],
    resp: &mut [u8],
) -> Result<(usize, Option<EeCapture>, EeStats), CaliptraApiError> {
    // No UART output between kicking off the command and entering the spin
    // loop: Caliptra's clear_ctrl()/check_ready() pair runs within the first
    // few hundred cycles of command processing.
    println!("[mock-ee] mailbox cmd {:#010x}: start + emulate EE", cmd);
    soc.start_mailbox_req_bytes(cmd, req)?;

    let mut stats = EeStats::default();
    let mut capture = None;
    loop {
        if RDY_SPIN_REASSERT {
            // Option 1: keep RDY asserted with cheap posted byte stores; only
            // sample CTRL (a blocking AXI read) every few iterations.
            ee.reassert_rdy();
            stats.spins = stats.spins.wrapping_add(1);
            if stats.spins & CTRL_SAMPLE_INTERVAL_MASK != 0 {
                continue;
            }
        } else {
            // Option 2: ordinary lazy polling, RDY is left alone.
            delay_cycles(LAZY_POLL_CYCLES);
            stats.spins = stats.spins.wrapping_add(1);
        }
        if let Some(c) = ee.service(&mut stats) {
            capture = Some(c);
        }
        if RDY_SPIN_REASSERT && stats.spins & MBOX_POLL_INTERVAL_MASK != 0 {
            continue;
        }
        if !soc.is_mailbox_busy() {
            break;
        }
        if stats.spins > SPIN_LIMIT {
            soc.abort_request();
            return Err(CaliptraApiError::MailboxTimeout);
        }
    }
    // Caliptra's trailing `clear_ctrl()` may have landed after our last
    // service pass; leave the engine armed for the next command.
    ee.service(&mut stats);
    ee.write_ctrl(CTRL_RDY);

    let len = soc.finish_mailbox_resp_bytes(resp)?;
    Ok((len, capture, stats))
}

/// Run a Caliptra mailbox command that does not involve the EE.
fn run_plain_cmd(
    soc: &mut CaliptraSoC,
    cmd: CommandId,
    req: &mut [u8],
    resp: &mut [u8],
) -> Result<usize, CaliptraApiError> {
    soc.exec_mailbox_req(cmd.into(), req, resp)
}

fn print_words(label: &str, words: &[u32]) {
    caliptra_mcu_romtime::print!("[mock-ee] {}:", label);
    for w in words {
        caliptra_mcu_romtime::print!(" {:08x}", w);
    }
    println!();
}

fn bytes_to_words<const N: usize>(bytes: &[u8]) -> [u32; N] {
    let mut out = [0u32; N];
    for (i, w) in out.iter_mut().enumerate() {
        let mut b = [0u8; 4];
        b.copy_from_slice(&bytes[i * 4..i * 4 + 4]);
        // Caliptra packs METD/AUX with `u32::from_le_bytes` before the DMA.
        *w = u32::from_le_bytes(b);
    }
    out
}

fn check_capture(
    label: &str,
    capture: Option<EeCapture>,
    stats: &EeStats,
    expected_cmd: u32,
    expected_mek: Option<&[u32; MEK_WORDS]>,
) -> Result<EeCapture, &'static str> {
    println!(
        "[mock-ee] {}: spins={} ready_rearms={} executes={}",
        label, stats.spins, stats.ready_rearms, stats.executes
    );
    let Some(c) = capture else {
        return Err("EE never saw an EXE request");
    };
    print_words("MEK ", &c.mek);
    print_words("METD", &c.metd);
    print_words("AUX ", &c.aux);
    if c.cmd != expected_cmd {
        println!(
            "[mock-ee] unexpected EE command {} (want {})",
            c.cmd, expected_cmd
        );
        return Err("unexpected EE command code");
    }
    if c.metd != bytes_to_words::<METD_WORDS>(&TEST_METADATA) {
        return Err("METD mismatch");
    }
    if c.aux != bytes_to_words::<AUX_WORDS>(&TEST_AUX) {
        return Err("AUX mismatch");
    }
    match expected_mek {
        Some(exp) if &c.mek != exp => return Err("MEK mismatch"),
        None if c.mek.iter().all(|w| *w == 0) => return Err("released MEK is all zeros"),
        _ => {}
    }
    Ok(c)
}

fn init_mek_secret(soc: &mut CaliptraSoC) -> Result<(), CaliptraApiError> {
    let mut req = OcpLockInitializeMekSecretReq {
        hdr: MailboxReqHeader { chksum: 0 },
        reserved: 0,
        sek: TEST_SEK,
        dpk: TEST_DPK,
    };
    let mut resp = [0u8; 16];
    run_plain_cmd(
        soc,
        CommandId::OCP_LOCK_INITIALIZE_MEK_SECRET,
        req.as_mut_bytes(),
        &mut resp,
    )
    .map(|_| ())
}

fn generate_mek(soc: &mut CaliptraSoC) -> Result<WrappedKey, CaliptraApiError> {
    let mut req = OcpLockGenerateMekReq::default();
    let mut resp = [0u8; core::mem::size_of::<OcpLockGenerateMekResp>()];
    let len = run_plain_cmd(
        soc,
        CommandId::OCP_LOCK_GENERATE_MEK,
        req.as_mut_bytes(),
        &mut resp,
    )?;
    if len != resp.len() {
        println!("[mock-ee] GENERATE_MEK short response: {} bytes", len);
        return Err(CaliptraApiError::MailboxRespTypeTooSmall);
    }
    let parsed = OcpLockGenerateMekResp::read_from_bytes(&resp)
        .map_err(|_| CaliptraApiError::MailboxRespTypeTooSmall)?;
    Ok(parsed.wrapped_mek)
}

fn load_kat_mek(
    soc: &mut CaliptraSoC,
    ee: &MockEe,
    label: &str,
) -> Result<EeCapture, &'static str> {
    let mut req = OcpLockLoadKatMekReq {
        hdr: MailboxReqHeader { chksum: 0 },
        reserved: 0,
        metadata: TEST_METADATA,
        aux_metadata: TEST_AUX,
        cmd_timeout: CMD_TIMEOUT_MS,
    };
    let mut resp = [0u8; 16];
    let (_, capture, stats) = run_ee_cmd(
        soc,
        ee,
        CommandId::OCP_LOCK_LOAD_KAT_MEK,
        req.as_mut_bytes(),
        &mut resp,
    )
    .map_err(|e| {
        println!("[mock-ee] {} failed: {:x?}", label, e);
        "LOAD_KAT_MEK mailbox command failed"
    })?;
    check_capture(label, capture, &stats, EE_CMD_LOAD_KAT_MEK, Some(&KAT_MEK))
}

fn load_mek(
    soc: &mut CaliptraSoC,
    ee: &MockEe,
    wrapped_mek: &WrappedKey,
    label: &str,
) -> Result<EeCapture, &'static str> {
    let mut req = OcpLockLoadMekReq {
        hdr: MailboxReqHeader { chksum: 0 },
        reserved: 0,
        metadata: TEST_METADATA,
        aux_metadata: TEST_AUX,
        wrapped_mek: wrapped_mek.clone(),
        cmd_timeout: CMD_TIMEOUT_MS,
    };
    let mut resp = [0u8; 16];
    let (_, capture, stats) = run_ee_cmd(
        soc,
        ee,
        CommandId::OCP_LOCK_LOAD_MEK,
        req.as_mut_bytes(),
        &mut resp,
    )
    .map_err(|e| {
        println!("[mock-ee] {} failed: {:x?}", label, e);
        "LOAD_MEK mailbox command failed"
    })?;
    check_capture(label, capture, &stats, EE_CMD_LOAD_MEK, None)
}

fn run() -> Result<(), &'static str> {
    // The MCI watchdog is normally disarmed right before entering the kernel
    // loop; this test runs before that point and spins for a while, so disarm
    // it here to avoid a WDT NMI mid-test.
    let mci: caliptra_mcu_romtime::StaticRef<caliptra_mcu_registers_generated::mci::regs::Mci> = unsafe {
        caliptra_mcu_romtime::StaticRef::new(
            MCU_MEMORY_MAP.mci_offset as *const caliptra_mcu_registers_generated::mci::regs::Mci,
        )
    };
    caliptra_mcu_romtime::Mci::new(mci).disable_wdt();

    let ee = MockEe::new();
    println!(
        "[mock-ee] EE window at {:#010x} (MCI MCU mailbox 1 SRAM)",
        ee.base as u32
    );
    ee.init()?;
    println!("[mock-ee] SRAM self-test OK, RDY pre-armed");

    let mut soc = CaliptraSoC::new(
        Some(MCU_MEMORY_MAP.soc_offset),
        Some(MCU_MEMORY_MAP.soc_offset),
        Some(MCU_MEMORY_MAP.mbox_offset),
    );

    // Phase A: LOAD_KAT_MEK. Exercises clear_ctrl/check_ready, METD/AUX/MEK
    // writes (AHB FIFO DMA route), EXE/DONE handshake, against a known MEK.
    load_kat_mek(&mut soc, &ee, "LOAD_KAT_MEK")?;
    println!("[mock-ee] LOAD_KAT_MEK OK");

    // Phase B: real key release. INITIALIZE_MEK_SECRET + GENERATE_MEK produce a
    // wrapped MEK; INITIALIZE_MEK_SECRET + LOAD_MEK unwrap it into KV23 and
    // DMA it (KEYVAULT route) into the SRAM EE window.
    init_mek_secret(&mut soc).map_err(|e| {
        println!("[mock-ee] INITIALIZE_MEK_SECRET failed: {:x?}", e);
        "INITIALIZE_MEK_SECRET failed"
    })?;
    let wrapped_mek = generate_mek(&mut soc).map_err(|e| {
        println!("[mock-ee] GENERATE_MEK failed: {:x?}", e);
        "GENERATE_MEK failed"
    })?;
    println!("[mock-ee] GENERATE_MEK OK");

    init_mek_secret(&mut soc).map_err(|e| {
        println!("[mock-ee] INITIALIZE_MEK_SECRET (2) failed: {:x?}", e);
        "INITIALIZE_MEK_SECRET (2) failed"
    })?;
    let first = load_mek(&mut soc, &ee, &wrapped_mek, "LOAD_MEK #1")?;
    println!("[mock-ee] LOAD_MEK #1 OK");

    // Same wrapped MEK must unwrap to the same plaintext MEK.
    init_mek_secret(&mut soc).map_err(|e| {
        println!("[mock-ee] INITIALIZE_MEK_SECRET (3) failed: {:x?}", e);
        "INITIALIZE_MEK_SECRET (3) failed"
    })?;
    let second = load_mek(&mut soc, &ee, &wrapped_mek, "LOAD_MEK #2")?;
    if first.mek != second.mek {
        return Err("LOAD_MEK #1 and #2 released different MEKs");
    }
    println!("[mock-ee] LOAD_MEK #2 OK (matches #1)");

    // Note: with the option-2 driver every command exercises the
    // `check_ready()` poll: Caliptra's clear_ctrl() leaves CTRL = 0x2 and the
    // MCU only re-arms RDY on its next lazy sample (up to LAZY_POLL_CYCLES
    // later), which the single-sample check would have failed.

    // The window must not retain plaintext MEK after the mock EE consumed it.
    for i in 0..MEK_WORDS {
        let w = unsafe { ee.word(MEK_OFFSET + i * 4).read_volatile() };
        if w != 0 {
            return Err("MEK region not zeroized after release");
        }
    }

    // Hand MBOX1 back; MCI wipes the window as part of the release.
    ee.release_mailbox()?;
    Ok(())
}

/// After the self-test, keep acting as the encryption engine for commands
/// issued by *other* mailbox requesters (e.g. the host test driving
/// Caliptra's mailbox directly). Every serviced EXE request is reported on
/// one line so the host can check the released MEK against an expected value:
/// `[mock-ee] SERVED cmd=<n> mek=<128 hex chars, SRAM byte order>`.
fn serve_forever() -> ! {
    let ee = MockEe::new();
    if let Err(msg) = ee.init() {
        println!("[mock-ee] EE service mode setup FAILED: {}", msg);
        crate::io::exit_fpga(1);
    }
    println!(
        "[mock-ee] EE service mode (poll every {} cycles)",
        LAZY_POLL_CYCLES
    );
    let mut stats = EeStats::default();
    loop {
        delay_cycles(LAZY_POLL_CYCLES);
        if let Some(c) = ee.service(&mut stats) {
            caliptra_mcu_romtime::print!("[mock-ee] SERVED cmd={} mek=", c.cmd);
            for w in c.mek.iter() {
                for b in w.to_le_bytes() {
                    caliptra_mcu_romtime::print!("{:02x}", b);
                }
            }
            println!();
            print_words("METD", &c.metd);
            print_words("AUX ", &c.aux);
        }
    }
}

/// Entry point used by `board.rs`. Returns the FPGA exit code.
pub(crate) fn run_test_ocp_lock_sram_ee() -> Option<u32> {
    match run() {
        Ok(()) => {
            println!("[mock-ee] OCP LOCK SRAM key release PoC: PASS");
            if SERVE_AFTER_SELF_TEST {
                serve_forever();
            }
            Some(0)
        }
        Err(msg) => {
            println!("[mock-ee] OCP LOCK SRAM key release PoC: FAIL: {}", msg);
            Some(1)
        }
    }
}
