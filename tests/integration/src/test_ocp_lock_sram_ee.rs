// Licensed under the Apache-2.0 license

//! Proof of concept: OCP LOCK MEK release into MCI MBOX1 SRAM with the MCU
//! runtime acting as a mock encryption engine (Caliptra SS 2.1).
//!
//! Part 1 (MCU-driven self-test, see
//! `platforms/fpga/runtime/src/tests/ocp_lock_sram_ee_test.rs`): the MCU
//! issues LOAD_KAT_MEK / GENERATE_MEK / LOAD_MEK itself and checks the KAT
//! value, METD/AUX, determinism and MCI's zeroize-on-release.
//!
//! Part 2 (host-driven known-answer test, this file): the MCU stays resident
//! as the EE, the host derives the expected OCP LOCK key ladder from the known
//! DOE inputs and HEK seed, wraps a fresh MEK, drives INITIALIZE_MEK_SECRET +
//! LOAD_MEK straight into Caliptra's mailbox, and compares the MEK the MCU
//! captured from SRAM against the one it generated.

#[cfg(feature = "fpga_realtime")]
#[cfg(test)]
pub mod test {
    use crate::test::{start_runtime_hw_model, TestParams, TEST_LOCK};
    use caliptra_api::mailbox::{
        MailboxReq, MailboxReqHeader, OcpLockInitializeMekSecretReq, OcpLockLoadMekReq,
        OCP_LOCK_ENCRYPTION_ENGINE_AUX_SIZE, OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE,
    };
    use caliptra_api::SocManager;
    use caliptra_mcu_hw_model::McuHwModel;
    use caliptra_test::derive::{DoeInput, DoeOutput, OcpLockKeyLadderBuilder};
    use std::sync::atomic::Ordering;

    /// AXI user given to Caliptra's DMA engine for this test, so that MCI's
    /// per-user mailbox filtering (Caliptra admitted as MBOX1 *target*, not as
    /// the MCU/root user) is actually exercised.
    const CALIPTRA_DMA_AXI_USER: u32 = 0x3;
    /// OTP HEK slot programmed for the test.
    const HEK_SLOT: usize = 0;
    /// Same SEK/DPK on both sides of the known-answer test.
    const TEST_SEK: [u8; 32] = [0x5e; 32];
    const TEST_DPK: [u8; 32] = [0xd9; 32];
    const PASS_MARKER: &str = "OCP LOCK SRAM key release PoC: PASS";
    const FAIL_MARKER: &str = "OCP LOCK SRAM key release PoC: FAIL";
    const SERVICE_MARKER: &str = "[mock-ee] EE service mode";
    const SERVED_PREFIX: &str = "[mock-ee] SERVED cmd=1 mek=";

    /// HEK seed as `setup_otp_hek` programs it, in the word order MCU ROM
    /// writes it to Caliptra's `fuse_hek_seed` (`u32::from_le_bytes`).
    fn hek_seed_words(slot: usize) -> [u32; 8] {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (slot as u8 + 1) ^ (i as u8);
        }
        let mut words = [0u32; 8];
        for (w, chunk) in words.iter_mut().zip(seed.chunks_exact(4)) {
            *w = u32::from_le_bytes(chunk.try_into().unwrap());
        }
        words
    }

    fn mailbox_req(hw: &mut impl McuHwModel, mut req: MailboxReq) -> Vec<u8> {
        req.populate_chksum().unwrap();
        let cmd = u32::from(req.cmd_code());
        crate::runtime::core_request(hw, req.cmd_code(), req.as_bytes().unwrap())
            .unwrap_or_else(|e| panic!("Caliptra command {cmd:#010x} failed: {e:?}"))
    }

    /// Wait until the MCU printed `marker`; fail fast on the FAIL marker.
    fn wait_for_marker(hw: &mut impl McuHwModel, marker: &str) {
        hw.step_until(|m| {
            let out = m.output().peek();
            assert!(!out.contains(FAIL_MARKER), "MCU self-test failed:\n{out}");
            out.contains(marker)
        });
    }

    #[test]
    pub fn test_ocp_lock_sram_ee_poc_fpga() {
        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, Ordering::Relaxed);

        // HEK slot 0 programmed (needed for INITIALIZE_MEK_SECRET / LOAD_MEK),
        // remaining slots sanitized.
        let mut otp = vec![0u8; 4096];
        crate::test_hek::test::setup_otp_hek(&mut otp, HEK_SLOT, false, false);
        for slot in 1..8 {
            crate::test_hek::test::setup_otp_hek(&mut otp, slot, true, false);
        }

        let mut hw = start_runtime_hw_model(TestParams {
            otp_memory: Some(otp),
            ocp_lock_en: true,
            // Deterministic UDS / field entropy so the key ladder can be
            // reproduced on the host.
            use_strap_secrets: true,
            caliptra_dma_axi_user: Some(CALIPTRA_DMA_AXI_USER),
            feature: Some("test-ocp-lock-sram-ee"),
            rom_feature: Some("test-ocp-lock-sram-ee"),
            ..Default::default()
        });

        // Part 1: MCU-driven self-test, then the MCU parks as the EE.
        wait_for_marker(&mut hw, PASS_MARKER);
        wait_for_marker(&mut hw, SERVICE_MARKER);
        hw.output().take(usize::MAX);

        // Part 2: host-derived known answer.
        //
        // With debug unlocked (the FPGA's default Unprovisioned lifecycle
        // state) the RTL feeds the DOE the debug-mode obf key / UDS / field
        // entropy (all ones, `caliptra_top.sv: cptra_in_debug_scan_mode`) and
        // the key vault starts out as 0xAAAA_AAAA; the HEK seed is *not*
        // overridden by hardware, it is whatever MCU ROM wrote to
        // `fuse_hek_seed` from the OTP slot. (This differs from the
        // sw-emulator, which also forces the HEK seed to all ones.)
        let debug_locked = hw
            .caliptra_soc_manager()
            .soc_ifc()
            .cptra_security_state()
            .read()
            .debug_locked();
        println!("Caliptra debug locked: {debug_locked}");
        let base = if debug_locked {
            DoeInput::default()
        } else {
            DoeInput::debug_unlocked()
        };
        let doe_in = DoeInput {
            hek_seed: hek_seed_words(HEK_SLOT),
            ..base
        };
        let doe_out = DoeOutput::generate(&doe_in);
        let (expected_mek, wrapped_mek) = OcpLockKeyLadderBuilder::new(doe_out)
            .add_mdk()
            .add_hek()
            .add_intermediate_mek_secret(TEST_SEK, TEST_DPK)
            .generate_and_wrap_mek();

        mailbox_req(
            &mut hw,
            MailboxReq::OcpLockInitializeMekSecret(OcpLockInitializeMekSecretReq {
                hdr: MailboxReqHeader { chksum: 0 },
                reserved: 0,
                sek: TEST_SEK,
                dpk: TEST_DPK,
            }),
        );
        mailbox_req(
            &mut hw,
            MailboxReq::OcpLockLoadMek(OcpLockLoadMekReq {
                hdr: MailboxReqHeader { chksum: 0 },
                reserved: 0,
                metadata: [0x4d; OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE],
                aux_metadata: [0x41; OCP_LOCK_ENCRYPTION_ENGINE_AUX_SIZE],
                wrapped_mek,
                cmd_timeout: 5_000,
            }),
        );

        // LOAD_MEK only returns after the MCU signalled DONE, so the MCU has
        // consumed the MEK; wait until the whole 64-byte hex report has
        // drained through the (slow) MCU UART.
        const MEK_HEX_LEN: usize = 2 * 64;
        fn served_mek_hex(out: &str) -> Option<String> {
            out.lines()
                .filter_map(|l| l.find(SERVED_PREFIX).map(|i| &l[i + SERVED_PREFIX.len()..]))
                .last()
                .map(|s| s.trim().chars().take(MEK_HEX_LEN).collect::<String>())
                .filter(|s| s.len() == MEK_HEX_LEN && s.chars().all(|c| c.is_ascii_hexdigit()))
        }
        hw.step_until(|m| {
            let out = m.output().peek();
            assert!(!out.contains(FAIL_MARKER), "MCU self-test failed:\n{out}");
            served_mek_hex(&out).is_some()
        });
        let out = hw.output().take(usize::MAX);
        let served_hex = served_mek_hex(&out).expect("MCU did not report a served LOAD_MEK");
        let served = hex::decode(&served_hex).expect("bad MEK hex from MCU");

        caliptra_mcu_testing_common::stop_emulator();

        assert_eq!(
            hex::encode(&served),
            hex::encode(expected_mek.mek),
            "MEK captured by the MCU from MBOX1 SRAM does not match the host-derived MEK"
        );

        lock.fetch_add(1, Ordering::Relaxed);
    }
}
