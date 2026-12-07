//! End-to-end EXR II runtime input, and the boot blocker in its way.
//!
//! Phase A wired a facts-driven key helper (`fujimod_emulator_boot::exr2_input`)
//! that presents a named key as its electrical input: it resolves the key to a
//! GPIO pad or ADC channel from the catalog control-ID facts and the body's
//! connection map, drives the pad through the modeled `serial_gpio` controller,
//! and relies on the periodic kernel-tick timer (IRQ `0x20`) to wake the parked
//! core for the next scanner scan.
//!
//! That path cannot be proven end to end offline today: the stock xt1-552 base
//! does not reach REC in the emulator. It CPU-faults during boot, at roughly
//! 16.7M instructions, writing an unmapped address in the SATA/ATA host window:
//!
//!   CPU0: Invalid memory write (UC_ERR_WRITE_UNMAPPED) at PC 0x903604,
//!   address 0x9fec0010
//!
//! The `satahost` device node is constructed (it resolves in the graph) but its
//! 0x9fec0000 MMIO window is not installed into core 0's address space, so the
//! firmware's early `sata_initialize_controller` write faults long before any
//! REC screen or input scan. That gap is a board-assembly problem upstream of
//! input; it is not an input-wiring problem. Until it is fixed there is no live
//! REC state to deliver a key press to.
//!
//! This test is therefore `#[ignore]`d. Run it with `--ignored` to re-check the
//! blocker. It asserts today's documented behavior so it fails loudly -- and
//! should then be promoted to a real input assertion -- once the base boots to
//! REC.
use fujimod_emulator_boot::exr2_input::{self, CONTROLS_GPIO_NODE, Exr2KeyWire};
use fujimod_emulator_camera::{ExecutionPolicy, FirmwareChoice, Library, Request, open_unbooted};

const BODY: &str = "xt1";
const FIRMWARE: &str = "xt1-552";

fn request() -> Request {
    Request {
        policy: ExecutionPolicy::Interactive,
        ..Request::new(BODY, FirmwareChoice::Named(FIRMWARE.into()))
    }
}

#[test]
#[ignore = "xt1-552 base faults at the SATA host write (0x9fec0010) before REC; see module docs"]
fn press_play_from_rec_or_document_the_boot_blocker() {
    let Ok(library) = Library::from_env() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY");
        return;
    };
    if library.firmware(FIRMWARE).is_err() {
        eprintln!("skipped: library lacks {FIRMWARE}");
        return;
    }

    // The key helper resolves from bundled facts regardless of boot state.
    let selection = fujimod_catalog::reference::ReferenceCatalog::bundled()
        .unwrap()
        .resolve_firmware(FIRMWARE)
        .unwrap();
    let ids = exr2_input::control_ids(&selection).expect("xt1 control IDs");
    let play = exr2_input::resolve_key(&ids, &selection, "KEY_PLAY").expect("resolve KEY_PLAY");
    assert_eq!(
        play,
        Exr2KeyWire::Gpio {
            pin: fujimod_emulator_devices::parts::pins::Pin { port: 3, pin: 2 },
            active_level: false,
        }
    );

    let mut opened = open_unbooted(&library, request()).expect("open xt1");
    opened.release_holds().expect("release holds");
    let report = fujimod_emulator_boot::to_rec(opened.session_mut(), 600_000_000)
        .expect("run stock loader");
    eprintln!(
        "xt1 boot: status={} ui_mode={} scanout={:?} instr={} failure={:?}",
        report.status, report.ui_mode, report.scanout_instance, report.instructions, report.failure
    );

    if report.status == "rec" {
        // The base now boots: exercise the real input path. Idle the pad, press
        // PLAY (drive low), advance time across several kernel ticks, and expect
        // the UI mode to leave REC for playback.
        let rec_mode = report.ui_mode;
        exr2_input::set_key(opened.session_mut(), CONTROLS_GPIO_NODE, play, false)
            .expect("idle PLAY");
        opened
            .session_mut()
            .board
            .run_for_instructions(5_000_000, 1000)
            .expect("settle");
        exr2_input::set_key(opened.session_mut(), CONTROLS_GPIO_NODE, play, true)
            .expect("press PLAY");
        let after = fujimod_emulator_boot::to_rec(opened.session_mut(), 80_000_000)
            .expect("run after press");
        assert_ne!(
            after.ui_mode, rec_mode,
            "pressing PLAY did not change the UI mode from REC"
        );
    } else {
        // Document the current blocker precisely. If this assertion ever fails,
        // the base boot behavior changed: revisit the `#[ignore]` and promote
        // the input assertion above.
        assert_eq!(report.status, "stopped", "unexpected boot stop reason");
        let failure = report.failure.unwrap_or_default();
        assert!(
            failure.contains("0x9fec0010") && failure.contains("UC_ERR_WRITE_UNMAPPED"),
            "boot stopped for a different reason than the known SATA fault: {failure}"
        );
    }
}
