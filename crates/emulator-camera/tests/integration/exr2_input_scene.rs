//! End-to-end proof that a key press from REC changes the X-T1 firmware state.
//!
//! Phase A wired a facts-driven key helper (`fujimod_emulator_boot::exr2_input`)
//! that presents a named key as its electrical input: it resolves the key to a
//! GPIO pad or ADC channel from the catalog control-ID facts and the body's
//! connection map, drives the pad through the modeled `serial_gpio` controller,
//! and relies on the periodic kernel-tick timer (IRQ `0x20`) to wake the parked
//! core for the next scanner scan.
//!
//! This test runs that path end to end, offline, on the stock xt1-552 base that
//! now boots to REC (same loader path as `xt1_stock_reaches_rec`). It presses
//! PLAY -- a direct GPIO key, pad `serial_gpio` port 3 pin 2, active low, the
//! simplest key to drive -- and asserts an OBSERVABLE firmware state change.
//!
//! WHAT IS OBSERVED. From the stock REC screen (`ui_mode == 3`,
//! `pending_mode == 0`, a frame presented), driving the PLAY pad low makes the
//! firmware latch a pending mode-change request: the boot observer's
//! `pending_mode` word goes `0 -> 4` on the next scanner scans and holds while
//! the pad stays low. A control window of the same guest-time length that drives
//! NOTHING leaves `pending_mode` at `0`, so the change is caused by the press,
//! not by elapsed time. The press is read through the modeled GPIO exactly as
//! the hardware would present it; nothing writes the firmware's state directly.
//!
//! The firmware does not complete the transition to the playback UI
//! (`ui_mode` stays `3`) within the budget here: playback entry is gated behind
//! media the empty emulated card does not provide, so the request stays pending.
//! That is faithful stock behavior, and the latched request is the observable,
//! press-caused state change this test proves. (Measured: VIEW and DELETE, from
//! a truly clean REC baseline, produce no observable change; PLAY is the key
//! with a clean, attributable effect.)
use fujimod_emulator_boot::exr2_input::{self, CONTROLS_GPIO_NODE, Exr2KeyWire};
use fujimod_emulator_camera::{ExecutionPolicy, FirmwareChoice, Library, Request, open_unbooted};
use fujimod_emulator_devices::parts::pins::Pin;

const BODY: &str = "xt1";
const FIRMWARE: &str = "xt1-552";
/// The record UI mode the base boots into.
const REC_MODE: u32 = 3;
/// Instructions to reach REC; the base presents its first frame near 202M.
const TO_REC_INSTRUCTIONS: u64 = 600_000_000;
/// A no-press control window: long enough for several kernel ticks to scan.
const CONTROL_INSTRUCTIONS: u64 = 30_000_000;
/// A settle window after the press for the scan to register it and the firmware
/// to react. The latch is observed within the first 15M; 30M is generous.
const SETTLE_INSTRUCTIONS: u64 = 30_000_000;

fn request() -> Request {
    Request {
        policy: ExecutionPolicy::Interactive,
        ..Request::new(BODY, FirmwareChoice::Named(FIRMWARE.into()))
    }
}

/// Take a passive state snapshot without driving the boot loader: a 1-instruction
/// budget makes the observer read current firmware state and return at once.
fn snapshot(opened: &mut fujimod_emulator_camera::Opened) -> fujimod_emulator_boot::RecReport {
    fujimod_emulator_boot::to_rec(opened.session_mut(), 1).expect("passive snapshot")
}

#[test]
fn pressing_play_from_rec_latches_a_firmware_mode_change() {
    let Ok(library) = Library::from_env() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY");
        return;
    };
    if library.firmware(FIRMWARE).is_err() {
        eprintln!("skipped: library lacks {FIRMWARE}");
        return;
    }

    // The key helper resolves PLAY from bundled facts: GPIO port 3 pin 2, low.
    let selection = fujimod_catalog::reference::ReferenceCatalog::bundled()
        .unwrap()
        .resolve_firmware(FIRMWARE)
        .unwrap();
    let ids = exr2_input::control_ids(&selection).expect("xt1 control IDs");
    let play = exr2_input::resolve_key(&ids, &selection, "KEY_PLAY").expect("resolve KEY_PLAY");
    assert_eq!(
        play,
        Exr2KeyWire::Gpio {
            pin: Pin { port: 3, pin: 2 },
            active_level: false,
        }
    );

    // Boot the stock firmware to REC, the same path `xt1_stock_reaches_rec` runs.
    let mut opened = open_unbooted(&library, request()).expect("open xt1");
    opened.release_holds().expect("release holds");
    let before = fujimod_emulator_boot::to_rec(opened.session_mut(), TO_REC_INSTRUCTIONS)
        .expect("run stock loader");
    eprintln!(
        "BEFORE: status={} ui_mode={} pending_mode={} menu_active={} scanout={:?} instr={}",
        before.status,
        before.ui_mode,
        before.pending_mode,
        before.menu_active,
        before.scanout_instance,
        before.instructions
    );
    assert_eq!(
        before.status, "rec",
        "base did not reach REC: {}",
        before.failure.as_deref().unwrap_or("no failure recorded")
    );
    assert_eq!(before.ui_mode, REC_MODE, "REC baseline is not ui_mode 3");
    assert_eq!(before.pending_mode, 0, "REC baseline already has a pending mode");
    assert!(before.scanout_instance.is_some(), "REC baseline presents no frame");

    let quantum = opened.session_mut().definition["quantum"]
        .as_u64()
        .expect("session declares a scheduler quantum") as usize;

    // CONTROL: hold PLAY released and let the same amount of guest time pass.
    // Elapsed time alone must not move the firmware out of its REC state.
    exr2_input::set_key(opened.session_mut(), CONTROLS_GPIO_NODE, play, false)
        .expect("idle PLAY");
    opened
        .session_mut()
        .board
        .run_for_instructions(CONTROL_INSTRUCTIONS, quantum)
        .expect("control settle");
    let control = snapshot(&mut opened);
    eprintln!(
        "CONTROL(no press): ui_mode={} pending_mode={}",
        control.ui_mode, control.pending_mode
    );
    assert_eq!(
        control.pending_mode, before.pending_mode,
        "the firmware changed mode without any press (control pending_mode moved)"
    );
    assert_eq!(control.ui_mode, before.ui_mode, "the UI mode moved without any press");

    // PRESS: drive the PLAY pad to its active level and settle. The modeled GPIO
    // presents the low level; the next kernel-tick scan reads it.
    exr2_input::set_key(opened.session_mut(), CONTROLS_GPIO_NODE, play, true)
        .expect("press PLAY");
    opened
        .session_mut()
        .board
        .run_for_instructions(SETTLE_INSTRUCTIONS, quantum)
        .expect("press settle");
    let after = snapshot(&mut opened);
    eprintln!(
        "AFTER press: ui_mode={} pending_mode={} menu_active={} scanout={:?} failure={:?}",
        after.ui_mode, after.pending_mode, after.menu_active, after.scanout_instance, after.failure
    );

    // The firmware must still be alive (no fault) and presenting.
    assert!(after.failure.is_none(), "run faulted after the press: {:?}", after.failure);
    assert!(after.scanout_instance.is_some(), "firmware stopped presenting after the press");

    // THE PROOF: the press changed observable firmware state. From the REC
    // baseline (pending_mode 0, unchanged by the control window), pressing PLAY
    // latched a pending mode-change request. If the press did nothing this fails.
    assert_ne!(
        after.pending_mode, before.pending_mode,
        "pressing PLAY did not change the firmware's pending_mode (no observable effect)"
    );
    assert_ne!(after.pending_mode, 0, "pressing PLAY left pending_mode at its idle value");
}
