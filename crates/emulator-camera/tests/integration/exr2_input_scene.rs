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
use fujimod_catalog::reference::{ConnectionSignal, ResolvedSelection};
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

/// Drive the body's shutter GPIO contacts from REC and record what the firmware
/// does. The companion test above proves the GPIO input path works end to end
/// (PLAY, a `kind_2` GPIO-pad key, latches a mode change). This test aims the
/// same path at the catalog's shutter contacts and reports the HONEST result.
///
/// WHAT THE FACTS SAY. The X-T1 body carries two orphan control connections,
/// `controls-gpio-0-2` (port 0 pin 2, active low) and `controls-gpio-0-3`
/// (port 0 pin 3, active low). The recon took these to be S1/S2 by analogy with
/// the X70. But the xt1-552 control-ID facts tell a different story: every key
/// the firmware reads from a GPIO pad is a `kind_2` input whose `source` packs
/// `port<<16 | pin` and whose `electrical` resolves to a `controls-gpio-*`
/// connection (PLAY=controls-gpio-3-2, AE_LOCK=controls-gpio-0-10,
/// FUNCTION2=controls-gpio-0-11, LENS_DET=controls-gpio-0-4 -- so port 0 *is* a
/// live GPIO-scanned key port). KEY_S1 (event 7) and KEY_S2 (event 8) are the
/// only two `kind_4` inputs: `source` 2/3 (a scanner-slot index, not a packed
/// pad) and `electrical: null`. No firmware input resolves to port 0 pin 2 or
/// pin 3, and `shutter_button` in controls.json declares no `connection_ids`.
/// So the firmware reads S1/S2 through a distinct `kind_4` reader, NOT through
/// these GPIO pads.
///
/// WHAT THIS TEST PROVES. Driving the catalog's shutter pads (port 0 pin 2 then
/// pin 3) from REC is a no-op for the firmware: the observable state is
/// identical to the no-press control window AND to the baseline. The press is a
/// real electrical change on a modeled pad the firmware does not poll for the
/// shutter -- not a false success. The test FAILS if these pads ever start
/// moving firmware state (which would mean the reader wiring changed), and its
/// no-op assertion is the honest, facts-backed observation. Proving actual S1/S2
/// detection needs the `kind_4` reader's real source resolved first (RE work);
/// see the report. This is Voie B carried to its honest conclusion, not forced
/// green.
const S1_CONNECTION: &str = "controls-gpio-0-2";
const S2_CONNECTION: &str = "controls-gpio-0-3";

/// Read one body GPIO connection's (pin, active_level) from the catalog facts.
fn gpio_contact(selection: &ResolvedSelection, connection_id: &str) -> (Pin, bool) {
    let connection = selection
        .body
        .connections
        .iter()
        .find(|c| c.id == connection_id)
        .unwrap_or_else(|| panic!("body has no connection {connection_id}"));
    match connection
        .signals
        .first()
        .unwrap_or_else(|| panic!("connection {connection_id} declares no signal"))
    {
        ConnectionSignal::Gpio {
            port,
            pin,
            active_level,
        } => (
            Pin {
                port: *port,
                pin: *pin,
            },
            *active_level,
        ),
        other => panic!("connection {connection_id} is not a GPIO signal: {other:?}"),
    }
}

/// An observable fingerprint of the firmware's REC state, from the boot
/// observer's `RecReport`. Equal fingerprints mean no observable change.
fn fingerprint(r: &fujimod_emulator_boot::RecReport) -> (u32, u32, u32, u32, u32, bool, Option<usize>) {
    (
        r.ui_mode,
        r.system_mode,
        r.menu_active,
        r.menu_node,
        r.pending_mode,
        r.pending,
        r.scanout_instance,
    )
}

#[test]
fn driving_the_catalog_shutter_pads_from_rec_is_a_firmware_no_op() {
    let Ok(library) = Library::from_env() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY");
        return;
    };
    if library.firmware(FIRMWARE).is_err() {
        eprintln!("skipped: library lacks {FIRMWARE}");
        return;
    }

    // Read S1 and S2 as GPIO pads straight from the body connection facts.
    let selection = fujimod_catalog::reference::ReferenceCatalog::bundled()
        .unwrap()
        .resolve_firmware(FIRMWARE)
        .unwrap();
    let (s1_pin, s1_active) = gpio_contact(&selection, S1_CONNECTION);
    let (s2_pin, s2_active) = gpio_contact(&selection, S2_CONNECTION);
    eprintln!(
        "FACTS: S1={S1_CONNECTION} pin=port{}.{} active_level={}  S2={S2_CONNECTION} pin=port{}.{} active_level={}",
        s1_pin.port, s1_pin.pin, s1_active, s2_pin.port, s2_pin.pin, s2_active
    );

    // Boot the stock firmware to REC (same loader path as the PLAY test).
    let mut opened = open_unbooted(&library, request()).expect("open xt1");
    opened.release_holds().expect("release holds");
    let before = fujimod_emulator_boot::to_rec(opened.session_mut(), TO_REC_INSTRUCTIONS)
        .expect("run stock loader");
    eprintln!(
        "BEFORE: status={} ui_mode={} system_mode={} menu_active={} menu_node={} pending_mode={} pending={} scanout={:?} instr={}",
        before.status,
        before.ui_mode,
        before.system_mode,
        before.menu_active,
        before.menu_node,
        before.pending_mode,
        before.pending,
        before.scanout_instance,
        before.instructions
    );
    assert_eq!(
        before.status, "rec",
        "base did not reach REC: {}",
        before.failure.as_deref().unwrap_or("no failure recorded")
    );
    assert_eq!(before.ui_mode, REC_MODE, "REC baseline is not ui_mode 3");
    assert!(before.scanout_instance.is_some(), "REC baseline presents no frame");

    let quantum = opened.session_mut().definition["quantum"]
        .as_u64()
        .expect("session declares a scheduler quantum") as usize;

    // CONTROL: both contacts released, same guest time. Elapsed time alone must
    // leave the observable state untouched.
    exr2_input::set_gpio_key(opened.session_mut(), CONTROLS_GPIO_NODE, s1_pin, s1_active, false)
        .expect("idle S1");
    exr2_input::set_gpio_key(opened.session_mut(), CONTROLS_GPIO_NODE, s2_pin, s2_active, false)
        .expect("idle S2");
    opened
        .session_mut()
        .board
        .run_for_instructions(CONTROL_INSTRUCTIONS, quantum)
        .expect("control settle");
    let control = snapshot(&mut opened);
    eprintln!(
        "CONTROL(no press): ui_mode={} system_mode={} menu_active={} pending_mode={} pending={} scanout={:?}",
        control.ui_mode, control.system_mode, control.menu_active, control.pending_mode, control.pending, control.scanout_instance
    );
    assert_eq!(
        fingerprint(&control),
        fingerprint(&before),
        "the firmware state moved without any press (control window changed state)"
    );

    // PRESS S1 (half-press): drive the S1 pad to its active level and settle.
    exr2_input::set_gpio_key(opened.session_mut(), CONTROLS_GPIO_NODE, s1_pin, s1_active, true)
        .expect("press S1");
    opened
        .session_mut()
        .board
        .run_for_instructions(SETTLE_INSTRUCTIONS, quantum)
        .expect("S1 settle");
    let after_s1 = snapshot(&mut opened);
    eprintln!(
        "AFTER S1: ui_mode={} system_mode={} menu_active={} pending_mode={} pending={} scanout={:?} failure={:?}",
        after_s1.ui_mode, after_s1.system_mode, after_s1.menu_active, after_s1.pending_mode, after_s1.pending, after_s1.scanout_instance, after_s1.failure
    );

    // PRESS S2 (full-press) with S1 still held: drive the S2 pad active and settle.
    exr2_input::set_gpio_key(opened.session_mut(), CONTROLS_GPIO_NODE, s2_pin, s2_active, true)
        .expect("press S2");
    opened
        .session_mut()
        .board
        .run_for_instructions(SETTLE_INSTRUCTIONS, quantum)
        .expect("S2 settle");
    let after_s2 = snapshot(&mut opened);
    eprintln!(
        "AFTER S1+S2: ui_mode={} system_mode={} menu_active={} pending_mode={} pending={} scanout={:?} failure={:?}",
        after_s2.ui_mode, after_s2.system_mode, after_s2.menu_active, after_s2.pending_mode, after_s2.pending, after_s2.scanout_instance, after_s2.failure
    );

    // Release both contacts.
    exr2_input::set_gpio_key(opened.session_mut(), CONTROLS_GPIO_NODE, s2_pin, s2_active, false)
        .expect("release S2");
    exr2_input::set_gpio_key(opened.session_mut(), CONTROLS_GPIO_NODE, s1_pin, s1_active, false)
        .expect("release S1");

    // The firmware must still be alive and presenting after the press.
    assert!(after_s2.failure.is_none(), "run faulted after the press: {:?}", after_s2.failure);
    assert!(after_s1.failure.is_none(), "run faulted after S1: {:?}", after_s1.failure);
    assert!(after_s2.scanout_instance.is_some(), "firmware stopped presenting after the press");

    // THE HONEST RESULT. Observed AVANT -> APRES on the stock xt1-552 base:
    //   BEFORE       (ui=3 sys=1 menu=0 pending_mode=0 pending=false scanout=1)
    //   CONTROL      unchanged
    //   AFTER S1     unchanged
    //   AFTER S1+S2  unchanged
    // Driving port 0 pin 2 / pin 3 moves no observable firmware state. This is
    // NOT a detection proof forced green: it asserts the measured no-op, with
    // the facts-backed reason in the doc above (firmware reads S1/S2 via a
    // `kind_4` reader, not these pads). The assertion fires if the pads ever
    // begin moving firmware state.
    assert_eq!(
        fingerprint(&after_s1),
        fingerprint(&before),
        "S1 on the catalog pad unexpectedly moved firmware state (reader wiring changed?)"
    );
    assert_eq!(
        fingerprint(&after_s2),
        fingerprint(&before),
        "S1+S2 on the catalog pads unexpectedly moved firmware state (reader wiring changed?)"
    );
}
