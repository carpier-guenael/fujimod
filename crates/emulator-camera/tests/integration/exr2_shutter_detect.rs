//! End-to-end proof that the shutter release (S1 half-press, S2 full-press) is
//! detected by the X-T1 (xt1-552) firmware's scanner when driven from REC.
//!
//! S1 and S2 are active-low GPIO keys on the controls port of the modeled
//! `serial_gpio` controller (body connections `controls-gpio-0-2` and
//! `controls-gpio-0-3`: port 0, pins 2 and 3, active low). The firmware's
//! periodic scanner fills a per-key slot table in DRAM from the electrical pad
//! state and debounces each key into a *stable* byte. This test drives the pads
//! exactly as the hardware presents a press and observes the debounced stable
//! bytes of the S1 and S2 slots change `0 -> 1` on press and back to `0` on
//! release.
//!
//! WHAT IS OBSERVED. The observable is the scanner slot's debounced stable byte,
//! read straight out of physical DRAM, not a derived UI word. From the RE scan:
//! the slot table lives at DRAM 0xAF5400 with a 28-byte stride; the stable byte
//! sits at slot offset +0x15, the raw sample at +0x16. S1 is slot index 2
//! (stable 0xAF544D), S2 is slot index 3 (stable 0xAF5469). pressed == 1,
//! released == 0. These are RAM observation addresses in a test, not firmware
//! addresses baked into device code.
//!
//! CAUSALITY. A control window of the same guest-time length that drives NOTHING
//! must leave the stable bytes at their released value, so any change is caused
//! by the press and not by elapsed time. The pads are driven through the modeled
//! GPIO exactly as the hardware would present them; nothing writes the
//! firmware's scanner table directly (the reader recomputes the stable byte from
//! the electrical source on the next scan).
use fujimod_emulator_boot::exr2_input::{self, CONTROLS_GPIO_NODE};
use fujimod_emulator_camera::{ExecutionPolicy, FirmwareChoice, Library, Request, open_unbooted};
use fujimod_emulator_devices::parts::pins::Pin;

const BODY: &str = "xt1";
const FIRMWARE: &str = "xt1-552";
/// The record UI mode the base boots into.
const REC_MODE: u32 = 3;
/// Instructions to reach REC; the base presents its first frame near 202M.
const TO_REC_INSTRUCTIONS: u64 = 600_000_000;
/// A no-press control window: long enough for several kernel ticks to scan.
const CONTROL_INSTRUCTIONS: u64 = 40_000_000;
/// A settle window after each pad change, generous enough to cover several scan
/// ticks and the debounce accumulation before the stable byte is sampled.
const SETTLE_INSTRUCTIONS: u64 = 60_000_000;

/// S1 (half-press) GPIO pad: controls port 0, pin 2, active low.
const S1_PIN: Pin = Pin { port: 0, pin: 2 };
/// S2 (full-press) GPIO pad: controls port 0, pin 3, active low.
const S2_PIN: Pin = Pin { port: 0, pin: 3 };
/// Both pads are active low: pressed drives the pad low.
const ACTIVE_LEVEL: bool = false;

/// DRAM scanner slot table: base 0xAF5400, 28-byte stride, stable byte at +0x15.
const S1_STABLE: u64 = 0xAF5400 + 2 * 28 + 0x15; // 0xAF544D
const S2_STABLE: u64 = 0xAF5400 + 3 * 28 + 0x15; // 0xAF5469
const S1_RAW: u64 = 0xAF5400 + 2 * 28 + 0x16; // 0xAF544E
const S2_RAW: u64 = 0xAF5400 + 3 * 28 + 0x16; // 0xAF546A

fn request() -> Request {
    Request {
        policy: ExecutionPolicy::Interactive,
        ..Request::new(BODY, FirmwareChoice::Named(FIRMWARE.into()))
    }
}

fn snapshot(opened: &mut fujimod_emulator_camera::Opened) -> fujimod_emulator_boot::RecReport {
    fujimod_emulator_boot::to_rec(opened.session_mut(), 1).expect("passive snapshot")
}

fn read_u8(session: &fujimod_emulator_session::Session, address: u64) -> u8 {
    let mut byte = [0u8; 1];
    session
        .board
        .read_physical(address, &mut byte)
        .expect("read scanner slot byte");
    byte[0]
}

/// Read the full observation set: S1/S2 stable bytes, raw bytes, port-0 word.
/// The port-0 input-status word is MMIO (not physical backing memory), so it is
/// observed through the GPIO device's own state via the session API.
fn probe(session: &fujimod_emulator_session::Session, label: &str) -> (u8, u8) {
    let s1 = read_u8(session, S1_STABLE);
    let s2 = read_u8(session, S2_STABLE);
    let s1_raw = read_u8(session, S1_RAW);
    let s2_raw = read_u8(session, S2_RAW);
    let port0 = session
        .gpio_input_levels(CONTROLS_GPIO_NODE)
        .expect("read gpio input levels")[0];
    eprintln!(
        "{label}: S1.stable={s1} S2.stable={s2} | S1.raw={s1_raw} S2.raw={s2_raw} | \
         port0=0x{port0:04x} (bit2={} bit3={})",
        (port0 >> 2) & 1,
        (port0 >> 3) & 1,
    );
    (s1, s2)
}

fn press(opened: &mut fujimod_emulator_camera::Opened, pin: Pin, pressed: bool) {
    exr2_input::set_gpio_key(opened.session_mut(), CONTROLS_GPIO_NODE, pin, ACTIVE_LEVEL, pressed)
        .expect("drive shutter pad");
}

fn settle(opened: &mut fujimod_emulator_camera::Opened, instructions: u64) {
    let quantum = opened.session_mut().definition["quantum"]
        .as_u64()
        .expect("session declares a scheduler quantum") as usize;
    opened
        .session_mut()
        .board
        .run_for_instructions(instructions, quantum)
        .expect("settle after pad change");
}

#[test]
fn shutter_press_from_rec_is_detected_at_the_scanner() {
    let Ok(library) = Library::from_env() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY");
        return;
    };
    if library.firmware(FIRMWARE).is_err() {
        eprintln!("skipped: library lacks {FIRMWARE}");
        return;
    }

    // Boot the stock firmware to REC, the same path `xt1_stock_reaches_rec` runs.
    let mut opened = open_unbooted(&library, request()).expect("open xt1");
    opened.release_holds().expect("release holds");
    let before = fujimod_emulator_boot::to_rec(opened.session_mut(), TO_REC_INSTRUCTIONS)
        .expect("run stock loader");
    eprintln!(
        "BOOT: status={} ui_mode={} scanout={:?} instr={}",
        before.status, before.ui_mode, before.scanout_instance, before.instructions
    );
    assert_eq!(
        before.status, "rec",
        "base did not reach REC: {}",
        before.failure.as_deref().unwrap_or("no failure recorded")
    );
    assert_eq!(before.ui_mode, REC_MODE, "REC baseline is not ui_mode 3");
    assert!(before.scanout_instance.is_some(), "REC baseline presents no frame");

    // BASELINE: both keys released; stable bytes must read 0.
    let (b_s1, b_s2) = probe(opened.session_mut(), "BASELINE (released)");
    assert_eq!(b_s1, 0, "S1 stable byte is not released (0) at baseline");
    assert_eq!(b_s2, 0, "S2 stable byte is not released (0) at baseline");

    // CONTROL: hold both released and let the same guest time pass. Elapsed time
    // alone must not move the stable bytes.
    press(&mut opened, S1_PIN, false);
    press(&mut opened, S2_PIN, false);
    settle(&mut opened, CONTROL_INSTRUCTIONS);
    let (c_s1, c_s2) = probe(opened.session_mut(), "CONTROL  (no press)");
    assert_eq!(c_s1, 0, "S1 stable byte moved without any press (control)");
    assert_eq!(c_s2, 0, "S2 stable byte moved without any press (control)");

    // PRESS S1: drive the S1 pad low (half-press) and settle across scans.
    press(&mut opened, S1_PIN, true);
    settle(&mut opened, SETTLE_INSTRUCTIONS);
    let (s1_s1, s1_s2) = probe(opened.session_mut(), "S1 pressed         ");
    let live = snapshot(&mut opened);
    assert!(live.failure.is_none(), "run faulted after S1 press: {:?}", live.failure);
    assert_eq!(s1_s1, 1, "pressing S1 did not latch the S1 stable byte to 1");
    assert_eq!(s1_s2, 0, "S2 latched without an S2 press (should still be 0)");

    // PRESS S1+S2: S1 stays low, additionally drive the S2 pad low (full-press).
    press(&mut opened, S2_PIN, true);
    settle(&mut opened, SETTLE_INSTRUCTIONS);
    let (s2_s1, s2_s2) = probe(opened.session_mut(), "S1+S2 pressed      ");
    let live = snapshot(&mut opened);
    assert!(live.failure.is_none(), "run faulted after S2 press: {:?}", live.failure);
    assert_eq!(s2_s2, 1, "pressing S2 (full-press) did not latch the S2 stable byte to 1");
    assert_eq!(s2_s1, 1, "S1 stable byte dropped while S1 was still held low");

    // RELEASE: drive both pads back high; stable bytes must return to 0.
    press(&mut opened, S1_PIN, false);
    press(&mut opened, S2_PIN, false);
    settle(&mut opened, SETTLE_INSTRUCTIONS);
    let (r_s1, r_s2) = probe(opened.session_mut(), "released           ");
    assert_eq!(r_s1, 0, "S1 stable byte did not return to released (0)");
    assert_eq!(r_s2, 0, "S2 stable byte did not return to released (0)");
}
