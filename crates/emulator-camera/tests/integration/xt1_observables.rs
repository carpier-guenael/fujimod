//! New X-T1 (xt1-552) emulator observables, exercised end to end against the
//! installed stock firmware.
//!
//! Two kinds of observable are asserted here:
//!
//! PART A -- host-commanded control positions. `RecReport::host_control_positions`
//! echoes the switch panel the host wired (what the host *selected*), so a test
//! can read back the commanded positions. This is host-side state, not a
//! firmware reading.
//!
//! PART B -- firmware-derived scanner state. The firmware's periodic input
//! scanner fills a per-row slot table in RAM with a debounced *stable* byte for
//! every input row. `RecReport::power_on` and `RecReport::shutter_dial_detent`
//! are read from that firmware-written table through the located
//! `camera_scanner` observation facts (`stable_base` 0xAF5400, `stride` 28,
//! `stable_offset` 0x15 -- the same slot table and offsets the shutter-detect
//! test proves for S1/S2). The scanner base and stride match the independently
//! generated `control-ids.generated.json` `scanner` block for this firmware.
//!
//! The shutter-speed dial rows are catalogued in `control-ids.generated.json`
//! as rows 34..=50 (`S-A`, `S-B`, `S-T`, `S-1/1` .. `S-1/4000`, with row 45 a
//! gap), each `target: unclaimed` -- i.e. a pure ADC-ladder reading the firmware
//! debounces, not a control panel position. `shutter_dial_detent` is the 0-based
//! index of the asserted detent within that block; index 16 == row 50 == the
//! `S-1/4000` detent.
//!
//! Set `FUJIMOD_FIRMWARE_LIBRARY` to a library holding xt1-552; without it the
//! tests return without opening a camera.
use fujimod_emulator_camera::{ExecutionPolicy, FirmwareChoice, Library, Request, open_unbooted};

const BODY: &str = "xt1";
const FIRMWARE: &str = "xt1-552";
/// Budget to reach the record UI and settle (first REC frame ~202M).
const REC_INSTRUCTIONS: u64 = 400_000_000;
const REC_MODE: u32 = 3;
/// Rows in the shutter-speed dial detent block, per the located scanner facts.
const SHUTTER_DIAL_ROW_COUNT: u32 = 17;
/// Observed stock detent: index 16 == control-ids row 50 == the `S-1/4000`
/// position the default scene presents on the dial's ADC channel.
const STOCK_SHUTTER_DETENT: u32 = 16;

fn library() -> Option<Library> {
    let library = Library::from_env().unwrap_or_else(|error| panic!("firmware library: {error}"));
    library.firmware(FIRMWARE).is_ok().then_some(library)
}

fn request() -> Request {
    Request {
        policy: ExecutionPolicy::Interactive,
        ..Request::new(BODY, FirmwareChoice::Named(FIRMWARE.into()))
    }
}

/// PART B: the firmware's own scanner slot table reports the camera powered on
/// and a single, in-range shutter-speed dial detent at REC.
#[test]
fn xt1_firmware_scanner_state_is_sane_at_rec() {
    let Some(library) = library() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY to a library holding {FIRMWARE}");
        return;
    };
    let mut opened = open_unbooted(&library, request())
        .unwrap_or_else(|error| panic!("{FIRMWARE}: {}", error.detail));
    opened
        .release_holds()
        .unwrap_or_else(|error| panic!("{FIRMWARE}: {error}"));
    let report = fujimod_emulator_boot::to_rec(opened.session_mut(), REC_INSTRUCTIONS)
        .unwrap_or_else(|error| panic!("{FIRMWARE}: {error}"));

    assert_eq!(
        report.status, "rec",
        "{FIRMWARE}: stopped short of REC: {}",
        report.failure.as_deref().unwrap_or("no failure recorded")
    );
    assert_eq!(report.ui_mode, REC_MODE, "{FIRMWARE}: reported another UI mode");

    // Firmware-derived: the scanner's power-switch slot reads asserted at REC.
    assert_eq!(
        report.power_on,
        Some(true),
        "{FIRMWARE}: firmware scanner does not report the camera powered on"
    );

    // Firmware-derived: exactly one shutter-speed dial detent is asserted, so
    // the firmware has a definite dial reading, and it is within the located
    // detent block. This is the invariant that holds for any dial position.
    let detent = report
        .shutter_dial_detent
        .unwrap_or_else(|| panic!("{FIRMWARE}: firmware scanner reports no shutter-dial detent"));
    assert!(
        detent < SHUTTER_DIAL_ROW_COUNT,
        "{FIRMWARE}: shutter-dial detent {detent} is outside the {SHUTTER_DIAL_ROW_COUNT}-row block"
    );
    // Regression anchor: the deterministic stock scene presents the dial at the
    // 1/4000 detent (control-ids row 50 == index 16).
    assert_eq!(
        detent, STOCK_SHUTTER_DETENT,
        "{FIRMWARE}: shutter-dial detent moved from the stock 1/4000 reading"
    );
    eprintln!(
        "{FIRMWARE}: REC -- power_on={:?} shutter_dial_detent={:?} (index {STOCK_SHUTTER_DETENT} = 1/4000)",
        report.power_on, report.shutter_dial_detent
    );
}

/// PART A: once the switch panel is wired, `host_control_positions` echoes the
/// host-commanded positions, and matches the session's own control state.
#[test]
fn xt1_host_control_positions_echo_the_switch_panel() {
    let Some(library) = library() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY to a library holding {FIRMWARE}");
        return;
    };
    let mut opened = open_unbooted(&library, request())
        .unwrap_or_else(|error| panic!("{FIRMWARE}: {}", error.detail));
    opened
        .release_holds()
        .unwrap_or_else(|error| panic!("{FIRMWARE}: {error}"));

    // Before the panel is wired there is no host-side control state to echo.
    let before = fujimod_emulator_boot::to_rec(opened.session_mut(), REC_INSTRUCTIONS)
        .unwrap_or_else(|error| panic!("{FIRMWARE}: {error}"));
    assert_eq!(before.status, "rec", "{FIRMWARE}: stopped short of REC");
    assert!(
        before.host_control_positions.is_none(),
        "{FIRMWARE}: host positions present before the panel is connected"
    );

    // Wire the switch panel the body declares, then read the positions back.
    // The tick rate only paces the contact driver; it does not affect the
    // position echo this test reads.
    let selection = opened.resolved.reference.clone();
    fujimod_emulator_controls::connect(
        opened.session_mut(),
        &selection,
        fujimod_emulator_boot::EXR2_TICKS_PER_SECOND,
    )
    .unwrap_or_else(|error| panic!("{FIRMWARE}: connect controls: {error}"));

    let report = fujimod_emulator_boot::to_rec(opened.session_mut(), 1)
        .unwrap_or_else(|error| panic!("{FIRMWARE}: {error}"));
    let positions = report
        .host_control_positions
        .unwrap_or_else(|| panic!("{FIRMWARE}: host positions absent after connecting the panel"));
    assert!(
        !positions.is_empty(),
        "{FIRMWARE}: host positions are empty after connecting the panel"
    );
    // It must echo exactly the session's own host-side control state.
    let state = opened
        .session()
        .control_state()
        .unwrap_or_else(|error| panic!("{FIRMWARE}: control_state: {error}"));
    assert_eq!(
        positions, state.positions,
        "{FIRMWARE}: RecReport host positions diverge from the session control state"
    );
    // A known panel control the host did not touch reads its released default.
    assert_eq!(
        positions.get("selector.up").map(String::as_str),
        Some("released"),
        "{FIRMWARE}: selector.up is not at its released default"
    );
    eprintln!("{FIRMWARE}: host_control_positions = {positions:?}");
}
