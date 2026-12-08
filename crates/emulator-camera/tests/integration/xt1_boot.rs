//! Boot the installed X-T1 (xt1-552) stock firmware to the record UI.
//!
//! The X-T1 construction wires a SATA host at the isolated peripheral window
//! 0x9FEC0000. The stock firmware writes its configuration registers very early
//! in `sata_initialize_controller`; without the SoC address-window aperture
//! that routes 0x9FEC0000 into core0, that first write faulted with
//! `UC_ERR_WRITE_UNMAPPED` at 0x9FEC0010 around 16.7M instructions in, long
//! before any record UI.
//!
//! After that window was mapped the run faulted again further on: the X-T1
//! carries ~1 GiB of DRAM, but the shared EXR II identity DRAM window
//! (`cpu0-map-02` / `cpu1-map-10` / `dma-map-01`) was a fixed 512 MiB-sibling
//! extent, so the firmware's first write into identity DRAM above ~0x1FFF8000
//! (observed at 0x3F1F5334) landed in the gap below the high DRAM alias at
//! 0x40000000. The windows now size to the body's declared DRAM
//! (`RegionSize::BodyDramIdentity`), so they cover the X-T1's DRAM while
//! resolving bit-for-bit to the old extent on the 512 MiB siblings. With both
//! fixed the stock firmware reaches REC end to end.
//!
//! Set `FUJIMOD_FIRMWARE_LIBRARY` to a library holding xt1-552. Without it the
//! tests return without opening a camera.
use fujimod_emulator_camera::{ExecutionPolicy, FirmwareChoice, Library, Request, open_unbooted};

const BODY: &str = "xt1";
const FIRMWARE: &str = "xt1-552";
/// The SATA configuration write used to fault around here; a run that clears
/// the controller init must execute well past it.
const PAST_SATA_INSTRUCTIONS: u64 = 20_000_000;
/// Instruction budget: generous enough to reach well past the SATA init.
const INSTRUCTIONS: u64 = 200_000_000;
/// The catalog declares REC as this UI mode.
const REC_MODE: u32 = 3;
/// Enough stock instructions to reach the record UI and settle there. The run
/// presents its first REC frame around 202M instructions.
const REC_INSTRUCTIONS: u64 = 400_000_000;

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

/// DIAGNOSTIC: in live-view REC the stock firmware runs the sensor clock but
/// never arms a sensor RAW capture DMA, so the display's native DRAM scanout
/// region keeps its 0xFF power-on fill regardless of what the sensor sees.
///
/// The X-T1 display scans DRAM out directly, and power-on DRAM is 0xFF (a blank
/// white raster). A sensor frame only reaches that DRAM through the image
/// input's RAW channel-2/3 DMA, which `input.rs::frame` arms only when an input
/// window is programmed, the input-enable bit `r[1] & 1` is set, and a channel
/// enable bit (`r[0x35c] & 1` for channel 2, `r[0x378] & 1` for channel 3) is
/// set. This test reads the `peripheral_14_image_input` state at REC and shows
/// that, in plain live view, none of those gates are set and no DMA is pending:
/// the firmware commands no capture here (its shutter-release path is gated by
/// an un-reverse-engineered release gate, see `exr2_e2e_capture`'s module docs,
/// which also holds across S1/S2). The sensor clock does run (`sensor_due`
/// advances), feeding the live/metering path, but that path does not write the
/// capture DMA region.
///
/// The complementary firmware-free guard
/// `channel2_raw_dma_lands_structured_sensor_pixels_in_dram` (in the
/// `emulator-exr2-isp-input` crate) proves the other half: once those exact bits
/// ARE set, a structured sensor readout is DMA'd into the destination DRAM,
/// replacing the 0xFF fill. So the blank firmware image is caused by the
/// un-armed capture, not by a defect in the RAW DMA path.
///
/// If this ever flips (a capture channel reads armed in live view), the release
/// gate is being modeled and this diagnostic should be revisited.
#[test]
fn xt1_live_view_arms_no_raw_capture_dma() {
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
    assert_eq!(report.status, "rec", "{FIRMWARE}: stopped short of REC");
    assert_eq!(report.ui_mode, REC_MODE, "{FIRMWARE}: reported another UI mode");

    let save = opened
        .session()
        .serial_state("peripheral_14_image_input")
        .expect("image input state");
    let st = save.get(0).unwrap_or(&save);
    let r = st["r"].as_array().expect("image input registers");
    let reg = |off: usize| r[off / 4].as_u64().unwrap_or(0);

    // The sensor clock is running: the live/metering path is driven.
    assert!(
        st["sensor_due"].as_u64().is_some(),
        "{FIRMWARE}: sensor clock is not running (no sensor_due) -- sensor not wired/live"
    );

    // No sensor RAW capture DMA is armed in live view: every gate in
    // `input.rs::frame` is clear, so `prepare_raw_channel` is never reached.
    assert_eq!(reg(0x04) & 1, 0, "{FIRMWARE}: input-enable bit r[1]&1 is set in live view");
    assert_eq!(reg(0x14), 0, "{FIRMWARE}: an input window (r[0x14]) is programmed in live view");
    assert_eq!(reg(0x18), 0, "{FIRMWARE}: an input window (r[0x18]) is programmed in live view");
    assert_eq!(reg(0x35c) & 1, 0, "{FIRMWARE}: RAW channel-2 enable r[0x35c]&1 is set in live view");
    assert_eq!(reg(0x378) & 1, 0, "{FIRMWARE}: RAW channel-3 enable r[0x378]&1 is set in live view");
    assert_eq!(reg(0x358), 0, "{FIRMWARE}: a channel-2 destination is programmed in live view");

    // And no capture has completed or is pending.
    for flag in ["capture_ack", "capture_irq_sent", "raw3_ack", "raw3_irq_sent"] {
        assert_eq!(
            st[flag].as_bool(),
            Some(false),
            "{FIRMWARE}: image input {flag} is set in live view"
        );
    }
    // Presence-checked so a rename of these State fields fails loudly (missing
    // field) instead of indexing to null and passing vacuously.
    let raw_exposure = st.get("raw_exposure").expect("State.raw_exposure field (renamed?)");
    assert!(raw_exposure.is_null(), "{FIRMWARE}: a RAW exposure is latched in live view");
    for field in ["dma", "raw3_dma"] {
        let dma = st.get(field).unwrap_or_else(|| panic!("State.{field} field (renamed?)"));
        let deadline = dma
            .get("deadline")
            .unwrap_or_else(|| panic!("State.{field}.deadline field (renamed?)"));
        assert!(
            deadline.is_null(),
            "{FIRMWARE}: a RAW capture DMA is pending in live view ({field})"
        );
    }

    eprintln!(
        "{FIRMWARE}: live-view REC -- sensor_due={:?}, RAW channels disarmed \
         (r[1]&1={}, r[0x35c]&1={}, r[0x378]&1={}, dest r[0x358]={:#x}); \
         native DRAM scanout keeps its 0xFF power-on fill",
        st["sensor_due"],
        reg(0x04) & 1,
        reg(0x35c) & 1,
        reg(0x378) & 1,
        reg(0x358),
    );
}

/// The stock X-T1 firmware boots past `sata_initialize_controller`: the SATA
/// host window at 0x9FEC0000 is routed into core0, so the early controller
/// configuration writes no longer fault unmapped.
#[test]
fn xt1_stock_clears_the_sata_controller_init() {
    let Some(library) = library() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY to a library holding {FIRMWARE}");
        return;
    };
    let mut opened = open_unbooted(&library, request())
        .unwrap_or_else(|error| panic!("{FIRMWARE}: {}", error.detail));
    opened
        .release_holds()
        .unwrap_or_else(|error| panic!("{FIRMWARE}: {error}"));
    let report = fujimod_emulator_boot::to_rec(opened.session_mut(), INSTRUCTIONS)
        .unwrap_or_else(|error| panic!("{FIRMWARE}: {error}"));

    // The SATA host window must no longer fault: any recorded failure must not
    // name the 0x9FEC_xxxx controller window.
    if let Some(failure) = report.failure.as_deref() {
        assert!(
            !failure.contains("0x9fec"),
            "{FIRMWARE}: still faulting on the SATA host window: {failure}"
        );
    }
    // The run must execute well past the point the SATA write used to fault.
    assert!(
        report.instructions > PAST_SATA_INSTRUCTIONS,
        "{FIRMWARE}: stopped after only {} instructions (expected to clear the SATA init \
         past {PAST_SATA_INSTRUCTIONS}): {}",
        report.instructions,
        report.failure.as_deref().unwrap_or("no failure recorded")
    );
    eprintln!(
        "{FIRMWARE}: {} at tick {} after {} instructions; failure {:?}",
        report.status, report.virtual_ticks, report.instructions, report.failure
    );
}

/// The stock X-T1 firmware boots all the way to the record UI: with both the
/// SATA host window and the body-sized identity DRAM window in place, the
/// ~1 GiB body no longer faults on identity DRAM writes and presents a REC
/// frame.
#[test]
fn xt1_stock_reaches_rec() {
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
    assert_eq!(
        report.ui_mode, REC_MODE,
        "{FIRMWARE}: reported another UI mode: {}",
        report.failure.as_deref().unwrap_or("no failure recorded")
    );
    assert!(
        matches!(report.system_mode, 1 | 3),
        "{FIRMWARE}: reported system mode {}",
        report.system_mode
    );
    assert_eq!(report.menu_active, 0, "{FIRMWARE}: stopped with a menu open");
    assert!(
        report.scanout_instance.is_some(),
        "{FIRMWARE}: REC without a presented scanout"
    );
    eprintln!(
        "{FIRMWARE}: {} (ui_mode {}) at tick {} after {} instructions; scanout {:?}",
        report.status,
        report.ui_mode,
        report.virtual_ticks,
        report.instructions,
        report.scanout_instance
    );
}
