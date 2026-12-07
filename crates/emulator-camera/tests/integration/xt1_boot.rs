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
