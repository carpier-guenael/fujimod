//! Boot the installed X-T1 (xt1-552) stock firmware far enough to clear the
//! early SATA/ATA controller initialization.
//!
//! The X-T1 construction wires a SATA host at the isolated peripheral window
//! 0x9FEC0000. The stock firmware writes its configuration registers very early
//! in `sata_initialize_controller`; without the SoC address-window aperture
//! that routes 0x9FEC0000 into core0, that first write faulted with
//! `UC_ERR_WRITE_UNMAPPED` at 0x9FEC0010 around 16.7M instructions in, long
//! before any record UI. This test proves that fault is gone end to end on the
//! real firmware.
//!
//! The run does not yet reach REC: a separate, unrelated blocker stops it
//! afterwards. The X-T1 carries 1 GiB of DRAM, but the shared EXR II identity
//! DRAM mapping (`cpu0-map-02` / `cpu1-map-10`) is sized for the 512 MiB
//! siblings, so the firmware's first write into identity DRAM above
//! ~0x1FFF8000 (observed at 0x3F1F5334) lands in the gap between the identity
//! window and the high DRAM alias at 0x40000000. That is a RAM-mapping sizing
//! issue, not a missing device window, and is tracked separately.
//!
//! Set `FUJIMOD_FIRMWARE_LIBRARY` to a library holding xt1-552. Without it the
//! test returns without opening a camera.
use fujimod_emulator_camera::{ExecutionPolicy, FirmwareChoice, Library, Request, open_unbooted};

const BODY: &str = "xt1";
const FIRMWARE: &str = "xt1-552";
/// The SATA configuration write used to fault around here; a run that clears
/// the controller init must execute well past it.
const PAST_SATA_INSTRUCTIONS: u64 = 20_000_000;
/// Instruction budget: generous enough to reach well past the SATA init.
const INSTRUCTIONS: u64 = 200_000_000;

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
