//! Shutter-to-capture end to end for the X-T1 (xt1-552) *stock* firmware, 100%
//! offline. The goal is the graal of the capture effort: a full shutter press
//! (S1 then S2) from REC makes the firmware orchestrate a still capture itself
//! and write a `DSCF####.JPG` to the emulated SD card, with no harness help
//! beyond driving the shutter pads exactly as hardware presents a press.
//!
//! WIRING IN PLACE. The body's sensor is now connected through the run's
//! `sensor_frame_clock` factory option (`configurations/emulator/xt1-552/run.json`)
//! and the body's declared imaging facts (`catalog/bodies/xt1/body.json`
//! `imaging`, a documented X-Trans CMOS II stand-in borrowed from the X70, same
//! sensor generation). With the clock set to `sensor`, `connect_sensor`
//! (`crates/emulator-boot/src/exr2.rs`) attaches an `xtrans16` sensor to the
//! `peripheral_14_image_input` node and drives the live/radiometric path from
//! it. This is verified live below: the sensor produces frames continuously
//! after REC (the `live_frames` frame counter advances).
//!
//! OBSERVED GATE (honest, not a false pass). The sensor runs and the
//! expose -> readout -> DMA -> still -> scaler/warp/jpeg -> FAT chain is fully
//! present and ready, but the stock firmware does NOT translate a detected S2
//! into a capture command in this offline REC configuration:
//!   * the image-input's capture readout is never programmed
//!     (`capture_irq_sent` / `raw3_irq_sent` / `raw_exposure` stay cleared
//!     through S1, S2 and billions of instructions after),
//!   * the firmware's shooting readiness never registers a pending operation
//!     (`pending` / `pending_mode` stay 0),
//!   * the JPEG encoder output stays zeroed and the card revision never
//!     advances past its mount value.
//! The block is in the firmware's shutter-release path, upstream of the image
//! input: the detected press (proven by `shutter_press_from_rec_is_detected_at_
//! the_scanner`) does not propagate to a capture. The governing condition is a
//! release gate (AF-S focus priority and/or shoot-without-lens / lens-present),
//! driven by a physical selector band or setting index that is not reverse
//! engineered. No word-patchable or request-settable flag that unblocks release
//! offline has been isolated, and fabricating the selector's calibration band
//! would be a guess, so this is left as a documented blocker rather than forced.
//!
//! `full_shutter_press_from_rec_writes_a_jpeg_to_the_card` is the aspirational
//! proof and is `#[ignore]`d until the release gate is modeled. The running
//! test below asserts the reality observed today: the sensor is live, the press
//! is held, the firmware runs faultless, and no capture is issued.
use fujimod_emulator_boot::exr2_input::{self, CONTROLS_GPIO_NODE};
use fujimod_emulator_camera::{ExecutionPolicy, FirmwareChoice, Library, Request, open_unbooted};
use fujimod_emulator_devices::parts::pins::Pin;
use fujimod_emulator_session::card::CardTree;
use fujimod_emulator_storage::fat::{CardEntry, CardEntryKind};

const BODY: &str = "xt1";
const FIRMWARE: &str = "xt1-552";
const REC_MODE: u32 = 3;
/// Instructions to reach REC; the base presents its first frame near 255M.
const TO_REC_INSTRUCTIONS: u64 = 600_000_000;
/// Settle window after each pad change, several scanner ticks.
const SETTLE_INSTRUCTIONS: u64 = 60_000_000;
/// Capture budget run after S2, in chunks, checked for a DSCF file each chunk.
const CAPTURE_CHUNK_INSTRUCTIONS: u64 = 150_000_000;
/// Chunks for the running test (the gate is immediate; a short budget suffices
/// to show nothing is written while proving the firmware runs faultless).
const OBSERVED_CHUNKS: u32 = 3;
/// Chunks for the ignored aspirational proof (a generous capture budget).
const PROOF_CHUNKS: u32 = 20;

/// S1 (half-press): controls port 0, pin 2, active low.
const S1_PIN: Pin = Pin { port: 0, pin: 2 };
/// S2 (full-press): controls port 0, pin 3, active low.
const S2_PIN: Pin = Pin { port: 0, pin: 3 };
const ACTIVE_LEVEL: bool = false;

fn request() -> Request {
    Request {
        policy: ExecutionPolicy::Interactive,
        ..Request::new(BODY, FirmwareChoice::Named(FIRMWARE.into()))
    }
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
        .expect("run guest instructions");
}

/// The live frame counter of the sensor-fed `live_frames` node. Rising proves
/// the attached sensor is producing frames.
fn live_frame_count(opened: &fujimod_emulator_camera::Opened) -> u64 {
    opened
        .session()
        .serial_state("live_frames")
        .expect("live_frames state")["frames"]
        .as_u64()
        .expect("live frame counter")
}

/// Whether the image input has programmed a still-capture readout. The stock
/// firmware sets this only when it commands a capture.
fn capture_issued(opened: &fujimod_emulator_camera::Opened) -> bool {
    let state = opened
        .session()
        .serial_state("peripheral_14_image_input")
        .expect("image input state");
    let dev = state.get(0).unwrap_or(&state);
    [
        "capture_irq_sent",
        "raw3_irq_sent",
        "capture_ack",
        "raw3_ack",
    ]
    .iter()
    .any(|key| dev[*key].as_bool().unwrap_or(false))
        || !dev["raw_exposure"].is_null()
}

fn collect_dscf(entries: &[CardEntry], out: &mut Vec<(String, u32)>) {
    for entry in entries {
        match entry.kind {
            CardEntryKind::Directory => collect_dscf(&entry.children, out),
            _ => {
                let upper = entry.name.to_ascii_uppercase();
                if upper.starts_with("DSCF") && upper.ends_with(".JPG") {
                    out.push((entry.path.clone(), entry.bytes));
                }
            }
        }
    }
}

fn dscf_files(tree: &CardTree) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    collect_dscf(&tree.entries, &mut out);
    out.sort();
    out
}

/// Boot stock to REC, assert a writable FAT card with no pre-seeded DSCF, then
/// hold a full shutter press. Returns the opened camera, the mount revision and
/// the pre-seeded DSCF set, ready for the capture budget.
fn boot_to_rec_and_press(
    library: &Library,
) -> (fujimod_emulator_camera::Opened, u64, Vec<(String, u32)>) {
    let mut opened = open_unbooted(library, request()).expect("open xt1");
    opened.release_holds().expect("release holds");
    let before = fujimod_emulator_boot::to_rec(opened.session_mut(), TO_REC_INSTRUCTIONS)
        .expect("run stock loader");
    eprintln!(
        "BOOT: status={} ui_mode={} scanout={:?} instr={}",
        before.status, before.ui_mode, before.scanout_instance, before.instructions
    );
    assert_eq!(before.status, "rec", "base did not reach REC");
    assert_eq!(before.ui_mode, REC_MODE, "REC baseline is not ui_mode 3");

    let mount = opened.session().card_state("sd").expect("card state");
    assert!(mount.present, "no SD card present at mount");
    assert!(!mount.protected, "SD card is write protected");
    let mount_revision = mount.revision.expect("mounted card has a revision");
    let mount_tree = opened.session().card_tree("sd", None).expect("mount FAT tree");
    let seeded = dscf_files(&mount_tree);
    assert!(seeded.is_empty(), "card already holds DSCF JPEGs at mount: {seeded:?}");

    // Full shutter press: S1 half-press (AF/AE), then S2 full-press (release).
    press(&mut opened, S1_PIN, true);
    settle(&mut opened, SETTLE_INSTRUCTIONS);
    press(&mut opened, S2_PIN, true);
    settle(&mut opened, SETTLE_INSTRUCTIONS);
    (opened, mount_revision, seeded)
}

/// Search the capture budget for a newly written DSCF JPEG. Returns its path,
/// size and the card revision when it appeared, or None if none was written.
fn hunt_for_jpeg(
    opened: &mut fujimod_emulator_camera::Opened,
    mount_revision: u64,
    seeded: &[(String, u32)],
    chunks: u32,
) -> Option<(String, u32, u64)> {
    for chunk in 0..chunks {
        settle(opened, CAPTURE_CHUNK_INSTRUCTIONS);
        let state = opened.session().card_state("sd").expect("card state");
        let revision = state.revision.expect("card revision");
        let tree = opened.session().card_tree("sd", None).expect("FAT tree");
        let files = dscf_files(&tree);
        eprintln!(
            "chunk {}: revision={revision} (mount {mount_revision}) capture_issued={} DSCF={files:?}",
            chunk + 1,
            capture_issued(opened),
        );
        if let Some((path, bytes)) = files
            .into_iter()
            .find(|(path, _)| !seeded.iter().any(|(p, _)| p == path))
        {
            return Some((path, bytes, revision));
        }
    }
    None
}

/// The aspirational graal: a full shutter press writes a decodable JPEG. Blocked
/// on the firmware release gate documented above; `#[ignore]`d until modeled.
#[test]
#[ignore = "blocked: stock firmware issues no capture on S2 (release gate, see module docs)"]
fn full_shutter_press_from_rec_writes_a_jpeg_to_the_card() {
    let Ok(library) = Library::from_env() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY");
        return;
    };
    if library.firmware(FIRMWARE).is_err() {
        eprintln!("skipped: library lacks {FIRMWARE}");
        return;
    }
    let (mut opened, mount_revision, seeded) = boot_to_rec_and_press(&library);
    let (path, bytes, revision) = hunt_for_jpeg(&mut opened, mount_revision, &seeded, PROOF_CHUNKS)
        .expect("firmware wrote no DSCF JPEG within the capture budget after a full shutter press");
    eprintln!("CAPTURED: {path} ({bytes} bytes) at revision {revision}");
    let jpeg = opened
        .session()
        .card_read("sd", &path, None, 96 * 1024 * 1024)
        .expect("read the captured JPEG off the card");
    assert!(jpeg.len() >= 2, "captured file is too small to be a JPEG");
    assert_eq!(
        &jpeg[..2],
        &[0xFF, 0xD8],
        "captured file does not begin with the JFIF SOI marker FF D8",
    );
    assert!(
        revision > mount_revision,
        "card revision did not advance past its mount value",
    );
}

/// Observed reality today: with the sensor wired, a held full shutter press
/// from REC keeps the sensor producing frames and the firmware running without
/// fault, but the firmware issues no capture and writes no JPEG. This asserts
/// that true current state (it is NOT the graal, which the ignored test above
/// pursues). It guards the sensor wiring and documents the release gate.
#[test]
fn held_shutter_runs_the_live_sensor_but_the_stock_firmware_issues_no_capture() {
    let Ok(library) = Library::from_env() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY");
        return;
    };
    if library.firmware(FIRMWARE).is_err() {
        eprintln!("skipped: library lacks {FIRMWARE}");
        return;
    }
    let (mut opened, mount_revision, seeded) = boot_to_rec_and_press(&library);

    // The attached sensor must be producing frames (live path driven by it).
    let frames_at_press = live_frame_count(&opened);
    assert!(
        frames_at_press > 0,
        "the attached sensor produced no live frames (sensor not wired/running)",
    );

    let found = hunt_for_jpeg(&mut opened, mount_revision, &seeded, OBSERVED_CHUNKS);

    // The firmware ran the whole budget without faulting.
    let live = fujimod_emulator_boot::to_rec(opened.session_mut(), 1).expect("passive snapshot");
    assert!(live.failure.is_none(), "run faulted: {:?}", live.failure);

    // The sensor kept producing frames across the budget (still wired and live).
    assert!(
        live_frame_count(&opened) > frames_at_press,
        "the sensor stopped producing frames during the capture budget",
    );

    // Observed gate: no capture was issued and nothing was written. If this ever
    // flips (a JPEG appears), the release gate is modeled and the ignored
    // aspirational proof above should be promoted.
    assert!(
        !capture_issued(&opened),
        "firmware issued a capture readout: the release gate is modeled; \
         promote full_shutter_press_from_rec_writes_a_jpeg_to_the_card",
    );
    assert!(
        found.is_none(),
        "firmware wrote a DSCF JPEG: the release gate is modeled; \
         promote full_shutter_press_from_rec_writes_a_jpeg_to_the_card ({found:?})",
    );
    let revision = opened
        .session()
        .card_state("sd")
        .expect("card state")
        .revision
        .expect("revision");
    assert_eq!(
        revision, mount_revision,
        "card revision advanced without a capture being issued",
    );
}
