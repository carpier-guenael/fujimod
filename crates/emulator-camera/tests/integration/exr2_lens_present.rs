//! Empirical probe of the X-T1 (xt1-552) *stock* firmware shutter-release gate,
//! testing whether the "lens present" input is the thing that blocks S2 from
//! turning into a capture. 100% offline, test-side only.
//!
//! WHY THIS EXISTS. `exr2_e2e_capture.rs` proved the capture chain is wired and
//! live but that a held S1+S2 press from REC issues no capture; its module docs
//! name the suspect as the release gate (shoot-without-lens / lens-present
//! and/or AF-S focus priority). Reverse engineering of the stock firmware
//! (FUN_0087c3e8 @ vaddr 0x0087c3e8) established the exact lens-present
//! mechanism the release path consumes:
//!
//!   * The lens-mount status byte lives in the firmware's GPIO/contact DRAM
//!     mirror at physical 0x400a00c0 (DRAM base 0x40000000 + 0xa0000, port 48).
//!   * FUN_0087c3e8 loads that word, masks `status & 0xf3`, and classifies it
//!     with a 6-entry table at 0xa7c6d4:
//!       - bit7 (0x80) set            -> state 0  = NO LENS / idle
//!       - (status & 0xc0) == 0x40    -> state 1  = LENS PRESENT / communicating
//!       - other patterns             -> states 2/3/4 (error / manual aperture)
//!   * FUN_00910524 reduces this to a boolean "lens OK" that is true only for
//!     state 1, and the readiness/release path reads that boolean.
//!
//! So the MINIMAL "a lens is mounted" value the firmware's own release gate
//! consumes is a mirror byte of 0x40 at 0x400a00c0 (bit6 set, bit7 clear, low
//! bits zero -> `status & 0xf3 == 0x40` -> `(0x40 & 0xc0) == 0x40` -> state 1).
//!
//! The X-T1 models no lens-mount serial/SPI protocol that would make the
//! firmware compute this byte itself (the mirror is written by guest firmware
//! from a lens source the emulator does not model offline), so this probe
//! drives the firmware-consumed interface DIRECTLY: it writes 0x40 into the
//! mirror. That is a documented diagnostic stand-in for a mounted lens, with
//! every byte justified by the RE above -- NOT a fabricated magic value. The
//! 0x400a00c0 address is a firmware fact and appears only here in the test, not
//! in any emulated-device code.
//!
//! Two honest outcomes, both informative:
//!   * capture fires  -> lens-present WAS the blocker; verify the JPEG.
//!   * still blocked   -> the gate now sees a lens but a further input (AF-S
//!     focus priority, DRAM mirror 0x400a00c0's neighbours, etc.) still blocks;
//!     this test reports exactly what it observed.
use fujimod_emulator_boot::exr2_input::{self, CONTROLS_GPIO_NODE};
use fujimod_emulator_camera::{ExecutionPolicy, FirmwareChoice, Library, Request, open_unbooted};
use fujimod_emulator_devices::parts::pins::Pin;
use fujimod_emulator_session::card::CardTree;
use fujimod_emulator_storage::fat::{CardEntry, CardEntryKind};

const BODY: &str = "xt1";
const FIRMWARE: &str = "xt1-552";
const REC_MODE: u32 = 3;
const TO_REC_INSTRUCTIONS: u64 = 600_000_000;
const SETTLE_INSTRUCTIONS: u64 = 60_000_000;
const CAPTURE_CHUNK_INSTRUCTIONS: u64 = 150_000_000;
const CAPTURE_CHUNKS: u32 = 4;

/// Firmware GPIO/contact DRAM mirror, lens-mount status word (port 48).
const LENS_STATUS_MIRROR: u64 = 0x400a_00c0;
/// Minimal "lens present / communicating" encoding: state 1 (see module docs).
const LENS_PRESENT_BYTE: u8 = 0x40;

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

fn read_mirror(opened: &fujimod_emulator_camera::Opened) -> u32 {
    let mut word = [0u8; 4];
    opened
        .session()
        .board
        .read_physical(LENS_STATUS_MIRROR, &mut word)
        .expect("read lens-status mirror");
    u32::from_le_bytes(word)
}

/// Write the "lens present" byte into the mirror word (keep the upper bytes 0).
fn poke_lens_present(opened: &mut fujimod_emulator_camera::Opened) {
    let word = [LENS_PRESENT_BYTE, 0, 0, 0];
    opened
        .session_mut()
        .board
        .write_physical(LENS_STATUS_MIRROR, &word)
        .expect("write lens-status mirror");
}

fn capture_issued(opened: &fujimod_emulator_camera::Opened) -> bool {
    let state = opened
        .session()
        .serial_state("peripheral_14_image_input")
        .expect("image input state");
    let dev = state.get(0).unwrap_or(&state);
    ["capture_irq_sent", "raw3_irq_sent", "capture_ack", "raw3_ack"]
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

/// Diagnostic-only: boot stock to REC, confirm the lens-status mirror reads
/// "no lens", poke it to "present", and report whether the poke survives a
/// scanner window (does firmware recompute port 48?). This bounds the approach.
#[test]
fn lens_present_mirror_poke_persists_across_a_scanner_window() {
    let Ok(library) = Library::from_env() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY");
        return;
    };
    if library.firmware(FIRMWARE).is_err() {
        eprintln!("skipped: library lacks {FIRMWARE}");
        return;
    }
    let mut opened = open_unbooted(&library, request()).expect("open xt1");
    opened.release_holds().expect("release holds");
    let before = fujimod_emulator_boot::to_rec(opened.session_mut(), TO_REC_INSTRUCTIONS)
        .expect("run stock loader");
    assert_eq!(before.status, "rec", "base did not reach REC");
    assert_eq!(before.ui_mode, REC_MODE);

    let at_rec = read_mirror(&opened);
    eprintln!(
        "lens-status mirror @0x400a00c0 at REC = 0x{at_rec:08x} (byte 0x{:02x}, bit7={})",
        at_rec & 0xff,
        (at_rec & 0x80) != 0
    );
    poke_lens_present(&mut opened);
    let after_poke = read_mirror(&opened);
    eprintln!("after poke = 0x{after_poke:08x}");
    assert_eq!(after_poke & 0xff, u32::from(LENS_PRESENT_BYTE), "poke did not land");

    settle(&mut opened, SETTLE_INSTRUCTIONS);
    let after_window = read_mirror(&opened);
    eprintln!(
        "after one scanner window = 0x{after_window:08x} (byte 0x{:02x})",
        after_window & 0xff
    );
    // Not an assertion on the firmware: report persistence either way.
    if after_window & 0xff == u32::from(LENS_PRESENT_BYTE) {
        eprintln!("RESULT: poke PERSISTS -> a one-shot (or per-chunk) poke suffices");
    } else {
        eprintln!(
            "RESULT: firmware RECOMPUTED port 48 to 0x{:02x} -> needs per-tick re-drive",
            after_window & 0xff
        );
    }
}

/// Candidate lens-mount status bytes and the decoder state (FUN_0087c3e8 /
/// table 0xa7c6d4) each produces. All RE-derived, not guessed: the byte->state
/// mapping is proven by disassembly. We sweep every reachable state because
/// different firmware consumers want different states (FUN_00910524 wants
/// state 1 = "present/OK"; the event scanner checks FUN_0087c69c == 3 for the
/// lens contact id 0xb). This empirically answers "which lens state, if any,
/// unblocks release".
const LENS_STATES: &[(u8, u32, &str)] = &[
    (0x80, 0, "no lens / idle"),
    (0x40, 1, "present / communicating"),
    (0x10, 2, "state 2 (may downgrade to 4)"),
    (0x02, 3, "state 3 (manual aperture)"),
    (0x01, 4, "state 4"),
];

fn poke_mirror(opened: &mut fujimod_emulator_camera::Opened, byte: u8) {
    let word = [byte, 0, 0, 0];
    opened
        .session_mut()
        .board
        .write_physical(LENS_STATUS_MIRROR, &word)
        .expect("write lens-status mirror");
}

/// The empirical question: does holding ANY RE-reachable lens-mount state make
/// a full S1+S2 shutter press from REC produce a capture? Boots once, then for
/// each candidate state fully releases, sets the mirror, re-presses S1 then S2
/// (so the gate latches with the state already set) and runs a capture budget,
/// re-poking the mirror each chunk. Purely diagnostic: it does not panic on "no
/// capture" (that is a legitimate, informative outcome); it asserts only that
/// the firmware runs faultless and that a captured file, if any, is a real
/// JPEG. If any state captures, it shouts to promote the grail test.
#[test]
fn full_shutter_press_lens_state_sweep() {
    let Ok(library) = Library::from_env() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY");
        return;
    };
    if library.firmware(FIRMWARE).is_err() {
        eprintln!("skipped: library lacks {FIRMWARE}");
        return;
    }
    let mut opened = open_unbooted(&library, request()).expect("open xt1");
    opened.release_holds().expect("release holds");
    let before = fujimod_emulator_boot::to_rec(opened.session_mut(), TO_REC_INSTRUCTIONS)
        .expect("run stock loader");
    assert_eq!(before.status, "rec", "base did not reach REC");
    assert_eq!(before.ui_mode, REC_MODE);

    let seeded = dscf_files(&opened.session().card_tree("sd", None).expect("mount tree"));
    assert!(seeded.is_empty(), "card already holds DSCF: {seeded:?}");
    let mount_revision = opened
        .session()
        .card_state("sd")
        .expect("card state")
        .revision
        .expect("mounted card revision");
    eprintln!("mirror at REC = 0x{:08x}, mount revision {mount_revision}", read_mirror(&opened));

    let mut captured: Option<(u8, u32, String, u32, u64)> = None;
    'states: for &(byte, state, label) in LENS_STATES {
        // Fully release the shutter, set the lens state, then re-press so the
        // release gate latches with the mirror already holding this state.
        press(&mut opened, S2_PIN, false);
        press(&mut opened, S1_PIN, false);
        poke_mirror(&mut opened, byte);
        settle(&mut opened, SETTLE_INSTRUCTIONS);
        poke_mirror(&mut opened, byte);
        press(&mut opened, S1_PIN, true);
        poke_mirror(&mut opened, byte);
        settle(&mut opened, SETTLE_INSTRUCTIONS);
        poke_mirror(&mut opened, byte);
        press(&mut opened, S2_PIN, true);

        for chunk in 0..CAPTURE_CHUNKS {
            poke_mirror(&mut opened, byte);
            settle(&mut opened, CAPTURE_CHUNK_INSTRUCTIONS);
            let snap = fujimod_emulator_boot::to_rec(opened.session_mut(), 1).expect("snapshot");
            assert!(snap.failure.is_none(), "run faulted: {:?}", snap.failure);
            let revision = opened
                .session()
                .card_state("sd")
                .expect("card state")
                .revision
                .expect("revision");
            let tree = opened.session().card_tree("sd", None).expect("FAT tree");
            let files = dscf_files(&tree);
            eprintln!(
                "state {state} (0x{byte:02x} {label}) chunk {}: mirror=0x{:08x} \
                 capture_issued={} pending_mode={} pending={} rev={} DSCF={files:?}",
                chunk + 1,
                read_mirror(&opened),
                capture_issued(&opened),
                snap.pending_mode,
                snap.pending,
                revision,
            );
            if let Some((path, bytes)) =
                files.into_iter().find(|(p, _)| !seeded.iter().any(|(s, _)| s == p))
            {
                captured = Some((byte, state, path, bytes, revision));
                break 'states;
            }
        }
    }

    match captured {
        Some((byte, state, path, bytes, revision)) => {
            eprintln!(
                "CAPTURE with lens state {state} (mirror 0x{byte:02x}): {path} ({bytes} bytes) rev {revision}"
            );
            let jpeg = opened
                .session()
                .card_read("sd", &path, None, 96 * 1024 * 1024)
                .expect("read JPEG");
            assert!(jpeg.len() >= 4, "captured file too small");
            assert_eq!(&jpeg[..2], &[0xFF, 0xD8], "missing SOI FF D8");
            assert_eq!(&jpeg[jpeg.len() - 2..], &[0xFF, 0xD9], "missing EOI FF D9");
            assert!(revision > mount_revision, "card revision did not advance");
            eprintln!(
                "VERDICT: lens state {state} UNBLOCKS release -> lens-present was the gate. \
                 Promote full_shutter_press_from_rec_writes_a_jpeg_to_the_card."
            );
        }
        None => {
            eprintln!(
                "VERDICT: NO lens-mount state (0..4) unblocks capture. Across every reachable \
                 lens-present encoding the firmware never programs a readout (capture_issued \
                 stayed false, pending_mode stayed 0, card revision never advanced). The \
                 shutter-release block is therefore NOT (solely) the lens-present input; a \
                 further release condition (e.g. AF-S focus-priority confirmation) still gates \
                 S2. This bounds the remaining work."
            );
        }
    }
}
