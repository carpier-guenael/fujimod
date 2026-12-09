//! One-shot RE dump: boots the X-T1 firmware to REC and reads the decompressed
//! code region around the suspected release-decision functions from DRAM, then
//! writes it to a file for offline ARM disassembly.
//!
//! Target functions (Ghidra names from prior RE):
//!   FUN_00910524 — suspected shutter-release readiness evaluator
//!   surrounding code 0x900000..0x920000 — capture state machine area
//!
//! This test is `#[ignore]`d: run it explicitly with
//!   cargo test -p fujimod-emulator-camera --test integration exr2_dump_release_path -- --ignored --nocapture
use fujimod_emulator_camera::{ExecutionPolicy, FirmwareChoice, Library, Request, open_unbooted};

const BODY: &str = "xt1";
const FIRMWARE: &str = "xt1-552";
const TO_REC_INSTRUCTIONS: u64 = 600_000_000;

fn request() -> Request {
    Request {
        policy: ExecutionPolicy::Interactive,
        ..Request::new(BODY, FirmwareChoice::Named(FIRMWARE.into()))
    }
}

#[test]
#[ignore = "RE dump: run explicitly to extract firmware code for disassembly"]
fn dump_release_decision_region() {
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
    eprintln!("BOOT OK: instr={}", before.instructions);

    // Dump regions of interest from the decompressed firmware in DRAM.
    // The firmware code is loaded at physical 0; virtual == physical on X-T1.
    let regions: &[(&str, u64, u64)] = &[
        // Main release-decision area
        ("release_decision_0x900000", 0x0090_0000, 0x0092_0000),
        // Scanner reader and kind_5 callbacks
        ("scanner_callbacks_0x877000", 0x0087_7000, 0x0088_0000),
        // Shooting state machine (broader context)
        ("shooting_sm_0x8f0000", 0x008f_0000, 0x0091_5000),
    ];

    let out_dir = std::env::var("FUJIMOD_DUMP_DIR")
        .unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().into_owned());

    for (name, start, end) in regions {
        let size = (end - start) as usize;
        let mut buf = vec![0u8; size];
        opened
            .session()
            .board
            .read_physical(*start, &mut buf)
            .unwrap_or_else(|e| panic!("read {name} at {start:#010x}: {e}"));

        let all_zero = buf.iter().all(|&b| b == 0);
        let all_ff = buf.iter().all(|&b| b == 0xff);
        eprintln!(
            "{name}: {start:#010x}..{end:#010x} ({size} bytes) all_zero={all_zero} all_ff={all_ff}"
        );

        // Quick sanity: check a few known instruction patterns
        if *start <= 0x0091_0524 && *end > 0x0091_0524 {
            let offset = (0x0091_0524 - start) as usize;
            let word = u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap());
            eprintln!("  FUN_00910524 first word: {word:#010x}");
        }

        let path = format!("{out_dir}/xt1_fw_{name}.bin", out_dir = out_dir);
        std::fs::write(&path, &buf).unwrap_or_else(|e| panic!("write {path}: {e}"));
        eprintln!("  → {path}");
    }

    // Dump the lens-status lookup table at 0xa7c6d4 (8 bytes per entry, 7 entries)
    // This table drives the release readiness result at 0xb6df4c.
    // Entry layout: [mask:u8 at +8, expected:u8 at +9, ..., result:u32 at +4]
    // Entry 0: used when filtered_status bit 7 is set
    // Entries 1-5: searched when bit 7 is clear
    let table_addr: u64 = 0x00a7_c6d4;
    let table_size = 8 * 7; // 7 entries * 8 bytes each
    let mut table_buf = vec![0u8; table_size];
    opened
        .session()
        .board
        .read_physical(table_addr, &mut table_buf)
        .expect("read lens lookup table");
    eprintln!("\n=== Lens-status lookup table @ {table_addr:#010x} ===");
    for i in 0..7 {
        let off = i * 8;
        let word0 = u32::from_le_bytes(table_buf[off..off + 4].try_into().unwrap());
        let word1 = u32::from_le_bytes(table_buf[off + 4..off + 8].try_into().unwrap());
        let mask = table_buf[off];     // first byte
        let expected = table_buf[off + 1]; // second byte
        let result = word1; // second word = result value
        eprintln!(
            "  entry[{i}]: raw={word0:#010x} {word1:#010x}  mask=0x{mask:02x} expected=0x{expected:02x} → result={result}"
        );
    }

    // Key state variables
    let state_vars: &[(&str, u64)] = &[
        ("release_readiness_result", 0x00b6_df4c),
        ("release_computed_guard", 0x00b6_df50),
        ("raw_lens_status_copy", 0x00b6_df48),
        ("filtered_lens_status", 0x00b6_df58),
        ("lens_status_bits01", 0x00b6_df54),
        ("lens_mirror_0x400a00c0", 0x400a_00c0),
        ("lens_base_0x400a0000", 0x400a_0000),
        ("pending_mode", 0x00C4_6A98),
        ("backup_store_0x77", 0x00C2_7DDB),
    ];

    // S2 button callback pointer: table at 0xAF5EF0, S2=index 3
    let s2_callback_table: &[(&str, u64)] = &[
        ("callback_S1_idx0", 0x00AF_5EF0),
        ("callback_S1half_idx1", 0x00AF_5EF4),
        ("callback_idx2", 0x00AF_5EF8),
        ("callback_S2_idx3", 0x00AF_5EFC),
        ("callback_idx4", 0x00AF_5F00),
        ("callback_idx5", 0x00AF_5F04),
        ("callback_idx6", 0x00AF_5F08),
        ("callback_idx7", 0x00AF_5F0C),
    ];
    eprintln!("\n=== Button callback table @ 0xAF5EF0 ===");
    for (name, addr) in s2_callback_table {
        let mut b = [0u8; 4];
        let _ = opened.session().board.read_physical(*addr, &mut b);
        let ptr = u32::from_le_bytes(b);
        eprintln!("  {name} @ {addr:#010x} = {ptr:#010x}");
    }

    // Scanner entries for AF/MF switches (kind_5, source is callback)
    // MF=index 27, AF-C=index 26, AF-S=index 28  (from control-ids.generated.json)
    // Scanner base=0xAF5400, stride=28 bytes per entry
    eprintln!("\n=== Focus mode scanner entries ===");
    for (name, idx) in [("AF-C", 26u64), ("MF", 27u64), ("AF-S", 28u64)] {
        let entry_base = 0x00AF_5400 + idx * 28;
        let mut entry = vec![0u8; 28];
        opened.session().board.read_physical(entry_base, &mut entry).expect("read scanner entry");
        let stable = entry[0x15];
        let plus16 = entry[0x16];
        let plus14 = entry[0x14];
        let plus08 = entry[0x08];
        let plus09 = entry[0x09];
        eprintln!(
            "  {name}[{idx}] @ {entry_base:#010x}: stable(+15)={stable} +16={plus16} +14={plus14} +08={plus08} +09={plus09}"
        );
    }

    // Also dump the setting 539 (release/focus priority) related entries
    // Setting 0x21b is processed in the scanner reader at 0x877f28
    // Check the scanner entry that 0x876af4(0x21b) returns
    // We can find this by checking what scanner entry has event=0x21b
    eprintln!("\n=== All scanner entries with non-zero stable (sample) ===");
    for idx in 0..100u64 {
        let entry_base = 0x00AF_5400 + idx * 28;
        let mut entry = vec![0u8; 28];
        if opened.session().board.read_physical(entry_base, &mut entry).is_ok() {
            let stable = entry[0x15];
            let plus16 = entry[0x16];
            let plus14 = entry[0x14];
            let event_lo = u16::from_le_bytes([entry[0x10], entry[0x11]]);
            let event_hi = u16::from_le_bytes([entry[0x12], entry[0x13]]);
            if stable != 0 || plus16 != 0 || plus14 != 0 {
                eprintln!(
                    "  [{idx:3}] stable={stable} +16={plus16} +14={plus14} event={event_lo:#06x}/{event_hi:#06x}"
                );
            }
        }
    }

    // Broader area around 0xb6df00 for related state
    eprintln!("\n=== Release state block 0xb6df00..0xb6e000 ===");
    let mut state_block = vec![0u8; 256];
    opened.session().board.read_physical(0x00b6_df00, &mut state_block).expect("read state block");
    for i in (0..256).step_by(16) {
        let addr = 0x00b6_df00 + i as u64;
        let hex: String = state_block[i..i + 16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        eprintln!("  {addr:#010x}: {hex}");
    }
    eprintln!("\n=== State variables ===");
    for (name, addr) in state_vars {
        let mut b = [0u8; 4];
        let _ = opened.session().board.read_physical(*addr, &mut b);
        eprintln!(
            "  {name} @ {addr:#010x} = {:#010x} (bytes: {:02x} {:02x} {:02x} {:02x})",
            u32::from_le_bytes(b),
            b[0],
            b[1],
            b[2],
            b[3],
        );
    }
}
