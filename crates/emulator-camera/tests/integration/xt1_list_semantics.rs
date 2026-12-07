//! Menu value-list *semantics* for two candidate X-T1 (xt1-552) ceiling mods.
//!
//! Static RE can read a list's bytes but cannot say what the firmware's
//! enumerator does with a raised ceiling. This harness settles two questions
//! offline, the same two ways as `exr2_xt1_mods.rs`: against the reconstructed
//! stock section, and (when a bootable base exists) in emulated DRAM.
//!
//! What a test here can and cannot prove is called out per assertion. The two
//! enumerators are driven by menu input that the offline emulator does not
//! wire, and a direct CPU invocation of the resolver could not be driven
//! either: after boot the main Cortex-A7 core is parked (WFI) and the board
//! resumes its own saved context, so an injected PC is not used as the run's
//! `begin` (an isolated `run_core` faults on an MMIO store that is only mapped
//! inside a full scheduler window). The verdicts therefore rest on (1) the
//! exact list/table layout proven in RAM and offline, and (2) the resolver's
//! verified disassembly, reproduced below.
//!
//! == Patch 1 — intervalometer shot count ==
//!   {address: 0x00A1FF24, old: 999 (0x3E7), new: 9999 (0x270F)}
//! The list at 0x00A1FF24 is a dense DESCENDING array of {value:u32, flag:u32=0}
//! pairs (stride 8): exactly 999 entries, head = 999 at index 0, each cell one
//! less than the last, tail = 1 at index 998, then the sentinel 0x7ffffffe.
//! The patch rewrites only cell[0].value (999 -> 9999); it inserts no cells.
//! A walk-to-sentinel therefore enumerates 9999, 998, 997, ... 1 -> a HOLE:
//! 9999 is reachable, but 9998..1000 are not.
//!
//! == Patch 2 — ISO bracketing step remap (col2) ==
//!   {address: 0x009F444C, old: 3, new: 6}
//! The ISO_BKT table at 0x009F4424 is three rows of four u32 columns plus a
//! {0x0000ffff x4} terminator:
//!   row0 {0, 0x7ffffffe, 1, 1}  row1 {1, 0x7ffffffe, 2, 2}  row2 {2, 0x7ffffffe, 3, 3}
//! 0x009F444C is row2.col2 (table + 2*16 + 8). The generic resolver
//! FUN_007cd39c(id, value, matchCol, retCol) fetches the list base from a
//! pointer table 0x00AE75BC[id]; entry [id=0x216] (@0x00AE7E14) is 0x009F4424,
//! i.e. this table. Verified disassembly of the resolver:
//!   CMP r0,#0x3a0 / BHI out ; r12=0x00AE75BC ; r8 = [r12 + r0<<2]  (list base)
//!   loop: matchCol selects the compared column (1->col0 .. 4->col3, 0->index),
//!         compared against r1(value); on a hit it jumps to the return handler.
//!   return handler dispatches on retCol: 1->col0(+0), 2->col1(+4),
//!         3->col2(+8), 4->col3(+0xc), read as [base + rowindex*16 + offset].
//! So for matchCol=1 (col0==value) the row is selected by col0, and retCol=3
//! returns col2 = the word at +8. For row2 (col0==2) that word is exactly
//! 0x009F444C. The patch 3->6 is thus the precise value a retCol=3 lookup of
//! this row returns: col2 IS consumed. The test proves the layout and the
//! pointer-table binding; the "consumed" step is read off the verified
//! disassembly, not a live call.
//!
//! Firmware addresses live only in this test (emulator-independence rule).
use fujimod_emulator_camera::{
    ExecutionPolicy, FirmwareChoice, FirmwareFiles, Library, Opened, Request, open_unbooted,
};
use sha2::{Digest, Sha256};

const FIRMWARE: &str = "xt1-552";
const BODY: &str = "xt1";
const SECTION: &str = "stream-0016025c";

// Intervalometer value-list.
const INTERVALO_LIST: u64 = 0x00A1_FF24;
const INTERVALO_OLD: u32 = 999;
const INTERVALO_NEW: u32 = 9999;
const LIST_SENTINEL: u32 = 0x7fff_fffe;

// ISO bracketing table and its resolver binding.
const ISO_BKT_TABLE: u64 = 0x009F_4424;
const ISO_BKT_COL2_ROW2: u64 = 0x009F_444C; // table + 2*16 + 8
const ISO_BKT_OLD: u32 = 3;
const ISO_BKT_NEW: u32 = 6;
const RESOLVER_POINTER_TABLE: u64 = 0x00AE_75BC;
const ISO_BKT_ID: u64 = 0x216;
const TERMINATOR: u32 = 0x0000_ffff;

/// Enough stock instructions for the loader to make the firmware resident.
const RESIDENT_INSTRUCTIONS: u64 = 400_000_000;

fn library_and_update() -> Option<(Library, FirmwareFiles)> {
    let library = Library::from_env().unwrap_or_else(|error| panic!("firmware library: {error}"));
    library.firmware(FIRMWARE).ok()?;
    let files = library.files(FIRMWARE, false).ok()?;
    Some((library, files))
}

/// Replay the loader step for the section holding every address here, and
/// self-validate against the catalog SHA-256. (Same recipe as exr2_xt1_mods.)
fn reconstruct_section(library: &Library, update: &[u8]) -> (u64, Vec<u8>) {
    let firmware = library.firmware(FIRMWARE).expect("catalog firmware record");
    let installation = firmware
        .installation
        .as_ref()
        .expect("firmware declares an installation layout");
    let flash_offset = installation.flash_offset as usize;
    let flash: Vec<u8> = update[flash_offset..].iter().map(|byte| !byte).collect();
    let section = installation
        .image_sections
        .iter()
        .find(|section| section.name == SECTION)
        .expect("firmware declares the section");
    let offset = section
        .native_flash_offset
        .expect("section has a native flash offset") as usize;
    let (data, _) =
        fujimod_firmware::decompress(&flash[offset..]).expect("decompress section");
    let size = section.size as usize;
    let whole = format!("{:x}", Sha256::digest(&data));
    let bounded = (data.len() >= size).then(|| format!("{:x}", Sha256::digest(&data[..size])));
    assert!(
        whole == section.sha256 || bounded.as_deref() == Some(section.sha256.as_str()),
        "reconstructed {SECTION} digest does not match the catalog digest",
    );
    (section.address, data)
}

/// 32-bit little-endian accessors over either a section image (base + slice)
/// or the booted board.
trait Mem {
    fn r(&self, address: u64) -> u32;
    fn w(&mut self, address: u64, value: u32);
}

struct Section {
    base: u64,
    image: Vec<u8>,
}
impl Mem for Section {
    fn r(&self, address: u64) -> u32 {
        let o = (address - self.base) as usize;
        u32::from_le_bytes(self.image[o..o + 4].try_into().expect("word in section"))
    }
    fn w(&mut self, address: u64, value: u32) {
        let o = (address - self.base) as usize;
        self.image[o..o + 4].copy_from_slice(&value.to_le_bytes());
    }
}

struct Board<'a>(&'a Opened);
impl Mem for Board<'_> {
    fn r(&self, address: u64) -> u32 {
        let mut b = [0u8; 4];
        self.0
            .session()
            .board
            .read_physical(address, &mut b)
            .unwrap_or_else(|e| panic!("read {address:#010x}: {e}"));
        u32::from_le_bytes(b)
    }
    fn w(&mut self, address: u64, value: u32) {
        self.0
            .session()
            .board
            .write_physical(address, &value.to_le_bytes())
            .unwrap_or_else(|e| panic!("write {address:#010x}: {e}"));
    }
}

/// Walk the descending value-list from its head to the sentinel, asserting it
/// is a dense `step -1` array of `{value, flag=0}` pairs. Returns the head
/// value and the entry count (entries before the sentinel).
fn assert_dense_descending(mem: &dyn Mem, list: u64) -> (u32, u64) {
    let head = mem.r(list);
    let mut i = 0u64;
    let mut prev: Option<u32> = None;
    loop {
        let value = mem.r(list + i * 8);
        if value == LIST_SENTINEL {
            break;
        }
        assert_eq!(mem.r(list + i * 8 + 4), 0, "list flag at idx {i} is non-zero");
        if let Some(p) = prev {
            assert_eq!(value + 1, p, "list not dense/descending at idx {i}");
        }
        prev = Some(value);
        i += 1;
        assert!(i < 100_000, "no sentinel found (runaway list)");
    }
    (head, i)
}

/// The intervalometer ceiling patch yields a HOLE, not a clean range: only
/// cell[0].value changes; no cells are inserted. Proven here on the stock image
/// (and re-run against emulated DRAM by the booted test).
fn check_intervalometer(mem: &mut dyn Mem) {
    // Stock: 999 dense descending entries, head 999, tail 1, then sentinel.
    let (head, count) = assert_dense_descending(mem, INTERVALO_LIST);
    assert_eq!(head, INTERVALO_OLD, "stock intervalometer head");
    assert_eq!(count, 999, "stock intervalometer entry count");
    assert_eq!(mem.r(INTERVALO_LIST + (count - 1) * 8), 1, "stock tail value");
    let second = mem.r(INTERVALO_LIST + 8);

    // Apply the ceiling patch.
    assert_eq!(mem.r(INTERVALO_LIST), INTERVALO_OLD);
    mem.w(INTERVALO_LIST, INTERVALO_NEW);

    // HOLE: the head is now 9999, but the very next cell is still 998 and the
    // list is otherwise byte-for-byte unchanged (still 999 cells to sentinel).
    assert_eq!(mem.r(INTERVALO_LIST), INTERVALO_NEW, "patched head");
    assert_eq!(mem.r(INTERVALO_LIST + 8), second, "cell[1] unchanged (=998)");
    assert_eq!(second, 998, "cell[1] is 998");
    assert_eq!(
        mem.r(INTERVALO_LIST + (count - 1) * 8),
        1,
        "tail still 1 (no cells inserted)"
    );
    assert_eq!(
        mem.r(INTERVALO_LIST + count * 8),
        LIST_SENTINEL,
        "sentinel still at the same index (no cells inserted)"
    );
    // Enumeration post-patch = 9999, 998, 997, ... 1  => HOLE confirmed.
}

/// The bracketing patch rewrites exactly the col2 word that a `retCol=3` lookup
/// of row2 returns, and nothing else; the pointer table binds this list to the
/// resolver. Layout + binding are proven here; "col2 consumed" follows from the
/// resolver's verified disassembly (module docs).
fn check_bracketing(mem: &mut dyn Mem) {
    // Table shape: three rows then the all-0xffff terminator.
    assert_eq!(mem.r(ISO_BKT_TABLE), 0, "row0.col0");
    assert_eq!(mem.r(ISO_BKT_TABLE + 4), LIST_SENTINEL, "row0.col1");
    assert_eq!(mem.r(ISO_BKT_TABLE + 0x10), 1, "row1.col0");
    assert_eq!(mem.r(ISO_BKT_TABLE + 0x20), 2, "row2.col0");
    assert_eq!(mem.r(ISO_BKT_TABLE + 0x24), LIST_SENTINEL, "row2.col1");
    assert_eq!(mem.r(ISO_BKT_TABLE + 0x28), ISO_BKT_OLD, "row2.col2 == patch target");
    assert_eq!(ISO_BKT_TABLE + 0x28, ISO_BKT_COL2_ROW2, "col2 offset identity");
    assert_eq!(mem.r(ISO_BKT_TABLE + 0x2c), 3, "row2.col3");
    for off in 0..4 {
        assert_eq!(
            mem.r(ISO_BKT_TABLE + 0x30 + off * 4),
            TERMINATOR,
            "terminator word {off}"
        );
    }

    // The resolver reaches this table through pointer-table[id=0x216].
    assert_eq!(
        RESOLVER_POINTER_TABLE + ISO_BKT_ID * 4,
        0x00AE_7E14,
        "pointer-table slot address for id 0x216"
    );
    assert_eq!(
        mem.r(RESOLVER_POINTER_TABLE + ISO_BKT_ID * 4),
        ISO_BKT_TABLE as u32,
        "pointer-table[0x216] binds the resolver to ISO_BKT_TABLE"
    );

    // Apply the col2 remap and confirm it touches only that word.
    assert_eq!(mem.r(ISO_BKT_COL2_ROW2), ISO_BKT_OLD);
    mem.w(ISO_BKT_COL2_ROW2, ISO_BKT_NEW);
    assert_eq!(mem.r(ISO_BKT_COL2_ROW2), ISO_BKT_NEW, "row2.col2 remapped 3->6");
    assert_eq!(mem.r(ISO_BKT_TABLE + 0x20), 2, "row2.col0 unchanged");
    assert_eq!(mem.r(ISO_BKT_TABLE + 0x24), LIST_SENTINEL, "row2.col1 unchanged");
    assert_eq!(mem.r(ISO_BKT_TABLE + 0x2c), 3, "row2.col3 unchanged");
    assert_eq!(mem.r(ISO_BKT_TABLE + 0x30), TERMINATOR, "terminator intact");
    // retCol=3 reads [base + rowindex*16 + 8] = this word => col2 consumed.
}

/// Offline leg: reconstruct the stock section and prove both list semantics.
#[test]
fn list_semantics_offline() {
    let Some((library, files)) = library_and_update() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY to a library holding {FIRMWARE}");
        return;
    };
    let update = files.update.bytes();
    let (base, image) = reconstruct_section(&library, update);
    let mut mem = Section { base, image };
    check_intervalometer(&mut mem);
    // Reconstruct again so the bracketing check starts from pristine stock.
    let (base, image) = reconstruct_section(&library, update);
    let mut mem = Section { base, image };
    check_bracketing(&mut mem);
}

fn request() -> Request {
    Request {
        policy: ExecutionPolicy::Interactive,
        ..Request::new(BODY, FirmwareChoice::Named(FIRMWARE.into()))
    }
}

/// In-RAM leg: boot until the firmware is resident, then prove both list
/// semantics directly in emulated DRAM through the camera API. Active only once
/// a bootable xt1-552 base exists; otherwise it reports the gap and returns.
#[test]
fn list_semantics_in_emulated_ram() {
    let Some((library, _files)) = library_and_update() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY to a library holding {FIRMWARE}");
        return;
    };
    let mut opened = match open_unbooted(&library, request()) {
        Ok(opened) => opened,
        Err(error) => {
            eprintln!(
                "skipped in-RAM leg: xt1-552 cannot be constructed in the emulator yet ({}); \
                 the offline leg covers the list semantics meanwhile",
                error.detail
            );
            return;
        }
    };
    opened.release_holds().expect("release boot holds");
    let _ = fujimod_emulator_boot::to_rec(opened.session_mut(), RESIDENT_INSTRUCTIONS)
        .expect("run the stock loader");

    // Both lists are resident with their stock bytes, and both patches land and
    // touch only the expected words in real emulated DRAM.
    let mut mem = Board(&opened);
    check_intervalometer(&mut mem);
    check_bracketing(&mut mem);
}
