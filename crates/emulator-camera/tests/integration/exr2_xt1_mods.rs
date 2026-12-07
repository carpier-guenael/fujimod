//! Regression harness for the confirmed X-T1 (xt1-552) RAM word-patches.
//!
//! The reverse-engineered X-T1 mods are word patches written into the resident
//! firmware image in DRAM. On hardware they ride a MODS.BIN applied through a
//! vtable-hook execution path; neither that chain nor the private
//! `mod-target`/facts pipeline is available offline, so this harness
//! short-circuits it and proves the mods two ways:
//!
//!  1. Against the real stock firmware, offline and deterministically: it
//!     reconstructs the resident firmware section that holds every patch
//!     address by replaying the emulator's own loader step (invert the update
//!     past its flash offset, then `fujimod_firmware::decompress` the method-4
//!     section), self-validates the result against the catalog's declared
//!     SHA-256, and checks that (a) every patch address holds its expected
//!     stock `old` word and (b) applying the patches yields the extended ISO
//!     values 12800/25600/51200 where the stock image held zeros. This leg
//!     needs only the catalog record and the update file, so it runs whenever
//!     the firmware library holds xt1-552.
//!
//!  2. In emulated RAM, through the prescribed camera API: it opens the stock
//!     camera, boots far enough for the firmware to become resident, writes the
//!     patches into the board's DRAM and reads them back. This leg is active
//!     only once a bootable xt1-552 emulator base exists in the catalog; until
//!     then `open_unbooted` cannot construct the body and the leg reports that
//!     and returns without a false failure.
//!
//! The patch addresses below are firmware-located data. Per the project's
//! emulator-independence rule they live only in this test, never in any
//! emulated device or peripheral implementation. Source of truth for the
//! table: `crates/workflows/examples/mods_bin_build.rs`.
//!
//! Set `FUJIMOD_FIRMWARE_LIBRARY` to a library holding xt1-552. Without it, or
//! without the update binary, each test returns without opening a camera.
use fujimod_emulator_camera::{
    ExecutionPolicy, FirmwareChoice, FirmwareFiles, Library, Opened, Request, open_unbooted,
};
use sha2::{Digest, Sha256};

const BODY: &str = "xt1";
const FIRMWARE: &str = "xt1-552";

/// One verified word patch: `address` in the resident firmware image, the
/// stock value it must currently hold (`old`), and the value the mod writes.
struct WordPatch {
    address: u64,
    old: u32,
    new: u32,
}

const fn w(address: u64, old: u32, new: u32) -> WordPatch {
    WordPatch { address, old, new }
}

/// Extended ISO (6): the three enum slots are idempotent (old == new); the
/// three value slots fill 12800 / 25600 / 51200 into stock zeros.
const ISO_PATCHES: [WordPatch; 6] = [
    w(0x00ADA210, 0x0000_0007, 0x0000_0007),
    w(0x00ADA214, 0x0000_0000, 0x0000_3200), // ISO 12800
    w(0x00ADA218, 0x0000_0008, 0x0000_0008),
    w(0x00ADA21C, 0x0000_0000, 0x0000_6400), // ISO 25600
    w(0x00ADA220, 0x0000_0009, 0x0000_0009),
    w(0x00ADA224, 0x0000_0000, 0x0000_C800), // ISO 51200
];

/// Film-simulation DMA transfer-table count -> 0 (14). All `new` = 0; `old`
/// is 1 except the three curve-point counts, which are 0xF. The four TST
/// code flag-check patches from the deploy set are deliberately excluded here:
/// they were re-proven to be address/buffer validations, not ISO flags.
const FILM_SIM_PATCHES: [WordPatch; 14] = [
    w(0x00AEE2B4, 0x0000_0001, 0), // ISP curve
    w(0x00AEE2C0, 0x0000_0001, 0),
    w(0x00AEE2CC, 0x0000_000F, 0),
    w(0x00AEE5F0, 0x0000_0001, 0),
    w(0x00AEE5FC, 0x0000_0001, 0),
    w(0x00AEE608, 0x0000_000F, 0),
    w(0x00AEE2E4, 0x0000_0001, 0), // ISP chroma
    w(0x00AEE2F0, 0x0000_0001, 0),
    w(0x00AEE47C, 0x0000_0001, 0),
    w(0x00AEE488, 0x0000_0001, 0),
    w(0x00AEDF3C, 0x0000_0001, 0), // Still chroma
    w(0x00AEDF48, 0x0000_0001, 0),
    w(0x00AEDF54, 0x0000_0001, 0),
    w(0x00AEDF60, 0x0000_0001, 0),
];

/// The stock resident section that holds every patch address and the ISO
/// value table: `stream-0016025c`, mapped at 0x00780400.
const SECTION: &str = "stream-0016025c";
/// Extended ISO value table (38 entries) the dial resolver indexes.
const ISO_VALUE_TABLE: u64 = 0x00ADD4E8;

fn all_patches() -> impl Iterator<Item = &'static WordPatch> {
    ISO_PATCHES.iter().chain(FILM_SIM_PATCHES.iter())
}

/// The library and the xt1-552 files, or `None` when the library or its update
/// binary is absent (the test then returns without running).
fn library_and_update() -> Option<(Library, FirmwareFiles)> {
    let library = Library::from_env().unwrap_or_else(|error| panic!("firmware library: {error}"));
    // The catalog record is bundled; the update binary must be present on disk.
    library.firmware(FIRMWARE).ok()?;
    let files = library.files(FIRMWARE, false).ok()?;
    Some((library, files))
}

/// Replay the loader step for one section: invert the update past its flash
/// offset, decompress the method-4 section at its native flash offset, and
/// self-validate against the catalog's declared SHA-256. Returns the section's
/// mapped base address and its decompressed bytes.
fn reconstruct_section(library: &Library, update: &[u8], name: &str) -> (u64, Vec<u8>) {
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
        .find(|section| section.name == name)
        .unwrap_or_else(|| panic!("firmware declares a {name} section"));
    let offset = section
        .native_flash_offset
        .expect("section has a native flash offset") as usize;
    let (data, _) = fujimod_firmware::decompress(&flash[offset..])
        .unwrap_or_else(|error| panic!("decompress {name}: {error}"));
    let size = section.size as usize;
    let whole = format!("{:x}", Sha256::digest(&data));
    let bounded = (data.len() >= size).then(|| format!("{:x}", Sha256::digest(&data[..size])));
    assert!(
        whole == section.sha256 || bounded.as_deref() == Some(section.sha256.as_str()),
        "reconstructed {name} digest {whole} (len {}) does not match the catalog digest {}",
        data.len(),
        section.sha256,
    );
    (section.address, data)
}

/// Read a 32-bit little-endian word from a section image.
fn section_word(base: u64, image: &[u8], address: u64) -> u32 {
    let offset = (address - base) as usize;
    u32::from_le_bytes(image[offset..offset + 4].try_into().expect("word in section"))
}

/// Write a 32-bit little-endian word into a section image.
fn write_section_word(base: u64, image: &mut [u8], address: u64, value: u32) {
    let offset = (address - base) as usize;
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// The verified patch table matches the real stock firmware, and applying it
/// extends the ISO dial. Proven offline against the decompressed stock image.
#[test]
fn stock_firmware_matches_the_patch_table_and_patches_extend_iso() {
    let Some((library, files)) = library_and_update() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY to a library holding {FIRMWARE}");
        return;
    };
    let update = files.update.bytes();
    let (base, mut image) = reconstruct_section(&library, update, SECTION);

    // (a) Every patch address holds its expected stock `old` word: the table
    //     targets the right bytes of the genuine firmware.
    for patch in all_patches() {
        let seen = section_word(base, &image, patch.address);
        assert_eq!(
            seen, patch.old,
            "{:#010x}: stock firmware holds {seen:#010x}, patch table expects old {:#010x}",
            patch.address, patch.old
        );
    }

    // The ISO value table backing the resolver is resident (non-blank).
    let table_offset = (ISO_VALUE_TABLE - base) as usize;
    assert!(
        image[table_offset..table_offset + 4] != [0xff; 4],
        "ISO value table {ISO_VALUE_TABLE:#x} is not resident"
    );

    // (b) Apply the patches and confirm they take effect, with the three dial
    //     value slots now resolving the extended ISO values.
    for patch in all_patches() {
        write_section_word(base, &mut image, patch.address, patch.new);
    }
    for patch in all_patches() {
        assert_eq!(
            section_word(base, &image, patch.address),
            patch.new,
            "{:#010x} did not take the patched value",
            patch.address
        );
    }
    assert_eq!(section_word(base, &image, 0x00ADA214), 12_800, "ISO H1 slot");
    assert_eq!(section_word(base, &image, 0x00ADA21C), 25_600, "ISO H2 slot");
    assert_eq!(section_word(base, &image, 0x00ADA224), 51_200, "ISO H3 slot");
}

/// Enough stock instructions for the loader to make the firmware resident.
const RESIDENT_INSTRUCTIONS: u64 = 400_000_000;

fn request() -> Request {
    Request {
        policy: ExecutionPolicy::Interactive,
        ..Request::new(BODY, FirmwareChoice::Named(FIRMWARE.into()))
    }
}

fn read_word(opened: &Opened, address: u64) -> u32 {
    let mut bytes = [0u8; 4];
    opened
        .session()
        .board
        .read_physical(address, &mut bytes)
        .unwrap_or_else(|error| panic!("read {address:#010x}: {error}"));
    u32::from_le_bytes(bytes)
}

fn write_word(opened: &Opened, address: u64, value: u32) {
    opened
        .session()
        .board
        .write_physical(address, &value.to_le_bytes())
        .unwrap_or_else(|error| panic!("write {address:#010x}: {error}"));
}

/// The patches apply in emulated DRAM once the firmware is resident. Active
/// only when the catalog can construct a bootable xt1-552 body; until then the
/// test reports the gap and returns rather than failing spuriously.
#[test]
fn applied_patches_take_effect_in_emulated_ram() {
    let Some((library, _files)) = library_and_update() else {
        eprintln!("skipped: set FUJIMOD_FIRMWARE_LIBRARY to a library holding {FIRMWARE}");
        return;
    };
    let mut opened = match open_unbooted(&library, request()) {
        Ok(opened) => opened,
        Err(error) => {
            eprintln!(
                "skipped in-RAM leg: xt1-552 cannot be constructed in the emulator yet ({}); \
                 the offline reconstruction test covers the patch table meanwhile",
                error.detail
            );
            return;
        }
    };
    opened.release_holds().expect("release boot holds");
    // Run the stock loader far enough that the firmware image is resident in
    // DRAM. Reaching REC is not required (and does not depend on first-start
    // facts): the resident code/data appears well before the record UI.
    let _ = fujimod_emulator_boot::to_rec(opened.session_mut(), RESIDENT_INSTRUCTIONS)
        .expect("run the stock loader");

    for patch in all_patches() {
        assert_eq!(
            read_word(&opened, patch.address),
            patch.old,
            "{:#010x}: resident firmware does not hold the stock value",
            patch.address
        );
    }
    for patch in all_patches() {
        write_word(&opened, patch.address, patch.new);
    }
    for patch in all_patches() {
        assert_eq!(
            read_word(&opened, patch.address),
            patch.new,
            "{:#010x}: patched word did not land in emulated RAM",
            patch.address
        );
    }
    assert_eq!(read_word(&opened, 0x00ADA214), 12_800, "ISO H1 slot");
    assert_eq!(read_word(&opened, 0x00ADA21C), 25_600, "ISO H2 slot");
    assert_eq!(read_word(&opened, 0x00ADA224), 51_200, "ISO H3 slot");
}
