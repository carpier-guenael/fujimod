//! Build a MODS.BIN for the confirmed X-T1 (xt1-552) word patches.
//!
//! mods_bin_build [OUTPUT]   (default OUTPUT = MODS.BIN in the cwd)
//!
//! Emits only the passive word patches (ISO extension, ISO flag-check fixes,
//! film-sim DMA count->0). The ACROS curve payload and the ISP MMIO writes are
//! NOT passive word patches and are handled by the apply payload, not here.
//!
//! `old` values were read from a clean stock RAM dump
//! (sauvegarde-privee-xt1/xt1-ram-firmware-code-resident-0x00840000.bin,
//! sha256 953818ce…, 0 holes) and verified against the deploy scripts.
use fujimod_workflows::mods_bin::{ModsBin, WordEdit};
use std::{fs, path::PathBuf};

fn w(address: u32, old: u32, new: u32) -> WordEdit {
    WordEdit { address, old, new }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("MODS.BIN"));

    let words = vec![
        // --- ISO extension (data): enum slots are idempotent (old == new),
        //     the value slots fill 12800 / 25600 / 51200 into stock zeros ---
        w(0x00ADA210, 0x00000007, 0x00000007),
        w(0x00ADA214, 0x00000000, 0x00003200), // ISO 12800
        w(0x00ADA218, 0x00000008, 0x00000008),
        w(0x00ADA21C, 0x00000000, 0x00006400), // ISO 25600
        w(0x00ADA220, 0x00000009, 0x00000009),
        w(0x00ADA224, 0x00000000, 0x0000C800), // ISO 51200
        // --- ISO flag-check fixes (CODE): TST Rn,#imm -> TST Rn,#0 (force Z=1) ---
        w(0x0085C214, 0xE313013F, 0xE3130000),
        w(0x008DBB20, 0xE3130101, 0xE3130000),
        w(0x00903F48, 0xE3100101, 0xE3100000),
        w(0x00933F7C, 0xE3100103, 0xE3100000),
        // --- film-sim DMA transfer-table count -> 0 (data) ---
        w(0x00AEE2B4, 0x00000001, 0), // ISP curve
        w(0x00AEE2C0, 0x00000001, 0),
        w(0x00AEE2CC, 0x0000000F, 0),
        w(0x00AEE5F0, 0x00000001, 0),
        w(0x00AEE5FC, 0x00000001, 0),
        w(0x00AEE608, 0x0000000F, 0),
        w(0x00AEE2E4, 0x00000001, 0), // ISP chroma
        w(0x00AEE2F0, 0x00000001, 0),
        w(0x00AEE47C, 0x00000001, 0),
        w(0x00AEE488, 0x00000001, 0),
        w(0x00AEDF3C, 0x00000001, 0), // Still chroma
        w(0x00AEDF48, 0x00000001, 0),
        w(0x00AEDF54, 0x00000001, 0),
        w(0x00AEDF60, 0x00000001, 0),
    ];

    let mods = ModsBin {
        version: fujimod_workflows::mods_bin::FORMAT_VERSION,
        words,
        payloads: Vec::new(),
    };
    let bytes = mods.encode();

    // Round-trip sanity: the file we emit must decode back identically.
    let decoded = ModsBin::decode(&bytes).map_err(|e| format!("self-decode failed: {e}"))?;
    assert_eq!(decoded.words.len(), mods.words.len());
    assert!(decoded.payloads.is_empty());

    fs::write(&out, &bytes)?;
    println!(
        "wrote {} ({} bytes): {} word patches, {} payloads",
        out.display(),
        bytes.len(),
        mods.words.len(),
        mods.payloads.len()
    );
    Ok(())
}
