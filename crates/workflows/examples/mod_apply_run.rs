//! Apply a MODS.BIN to a connected X-T1 over the hardware-proven vtable-hook
//! path (see [`fujimod_workflows::mod_apply_vtable`]).
//!
//!   mod_apply_run MODS.BIN (--dry-run | --probe | --commit) [--firmware ID]
//!
//! Device selection: FUJIMOD_USB_DEVICE = "<bus_id>-<port_chain hex>" (as in
//! flash_backup). The camera must be in normal/debug mode with debug access
//! unlocked. A mode flag is MANDATORY — nothing is written without one. The
//! MODS.BIN must carry a vtable-hook execution section (built by
//! `mods_bin_build`); its firmware addresses drive the hook.
//!
//!   --dry-run  Qualify, then debug-READ every word and report whether its
//!              stock value matches `old`. NO writes. Safe preview.
//!   --probe    MICRO-VALIDATION. Runs the full hook + stub + signature path for
//!              exactly ONE idempotent word (old==new) — a functional no-op — to
//!              confirm the mechanism works on this body with zero effect. Run
//!              this and confirm success BEFORE --commit.
//!   --commit   Apply every word patch in one stub execution (the stub does the
//!              writes and the D-clean + I-invalidate itself, in the firmware's
//!              CPU context — the only coherent way to patch CODE).
//!
//! This path does NOT invoke any firmware routine: the query-heap invoke tried
//! before (mod_apply_live) hung the camera. Here a position-independent stub is
//! published at a guarded vtable slot and run once by Research(0x10), exactly as
//! tools/deploy-ram-mods.js does.
use fujimod_catalog::ReferenceCatalog;
use fujimod_usb::{
    connection::{self, Connection, DeviceFilter, TransferOptions},
    ff80::commands::memory::DebugMemoryLimits,
};
use fujimod_workflows::{
    Limits,
    mod_apply_vtable::{LiveVtable, VtableDevice, VtableMode, apply_vtable},
    mods_bin::ModsBin,
};
use std::{fs, num::NonZeroU32, time::Duration};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    futures_lite::future::block_on(run())
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    DryRun,
    Probe,
    Commit,
    Status,
}

fn label(mode: Mode) -> &'static str {
    match mode {
        Mode::DryRun => "dry-run",
        Mode::Probe => "probe",
        Mode::Commit => "commit",
        Mode::Status => "status",
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let path = args
        .first()
        .filter(|a| !a.starts_with("--"))
        .ok_or("Usage: mod_apply_run MODS.BIN (--dry-run | --probe | --commit | --status) [--firmware ID]")?;
    let modes: Vec<Mode> = args
        .iter()
        .filter_map(|a| match a.as_str() {
            "--dry-run" => Some(Mode::DryRun),
            "--probe" => Some(Mode::Probe),
            "--commit" => Some(Mode::Commit),
            "--status" => Some(Mode::Status),
            _ => None,
        })
        .collect();
    if modes.len() != 1 {
        return Err("Exactly one mode flag required: --dry-run | --probe | --commit | --status".into());
    }
    let mode = modes[0];
    let firmware_id = args
        .iter()
        .position(|a| a == "--firmware")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| "xt1-552".to_owned());

    let mods = ModsBin::decode(&fs::read(path)?).map_err(|e| format!("MODS.BIN decode: {e}"))?;
    println!(
        "MODS.BIN: {} word(s), {} payload(s)",
        mods.words.len(),
        mods.payloads.len()
    );

    // The vtable-hook path needs only the bulk facts (camera identity + debug
    // access); the execution facts ride in the MODS.BIN itself.
    let selected = ReferenceCatalog::bundled()?.resolve_firmware(&firmware_id)?;
    let bulk = selected.bulk.ok_or("missing bulk facts")?;
    if mods.execution.is_none() {
        return Err("MODS.BIN has no vtable-hook execution section (rebuild with mods_bin_build)".into());
    }

    // --- Device selection (mirrors flash_backup). FUJIMOD_USB_DEVICE is an
    // optional disambiguator; with a single diagnostic camera it is not needed. ---
    let device_key = std::env::var("FUJIMOD_USB_DEVICE").ok();
    let all = connection::discover(DeviceFilter::Diagnostic).await?;
    eprintln!("[discover] {} diagnostic device(s) visible:", all.len());
    for d in &all {
        let ports = d
            .port_chain()
            .iter()
            .map(|p| format!("{p:02x}"))
            .collect::<String>();
        eprintln!("  {}-{ports}", d.bus_id());
    }
    let devices: Vec<_> = all
        .into_iter()
        .filter(|d| {
            device_key.as_ref().is_none_or(|key| {
                let ports = d
                    .port_chain()
                    .iter()
                    .map(|p| format!("{p:02x}"))
                    .collect::<String>();
                *key == format!("{}-{ports}", d.bus_id())
            })
        })
        .collect();
    if devices.len() != 1 {
        return Err(format!(
            "Expected exactly one selected diagnostic camera, found {}. \
             If 0: close the dev-server browser tab (it holds the WebUSB claim) \
             and confirm the X-T1 is connected in debug mode. \
             If >1: set FUJIMOD_USB_DEVICE to one of the listed keys.",
            devices.len()
        )
        .into());
    }
    let interfaces = connection::interfaces(&devices[0]).await?;
    if interfaces.len() != 1 {
        return Err("Expected one diagnostic interface".into());
    }
    let connection = Connection::open(
        &devices[0],
        interfaces[0],
        TransferOptions {
            timeout: Duration::from_secs(10),
            max_reply_bytes: NonZeroU32::new(1024 * 1024).unwrap(),
        },
    )
    .await?;
    connection.set_tool("MODS.BIN apply".into());
    let mut session = connection.begin_session(None).await?;
    // The X-T1 (xt1-552) debug memory path returns at most 248 data bytes per
    // read: a 256-byte request yields a 284-byte reply (36 header + 248), which
    // the strict decoder rejects as ReplyLength { expected: 292, actual: 284 }.
    // 64 is the value proven on this body by the JS diagnostic scripts; the
    // chunker splits every range (e.g. the 624-byte bulk_query_selector code
    // check) into 64-byte reads, so nothing exceeds the camera's buffer. Writes
    // are capped the same way so future payload writes stay within the receive
    // buffer; the per-word patches are 4 bytes regardless.
    let limits = Limits {
        memory: DebugMemoryLimits {
            read: NonZeroU32::new(64).unwrap(),
            write: NonZeroU32::new(64).unwrap(),
        },
        configuration: NonZeroU32::new(256).unwrap(),
    };

    let mut live = LiveVtable::new(&mut session, &bulk, limits);
    println!("[{}] qualifying (camera identity + debug access)…", label(mode));
    live.qualify().await.map_err(|e| e.0)?;

    // --status: read every word and classify stock / applied / other. Read-only;
    // it does not run the applier, so it works even when the camera is already
    // patched (which --dry-run and --commit refuse).
    if mode == Mode::Status {
        let mut applied = 0usize;
        let mut stock = 0usize;
        let mut other = 0usize;
        for word in &mods.words {
            let raw = live.read(word.address, 4).await.map_err(|e| e.0)?;
            let found = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let tag = if found == word.new {
                applied += 1;
                "APPLIED"
            } else if found == word.old {
                stock += 1;
                "stock  "
            } else {
                other += 1;
                "OTHER  "
            };
            println!(
                "  {tag} {:#010x}: found={found:#010x} old={:#010x} new={:#010x}",
                word.address, word.old, word.new
            );
        }
        println!("[status] {applied} applied, {stock} stock, {other} other (of {})", mods.words.len());
        let finish = live.finish().await.map_err(|e| e.0);
        if let Err(error) = session.close().await {
            eprintln!("[warn] session close failed: {error}");
        }
        finish?;
        println!("done.");
        return Ok(());
    }

    let vtable_mode = match mode {
        Mode::DryRun => VtableMode::DryRun,
        Mode::Probe => VtableMode::Probe,
        Mode::Commit => VtableMode::Commit,
        Mode::Status => unreachable!("handled above"),
    };
    let result = apply_vtable(&mut live, &mods, vtable_mode).await;

    // Always re-verify the configuration flags, then end the diagnostic session
    // cleanly (C4 + release), whatever the apply returned. Without the explicit
    // close the camera holds the session until it notices the USB handle drop,
    // so a quick second run fails with SessionAlreadyOpen.
    let finish = live.finish().await.map_err(|e| e.0);
    if let Err(error) = session.close().await {
        eprintln!("[warn] session close failed: {error}");
    }
    let report = result?;
    finish?;

    match mode {
        Mode::DryRun => println!(
            "[dry-run] {} word(s) match stock `old`. No writes performed.",
            report.words_verified
        ),
        Mode::Probe => println!(
            "[probe] OK: one idempotent word run through the hook ({} verified). \
             Vtable-hook stub + signature path works on hardware.",
            report.words_verified
        ),
        Mode::Commit => println!(
            "[commit] OK: {} word(s) verified, {} applied via one stub execution.",
            report.words_verified, report.patches_written
        ),
        Mode::Status => unreachable!("handled above"),
    }
    println!("done.");
    Ok(())
}
