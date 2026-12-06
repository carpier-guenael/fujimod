//! Apply a MODS.BIN to a connected X-T1 over the clean exr2-query-heap path.
//!
//!   mod_apply_run MODS.BIN (--dry-run | --probe | --commit) [--firmware ID]
//!
//! Device selection: FUJIMOD_USB_DEVICE = "<bus_id>-<port_chain hex>" (as in
//! flash_backup). The camera must be in normal/debug mode with debug access
//! unlocked. A mode flag is MANDATORY — nothing is written without one.
//!
//!   --dry-run  Qualify, then debug-READ every word and report whether its
//!              stock value matches `old`. NO writes. Safe preview: confirms
//!              the camera is in the expected stock state and the query-heap
//!              read path works.
//!   --probe    MICRO-VALIDATION. Applies exactly ONE idempotent word (old==new)
//!              from the file — a functional no-op — to exercise the full live
//!              mechanics (qualify, debug write, callback-invoked cache) with
//!              zero effect. Run this and confirm success BEFORE --commit.
//!   --commit   Apply every patch in the file (Target::Code: full I-cache
//!              maintenance, a safe superset for the mixed code+data set).
//!
//! Unverified on X-T1 hardware (see mod_apply_live): direct invocation of the
//! cache routines without a bootstrap trampoline, and the void-status policy
//! for cache run() calls. --probe is the first real test of both.
use fujimod_catalog::ReferenceCatalog;
use fujimod_usb::{
    connection::{self, Connection, DeviceFilter, TransferOptions},
    ff80::commands::memory::DebugMemoryLimits,
};
use fujimod_workflows::{
    Limits,
    mod_apply::{self, QueryHeap, Target},
    mod_apply_live::LiveQueryHeap,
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
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let path = args
        .first()
        .filter(|a| !a.starts_with("--"))
        .ok_or("Usage: mod_apply_run MODS.BIN (--dry-run | --probe | --commit) [--firmware ID]")?;
    let modes: Vec<Mode> = args
        .iter()
        .filter_map(|a| match a.as_str() {
            "--dry-run" => Some(Mode::DryRun),
            "--probe" => Some(Mode::Probe),
            "--commit" => Some(Mode::Commit),
            _ => None,
        })
        .collect();
    if modes.len() != 1 {
        return Err("Exactly one mode flag required: --dry-run | --probe | --commit".into());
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

    let selected = ReferenceCatalog::bundled()?.resolve_firmware(&firmware_id)?;
    let bulk = selected.bulk.ok_or("missing bulk facts")?;
    let execution = selected.execution.ok_or("missing execution facts")?;

    // --- Device selection (mirrors flash_backup) ---
    let device_key = std::env::var("FUJIMOD_USB_DEVICE").ok();
    if device_key.is_none() && std::env::var("FUJIMOD_USB_PROXY_URL").is_err() {
        return Err("Select FUJIMOD_USB_DEVICE or FUJIMOD_USB_PROXY_URL".into());
    }
    let devices: Vec<_> = connection::discover(DeviceFilter::Diagnostic)
        .await?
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
        return Err("Expected exactly one selected diagnostic camera".into());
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
    let limits = Limits {
        memory: DebugMemoryLimits {
            read: NonZeroU32::new(256).unwrap(),
            write: NonZeroU32::new(256).unwrap(),
        },
        configuration: NonZeroU32::new(256).unwrap(),
    };

    let mut live = LiveQueryHeap::new(&mut session, &bulk, &execution, limits);

    match mode {
        Mode::DryRun => {
            println!("[dry-run] qualifying (read-only)…");
            live.qualify().await.map_err(|e| e.0)?;
            let mut ok = 0usize;
            let mut bad = 0usize;
            for word in &mods.words {
                let raw = live.read(word.address, 4).await.map_err(|e| e.0)?;
                let found = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if found == word.old {
                    ok += 1;
                } else {
                    bad += 1;
                    println!(
                        "  MISMATCH {:#010x}: stock={:#010x} expected old={:#010x} (new would be {:#010x})",
                        word.address, found, word.old, word.new
                    );
                }
            }
            println!("[dry-run] {ok} word(s) match stock `old`, {bad} mismatch. No writes performed.");
            if bad != 0 {
                live.finish().await.map_err(|e| e.0)?;
                return Err("stock mismatch — do NOT --commit until resolved".into());
            }
        }
        Mode::Probe => {
            let one = mods
                .words
                .iter()
                .find(|w| w.old == w.new)
                .ok_or("no idempotent (old==new) word in MODS.BIN to probe with")?;
            println!(
                "[probe] applying ONE idempotent word {:#010x} ({:#010x} -> {:#010x}) — functional no-op",
                one.address, one.old, one.new
            );
            let single = ModsBin {
                version: mods.version,
                words: vec![one.clone()],
                payloads: Vec::new(),
            };
            let report = mod_apply::apply(&mut live, &execution, &single, Target::Data).await?;
            println!("[probe] OK: {report:?} — query-heap write + cache path works on hardware.");
        }
        Mode::Commit => {
            println!(
                "[commit] applying ALL {} word(s) + {} payload(s) (Target::Code)…",
                mods.words.len(),
                mods.payloads.len()
            );
            let report = mod_apply::apply(&mut live, &execution, &mods, Target::Code).await?;
            println!("[commit] OK: {report:?}");
        }
    }

    live.finish().await.map_err(|e| e.0)?;
    println!("done.");
    Ok(())
}
