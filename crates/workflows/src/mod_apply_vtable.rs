//! Apply a MODS.BIN to an X-T1 over the hardware-proven vtable-hook path.
//!
//! This is the execution mechanism proven on the body by
//! `tools/deploy-ram-mods.js`, and it replaces the query-heap invoke path (see
//! [`crate::mod_apply_live`]) which **hung the camera** on hardware: invoking a
//! stock firmware routine (a cache op) directly through the query callback
//! never returned. Here, nothing invokes a firmware routine. Instead a tiny
//! position-independent stub ([`crate::mod_stub`]) that carries the patch table
//! and does its own cache maintenance is uploaded to free DRAM, published at a
//! firmware vtable slot, and run once by a diagnostic `Research` call — exactly
//! the sequence that works on the X-T1.
//!
//! The firmware-located facts (vtable slot, stock pointer, Research tag, the two
//! free-DRAM scratch addresses, and the signature value) travel as data in the
//! file's [`VtableHook`] execution section, not in any catalog `*.generated.*`
//! file and not in the stub's code.
//!
//! Safety: every read-only gate runs before the first write, and the one write
//! that could wedge the session — publishing the stub at the slot, then firing
//! `Research` — is guarded by first confirming the slot still holds `stock_fn`.
//! If it does not, nothing is published and nothing is fired. After the fire the
//! slot is always restored before the signature is checked.
//!
//! The applier talks to the device only through [`VtableDevice`], so a unit test
//! drives it over a scripted session with no USB. [`LiveVtable`] is the one
//! concrete implementation, over a real [`fujimod_usb::ff80::Session`].

use crate::{
    Limits,
    bulk::{Access, check_identity},
    flash::exr2::{require_debug_access, verify_configuration_flags},
    mod_stub::{StubPatch, build_stub},
    mods_bin::{ModsBin, VtableHook},
};
use fujimod_catalog_bulk::FirmwareBulk;
use fujimod_usb::ff80::{
    Session,
    commands::diagnostic::{CommandStatus, DiagnosticTag},
};

/// A transport-level failure surfaced by a [`VtableDevice`] implementation.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{0}")]
pub struct DeviceError(pub String);

impl From<&str> for DeviceError {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}
impl From<String> for DeviceError {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Which stage of the dry-run → probe → commit progression to run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VtableMode {
    /// Read-only: confirm every word still holds its `old` value. No execution.
    DryRun,
    /// Micro-validation: run the full hook + stub + signature path for exactly
    /// one idempotent (`old == new`) word — a functional no-op.
    Probe,
    /// Apply every word patch in one stub execution.
    Commit,
}

/// What a successful [`apply_vtable`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VtableReport {
    /// Words whose live `old` value was confirmed before any write.
    pub words_verified: usize,
    /// Patches carried by the executed stub (`0` for a dry-run).
    pub patches_written: usize,
    /// Whether the stub was uploaded and run.
    pub executed: bool,
}

/// Why [`apply_vtable`] refused or failed. Every variant except the final
/// `Device`/`Signature` ones is raised before anything is written or run.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum VtableError {
    #[error("MODS.BIN has no vtable-hook execution section")]
    MissingExecution,
    #[error("the vtable-hook path does not yet handle payloads ({0} present)")]
    PayloadsUnsupported(usize),
    #[error("no idempotent (old == new) word to probe with")]
    NoIdempotentWord,
    #[error("word at {address:#010x} holds {found:#010x}, expected old {expected:#010x}")]
    StockMismatch {
        address: u32,
        expected: u32,
        found: u32,
    },
    #[error("stub readback at {0:#010x} differs from what was written")]
    StubReadback(u32),
    #[error("vtable slot {slot:#010x} holds {found:#010x}, not stock {expected:#010x}; refusing")]
    SlotNotStock {
        slot: u32,
        expected: u32,
        found: u32,
    },
    #[error("stub did not run: signature at {addr:#010x} is {found:#010x}, expected {expected:#010x}")]
    SignatureMismatch {
        addr: u32,
        expected: u32,
        found: u32,
    },
    #[error("short read at {addr:#010x}: {len} byte(s)")]
    ShortRead { addr: u32, len: usize },
    #[error(transparent)]
    Device(#[from] DeviceError),
}

/// The three device operations the vtable-hook applier needs. Each maps to one
/// proven stock primitive: a direct debug read, a direct debug write, and a
/// diagnostic `Research` call. Addresses are 32-bit: the EXR II core is.
#[allow(async_fn_in_trait)] // internal seam + test mock; never spawned across threads.
pub trait VtableDevice {
    async fn read(&mut self, address: u32, len: u32) -> Result<Vec<u8>, DeviceError>;
    async fn write(&mut self, address: u32, bytes: &[u8]) -> Result<(), DeviceError>;
    /// Fire `Research(tag)`, which calls whatever the hooked vtable slot holds.
    async fn research(&mut self, tag: u32) -> Result<(), DeviceError>;
}

async fn read_u32<D: VtableDevice>(device: &mut D, address: u32) -> Result<u32, VtableError> {
    let bytes = device.read(address, 4).await?;
    let word: [u8; 4] = bytes
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .ok_or(VtableError::ShortRead {
            addr: address,
            len: bytes.len(),
        })?;
    Ok(u32::from_le_bytes(word))
}

/// Confirm the live word at each patch address still holds its `old` value.
/// Returns the count verified, or the first mismatch.
async fn verify_words<D: VtableDevice>(
    device: &mut D,
    mods: &ModsBin,
) -> Result<usize, VtableError> {
    for word in &mods.words {
        let found = read_u32(device, word.address).await?;
        if found != word.old {
            return Err(VtableError::StockMismatch {
                address: word.address,
                expected: word.old,
                found,
            });
        }
    }
    Ok(mods.words.len())
}

/// Upload the stub for `patches`, run it once through the guarded vtable hook,
/// and confirm the signature. Leaves the slot restored to `stock_fn`.
async fn execute<D: VtableDevice>(
    device: &mut D,
    exec: &VtableHook,
    patches: &[StubPatch],
) -> Result<(), VtableError> {
    let stub = build_stub(patches, exec.signature_value, exec.signature_addr);

    // Upload the stub to free DRAM and confirm it landed byte-for-byte. A
    // non-writable scratch region is caught here, before anything is run.
    device.write(exec.stub_scratch, &stub).await?;
    if device.read(exec.stub_scratch, stub.len() as u32).await? != stub {
        return Err(VtableError::StubReadback(exec.stub_scratch));
    }

    // Clear the signature slot so a stale value cannot masquerade as success.
    device
        .write(exec.signature_addr, &0u32.to_le_bytes())
        .await?;

    // Guard: only hook the slot if it still holds the stock pointer. This is
    // the check that keeps a wrong slot / wrong mode from freezing the body.
    let slot = read_u32(device, exec.vtable_slot).await?;
    if slot != exec.stock_fn {
        return Err(VtableError::SlotNotStock {
            slot: exec.vtable_slot,
            expected: exec.stock_fn,
            found: slot,
        });
    }

    // Publish the stub, fire it, then ALWAYS restore the slot — even if the
    // fire itself errored — so the camera is never left hooked.
    device
        .write(exec.vtable_slot, &exec.stub_scratch.to_le_bytes())
        .await?;
    let fired = device.research(exec.research_tag).await;
    let restored = device
        .write(exec.vtable_slot, &exec.stock_fn.to_le_bytes())
        .await;
    fired?;
    restored?;

    // The stub writes the signature as its last act; its presence proves it ran
    // to completion in the firmware's own CPU context.
    let signature = read_u32(device, exec.signature_addr).await?;
    if signature != exec.signature_value {
        return Err(VtableError::SignatureMismatch {
            addr: exec.signature_addr,
            expected: exec.signature_value,
            found: signature,
        });
    }
    Ok(())
}

/// Apply `mods` to `device` for the given `mode`. All read-only gates run before
/// the first write. The caller is responsible for having qualified the device
/// (camera identity + debug access) first.
pub async fn apply_vtable<D: VtableDevice>(
    device: &mut D,
    mods: &ModsBin,
    mode: VtableMode,
) -> Result<VtableReport, VtableError> {
    let exec = mods.execution.ok_or(VtableError::MissingExecution)?;
    if !mods.payloads.is_empty() {
        return Err(VtableError::PayloadsUnsupported(mods.payloads.len()));
    }

    match mode {
        VtableMode::DryRun => {
            let words_verified = verify_words(device, mods).await?;
            Ok(VtableReport {
                words_verified,
                patches_written: 0,
                executed: false,
            })
        }
        VtableMode::Probe => {
            let one = mods
                .words
                .iter()
                .find(|w| w.old == w.new)
                .ok_or(VtableError::NoIdempotentWord)?;
            // Verify just the probed word's stock value, then run the full path
            // with exactly that one no-op patch.
            let found = read_u32(device, one.address).await?;
            if found != one.old {
                return Err(VtableError::StockMismatch {
                    address: one.address,
                    expected: one.old,
                    found,
                });
            }
            execute(
                device,
                &exec,
                &[StubPatch {
                    address: one.address,
                    value: one.new,
                }],
            )
            .await?;
            Ok(VtableReport {
                words_verified: 1,
                patches_written: 1,
                executed: true,
            })
        }
        VtableMode::Commit => {
            let words_verified = verify_words(device, mods).await?;
            let patches: Vec<StubPatch> = mods
                .words
                .iter()
                .map(|w| StubPatch {
                    address: w.address,
                    value: w.new,
                })
                .collect();
            execute(device, &exec, &patches).await?;
            Ok(VtableReport {
                words_verified,
                patches_written: patches.len(),
                executed: true,
            })
        }
    }
}

// ───────────────────────── live wiring over a real session ─────────────────

fn fault<E: std::fmt::Display>(error: E) -> DeviceError {
    DeviceError(error.to_string())
}

/// A [`VtableDevice`] over a live EXR II diagnostic session. Construction does
/// no I/O; call [`qualify`](LiveVtable::qualify) before applying, and
/// [`finish`](LiveVtable::finish) after, to bracket the configuration-flag check
/// exactly as `flash::exr2` does.
pub struct LiveVtable<'a> {
    session: &'a mut Session,
    bulk: &'a FirmwareBulk,
    limits: Limits,
    flags: Option<[u8; 2]>,
}

impl<'a> LiveVtable<'a> {
    pub fn new(session: &'a mut Session, bulk: &'a FirmwareBulk, limits: Limits) -> Self {
        Self {
            session,
            bulk,
            limits,
            flags: None,
        }
    }

    /// Require existing debug access and confirm the camera identity, recording
    /// the configuration flags to re-verify in [`finish`](Self::finish).
    pub async fn qualify(&mut self) -> Result<(), DeviceError> {
        let flags = require_debug_access(self.session, self.limits)
            .await
            .map_err(fault)?;
        check_identity(self.session, self.bulk)
            .await
            .map_err(fault)?;
        self.flags = Some(flags);
        Ok(())
    }

    /// Re-verify the configuration flags observed at qualification.
    pub async fn finish(self) -> Result<(), DeviceError> {
        if let Some(before) = self.flags {
            verify_configuration_flags(self.session, self.limits, before)
                .await
                .map_err(fault)?;
        }
        Ok(())
    }

    fn access(&mut self) -> Access<'_> {
        Access {
            session: self.session,
            limits: self.limits,
        }
    }
}

impl VtableDevice for LiveVtable<'_> {
    async fn read(&mut self, address: u32, len: u32) -> Result<Vec<u8>, DeviceError> {
        self.access()
            .raw(u64::from(address), u64::from(len))
            .await
            .map_err(fault)
    }

    async fn write(&mut self, address: u32, bytes: &[u8]) -> Result<(), DeviceError> {
        self.access()
            .write(u64::from(address), bytes)
            .await
            .map_err(fault)
    }

    async fn research(&mut self, tag: u32) -> Result<(), DeviceError> {
        let reply = self
            .session
            .diagnostic_query(DiagnosticTag::Research(tag))
            .await
            .map_err(fault)?;
        match reply.status {
            CommandStatus::Success => Ok(()),
            CommandStatus::DeviceError { primary, secondary } => Err(DeviceError(format!(
                "Research({tag:#x}) returned device error {primary:#x}/{secondary:#x}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bulk::tests::{diagnostic, info, limits, opened, read, write};
    use crate::mods_bin::{ModsBin, WordEdit};
    use fujimod_usb::testing::{Exchange as E, Script};
    use fujimod_usb::ff80::commands::configuration::{
        ConfigurationLocation, ConfigurationView, ReadConfiguration,
    };
    use futures_lite::future::block_on;

    const SLOT: u32 = 0x0175_CBC8;
    const STOCK_FN: u32 = 0x010E_95B4;
    const TAG: u32 = 0x10;
    const SCRATCH: u32 = 0x6010_0000;
    const SIG_ADDR: u32 = 0x6030_0000;
    const SIG_VALUE: u32 = 0xDEAD_BEEF;

    fn hook() -> VtableHook {
        VtableHook {
            vtable_slot: SLOT,
            stock_fn: STOCK_FN,
            research_tag: TAG,
            stub_scratch: SCRATCH,
            signature_addr: SIG_ADDR,
            signature_value: SIG_VALUE,
        }
    }

    fn config_read(offset: u32, value: u8) -> Vec<E> {
        let request = ReadConfiguration::new(
            ConfigurationLocation {
                view: ConfigurationView::Ram,
                page: 0,
                offset,
            },
            std::num::NonZeroU32::MIN,
            limits().configuration,
        )
        .unwrap()
        .encode();
        let mut reply = request[..36].to_vec();
        reply.push(value);
        crate::bulk::tests::exchange(request, reply)
    }

    /// require_debug_access (config 0xa3, 0xf7 = 1) + check_identity (X-M5/2.06).
    fn qualify_steps() -> Vec<E> {
        let mut steps = config_read(0xa3, 1);
        steps.extend(config_read(0xf7, 1));
        steps.extend(info(4, "X-M5"));
        steps.extend(info(8, "2.06"));
        steps
    }

    /// Direct memory read/write chunk at the 64-byte test limit, matching how
    /// `bulk::Access` splits a span larger than `limits().memory`.
    fn write_chunked(at: u32, bytes: &[u8]) -> Vec<E> {
        let mut steps = Vec::new();
        let mut off = 0;
        while off < bytes.len() {
            let n = (bytes.len() - off).min(64);
            steps.extend(write(at + off as u32, &bytes[off..off + n]));
            off += n;
        }
        steps
    }
    fn read_chunked(at: u32, bytes: &[u8]) -> Vec<E> {
        let mut steps = Vec::new();
        let mut off = 0;
        while off < bytes.len() {
            let n = (bytes.len() - off).min(64);
            steps.extend(read(at + off as u32, &bytes[off..off + n]));
            off += n;
        }
        steps
    }

    /// The exchanges of one `execute` with the given stub bytes and patches.
    fn execute_steps(stub: &[u8]) -> Vec<E> {
        let mut steps = write_chunked(SCRATCH, stub); // upload stub
        steps.extend(read_chunked(SCRATCH, stub)); // readback verify
        steps.extend(write(SIG_ADDR, &0u32.to_le_bytes())); // clear signature
        steps.extend(read(SLOT, &STOCK_FN.to_le_bytes())); // slot guard: stock
        steps.extend(write(SLOT, &SCRATCH.to_le_bytes())); // publish stub
        steps.extend(diagnostic(0x450006, TAG, 0)); // Research(0x10) -> Success
        steps.extend(write(SLOT, &STOCK_FN.to_le_bytes())); // restore slot
        steps.extend(read(SIG_ADDR, &SIG_VALUE.to_le_bytes())); // signature present
        steps
    }

    fn bulk() -> FirmwareBulk {
        crate::bulk::tests::query_camera()
    }

    fn mods_with(words: Vec<WordEdit>) -> ModsBin {
        ModsBin {
            version: crate::mods_bin::FORMAT_VERSION,
            words,
            payloads: Vec::new(),
            execution: Some(hook()),
        }
    }

    #[test]
    fn dry_run_verifies_every_word_and_runs_nothing() {
        let words = vec![
            WordEdit { address: 0x00AD_A210, old: 0x7, new: 0x7 },
            WordEdit { address: 0x0085_C214, old: 0xE313_013F, new: 0xE313_0000 },
        ];
        let mut steps = qualify_steps();
        steps.extend(read(0x00AD_A210, &0x7u32.to_le_bytes()));
        steps.extend(read(0x0085_C214, &0xE313_013Fu32.to_le_bytes()));
        let (mut session, script) = opened(steps);
        let bulk = bulk();
        let mut device = LiveVtable::new(&mut session, &bulk, limits());
        block_on(device.qualify()).unwrap();
        let mods = mods_with(words);
        let report = block_on(apply_vtable(&mut device, &mods, VtableMode::DryRun)).unwrap();
        assert_eq!(report.words_verified, 2);
        assert!(!report.executed);
        assert_eq!(script.remaining(), 0);
    }

    #[test]
    fn dry_run_reports_the_first_mismatch() {
        let words = vec![WordEdit { address: 0x00AD_A210, old: 0x7, new: 0x7 }];
        let mut steps = qualify_steps();
        steps.extend(read(0x00AD_A210, &0x9u32.to_le_bytes())); // not 0x7
        let (mut session, script) = opened(steps);
        let bulk = bulk();
        let mut device = LiveVtable::new(&mut session, &bulk, limits());
        block_on(device.qualify()).unwrap();
        let mods = mods_with(words);
        let err = block_on(apply_vtable(&mut device, &mods, VtableMode::DryRun)).unwrap_err();
        assert!(matches!(err, VtableError::StockMismatch { found: 0x9, .. }));
        assert_eq!(script.remaining(), 0);
    }

    #[test]
    fn probe_runs_one_idempotent_word_through_the_guarded_hook() {
        let words = vec![
            WordEdit { address: 0x00AD_A210, old: 0x7, new: 0x7 }, // idempotent
            WordEdit { address: 0x0085_C214, old: 0xE313_013F, new: 0xE313_0000 },
        ];
        let stub = build_stub(
            &[StubPatch { address: 0x00AD_A210, value: 0x7 }],
            SIG_VALUE,
            SIG_ADDR,
        );
        let mut steps = qualify_steps();
        steps.extend(read(0x00AD_A210, &0x7u32.to_le_bytes())); // verify probed word
        steps.extend(execute_steps(&stub));
        steps.extend(config_read(0xa3, 1)); // finish() re-verifies the flags
        steps.extend(config_read(0xf7, 1));
        let (mut session, script) = opened(steps);
        let bulk = bulk();
        let mut device = LiveVtable::new(&mut session, &bulk, limits());
        block_on(device.qualify()).unwrap();
        let mods = mods_with(words);
        let report = block_on(apply_vtable(&mut device, &mods, VtableMode::Probe)).unwrap();
        assert_eq!(report.patches_written, 1);
        assert!(report.executed);
        block_on(device.finish_check(&script));
    }

    #[test]
    fn commit_applies_all_words_in_one_stub_run() {
        let words = vec![
            WordEdit { address: 0x00AD_A210, old: 0x7, new: 0x7 },
            WordEdit { address: 0x00AD_A214, old: 0x0, new: 0x3200 },
        ];
        let patches: Vec<StubPatch> = words
            .iter()
            .map(|w| StubPatch { address: w.address, value: w.new })
            .collect();
        let stub = build_stub(&patches, SIG_VALUE, SIG_ADDR);
        let mut steps = qualify_steps();
        steps.extend(read(0x00AD_A210, &0x7u32.to_le_bytes()));
        steps.extend(read(0x00AD_A214, &0x0u32.to_le_bytes()));
        steps.extend(execute_steps(&stub));
        let (mut session, script) = opened(steps);
        let bulk = bulk();
        let mut device = LiveVtable::new(&mut session, &bulk, limits());
        block_on(device.qualify()).unwrap();
        let mods = mods_with(words);
        let report = block_on(apply_vtable(&mut device, &mods, VtableMode::Commit)).unwrap();
        assert_eq!(report.words_verified, 2);
        assert_eq!(report.patches_written, 2);
        assert_eq!(script.remaining(), 0);
    }

    #[test]
    fn execute_refuses_when_the_slot_is_not_stock() {
        let words = vec![WordEdit { address: 0x00AD_A210, old: 0x7, new: 0x7 }];
        let stub = build_stub(
            &[StubPatch { address: 0x00AD_A210, value: 0x7 }],
            SIG_VALUE,
            SIG_ADDR,
        );
        let mut steps = qualify_steps();
        steps.extend(read(0x00AD_A210, &0x7u32.to_le_bytes()));
        steps.extend(write_chunked(SCRATCH, &stub));
        steps.extend(read_chunked(SCRATCH, &stub));
        steps.extend(write(SIG_ADDR, &0u32.to_le_bytes()));
        steps.extend(read(SLOT, &0xBAD0_BAD0u32.to_le_bytes())); // slot NOT stock
        let (mut session, script) = opened(steps);
        let bulk = bulk();
        let mut device = LiveVtable::new(&mut session, &bulk, limits());
        block_on(device.qualify()).unwrap();
        let mods = mods_with(words);
        let err = block_on(apply_vtable(&mut device, &mods, VtableMode::Probe)).unwrap_err();
        assert!(matches!(err, VtableError::SlotNotStock { found: 0xBAD0_BAD0, .. }));
        assert_eq!(script.remaining(), 0); // nothing published, nothing fired
    }

    #[test]
    fn missing_execution_section_is_refused() {
        let (mut session, _script) = opened(Vec::new());
        let bulk = bulk();
        let mut device = LiveVtable::new(&mut session, &bulk, limits());
        let mods = ModsBin::new(); // no execution section
        let err = block_on(apply_vtable(&mut device, &mods, VtableMode::DryRun)).unwrap_err();
        assert_eq!(err, VtableError::MissingExecution);
    }

    // Small helper so a passing test still asserts the script was fully consumed
    // after `finish` (which itself issues no exchanges here).
    impl LiveVtable<'_> {
        async fn finish_check(self, script: &Script) {
            self.finish().await.unwrap();
            assert_eq!(script.remaining(), 0);
        }
    }
}
