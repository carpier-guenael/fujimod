//! Applies a decoded [`ModsBin`] patch set to a live EXR II camera over the
//! stock debug / query-heap primitives.
//!
//! This is the host-side *applier*: it owns the safety gates (verify stock code
//! first, verify each word's `old` before writing `new`, verify a payload's
//! replaced span before overwriting it) and the cache maintenance that makes a
//! code patch coherent. It performs no SD I/O and defines no CLI.
//!
//! # Device seam
//!
//! The applier never names a firmware address of its own and never talks to a
//! transport directly. Every target address comes from the caller's
//! [`FirmwareExecution`] catalog facts (`mechanism.allocation`, `mechanism.cache`,
//! `mechanism.code_checks`, `code_alias`) or from the [`ModsBin`] being applied.
//! All memory traffic goes through the [`QueryHeap`] trait, so a test can stand
//! in a recording mock and the hardware path can wrap the proven primitives:
//!
//! | [`QueryHeap`] method | Production mapping (not implemented here) |
//! |----------------------|-------------------------------------------|
//! | [`qualify`](QueryHeap::qualify) | `bulk::Qualified::prepare` + the debug-access check `flash::exr2` does |
//! | [`read`](QueryHeap::read)       | `reader.access.raw(address, len)` |
//! | [`write`](QueryHeap::write)     | `bulk::Access::write` (the applier reads back itself) |
//! | [`run`](QueryHeap::run)         | `flash::exr2`'s private `Query::invoke` of a stock routine |
//! | [`allocate`](QueryHeap::allocate) / [`release`](QueryHeap::release) | `Query::invoke` of the heap `allocate`/`release` entries |
//!
//! Those primitives (`bulk::Qualified`, `callback::{write, CallbackLease}`,
//! `flash::exr2::Query`) are concrete over `fujimod_usb::ff80::Session`, not a
//! trait, so a unit-mockable applier cannot drive them without either scripted
//! USB sessions or a trait refactor of `bulk`/`callback`. This narrow seam
//! avoids both: the production adapter is a thin wrapper to add alongside the
//! (later) SD/CLI layer. See the crate module `callback` and `flash::exr2`.
//!
//! # Cache maintenance
//!
//! A bare debug write is not instruction-cache coherent. For a [`Target::Code`]
//! patch the applier replicates `flash::exr2::Query::sync` exactly — data clean
//! -> data barrier -> instruction invalidate -> data barrier -> instruction
//! barrier — using the four `mechanism.cache` addresses. A [`Target::Data`]
//! patch still issues a data clean + data barrier so the write reaches memory.
//! The host cannot tell from an address alone whether a region is executed, so
//! the caller classifies the patch set; [`Target::Code`] is the safe default and
//! the one the confirmed X-T1 ISO patch uses.

use crate::mods_bin::{ModsBin, Payload, WordEdit};
use fujimod_catalog_execution::{
    CacheSynchronization, ExecutionMechanism, FirmwareExecution, HeapAllocation,
};
use sha2::{Digest, Sha256};

/// A transport-level failure surfaced by a [`QueryHeap`] implementation.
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

/// Whether the written regions are instruction memory (needs full I-cache
/// maintenance) or data (needs only a D-cache clean to reach memory).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Code,
    Data,
}

/// The device operations the applier needs, each mapping to one proven stock
/// primitive (see the module docs). Addresses are 32-bit: the EXR II core is.
#[allow(async_fn_in_trait)] // internal seam + test mock; never spawned across threads.
pub trait QueryHeap {
    /// Qualify a bulk / debug-memory session (camera identity, stock code,
    /// debug access), as `flash::exr2` does before any write.
    async fn qualify(&mut self) -> Result<(), DeviceError>;
    /// Debug-read `len` bytes at `address`.
    async fn read(&mut self, address: u32, len: u32) -> Result<Vec<u8>, DeviceError>;
    /// Debug-write `bytes` at `address` (no readback; the applier reads back).
    async fn write(&mut self, address: u32, bytes: &[u8]) -> Result<(), DeviceError>;
    /// Invoke the stock routine at `entry` through the published query callback.
    async fn run(&mut self, entry: u32) -> Result<(), DeviceError>;
    /// Allocate `size` bytes of executable heap; returns its base, or `0` on a
    /// confirmed allocation failure.
    async fn allocate(&mut self, size: u32) -> Result<u32, DeviceError>;
    /// Release an allocation previously returned by [`allocate`](Self::allocate).
    async fn release(&mut self, base: u32) -> Result<(), DeviceError>;
}

/// What [`apply`] changed on success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApplyReport {
    pub words_written: usize,
    pub payloads_written: usize,
    /// The cache maintenance performed, or `None` when nothing was written.
    pub synced: Option<Target>,
}

/// Why [`apply`] or [`upload_code`] refused or failed. Any precondition failure
/// (`Catalog`, `StockMismatch`, `WordMismatch`, `PayloadHashMismatch`) is
/// raised before the first write, so those never leave a half-applied state.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ApplyError {
    #[error("invalid execution facts: {0}")]
    Catalog(String),
    #[error("address {0:#x} is beyond the 32-bit EXR II core")]
    Address(u64),
    #[error("stock code differs at check {0:?}")]
    StockMismatch(String),
    #[error("word at {address:#010x} holds {found:#010x}, expected {expected:#010x}")]
    WordMismatch {
        address: u32,
        expected: u32,
        found: u32,
    },
    #[error("payload at {address:#010x} does not match its replaced-span hash")]
    PayloadHashMismatch { address: u32 },
    #[error("write readback differs at {address:#010x}")]
    Readback { address: u32 },
    #[error("executable reservation at {address:#010x} is not zero-filled")]
    Reservation { address: u32 },
    #[error("query-heap allocation of {size} byte(s) failed")]
    AllocationFailed { size: u32 },
    #[error(transparent)]
    Device(#[from] DeviceError),
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&<[u8; 32]>::from(Sha256::digest(bytes)))
}

/// Narrow a catalog `u64` address to the 32-bit core, or fail cleanly.
fn narrow(address: u64) -> Result<u32, ApplyError> {
    u32::try_from(address).map_err(|_| ApplyError::Address(address))
}

/// Narrow a catalog byte count to a `u32` length.
fn narrow_len(size: u64) -> Result<u32, ApplyError> {
    u32::try_from(size).map_err(|_| ApplyError::Address(size))
}

/// Borrow the EXR II query-heap mechanism from validated execution facts.
fn mechanism(
    execution: &FirmwareExecution,
) -> Result<(&HeapAllocation, &CacheSynchronization), ApplyError> {
    execution.validate().map_err(ApplyError::Catalog)?;
    let ExecutionMechanism::Exr2QueryHeap {
        allocation, cache, ..
    } = &execution.mechanism;
    Ok((allocation, cache))
}

/// Verify every stock `code_check` by reading its bytes through the uncached
/// alias and comparing the SHA-256 to the catalog digest.
async fn verify_stock<D: QueryHeap>(
    device: &mut D,
    execution: &FirmwareExecution,
) -> Result<(), ApplyError> {
    let ExecutionMechanism::Exr2QueryHeap { code_checks, .. } = &execution.mechanism;
    for check in code_checks {
        let address = narrow(check.address | execution.code_alias)?;
        let bytes = device.read(address, narrow_len(check.size)?).await?;
        if sha256_hex(&bytes) != check.sha256 {
            return Err(ApplyError::StockMismatch(check.name.clone()));
        }
    }
    Ok(())
}

/// Read the four bytes at each word's address and require they equal `old`.
/// This read-only pass runs for every word before any write, so a mismatch
/// aborts with no write performed (no half-applied state).
async fn verify_words<D: QueryHeap>(
    device: &mut D,
    words: &[WordEdit],
) -> Result<(), ApplyError> {
    for edit in words {
        let found = u32::from_le_bytes(device.read(edit.address, 4).await?.try_into().map_err(
            |_| DeviceError("debug read returned the wrong length".to_owned()),
        )?);
        if found != edit.old {
            return Err(ApplyError::WordMismatch {
                address: edit.address,
                expected: edit.old,
                found,
            });
        }
    }
    Ok(())
}

/// Hash-verify the replaced span of every payload that carries a `replaces`
/// digest, before any write.
async fn verify_payloads<D: QueryHeap>(
    device: &mut D,
    payloads: &[Payload],
) -> Result<(), ApplyError> {
    for payload in payloads {
        if let Some(expected) = &payload.replaces {
            let len = narrow_len(payload.bytes.len() as u64)?;
            let span = device.read(payload.address, len).await?;
            if sha256_hex(&span) != hex(expected) {
                return Err(ApplyError::PayloadHashMismatch {
                    address: payload.address,
                });
            }
        }
    }
    Ok(())
}

/// Write `bytes` at `address`, then read them back and require they match.
async fn write_verified<D: QueryHeap>(
    device: &mut D,
    address: u32,
    bytes: &[u8],
) -> Result<(), ApplyError> {
    device.write(address, bytes).await?;
    if device.read(address, bytes.len() as u32).await? != bytes {
        return Err(ApplyError::Readback { address });
    }
    Ok(())
}

/// Replicate `flash::exr2::Query::sync`: clean -> barrier -> invalidate ->
/// barrier -> instruction barrier for code, or clean -> barrier for data.
async fn maintain_cache<D: QueryHeap>(
    device: &mut D,
    cache: &CacheSynchronization,
    target: Target,
) -> Result<(), ApplyError> {
    let data_clean = narrow(cache.data_clean)?;
    let data_barrier = narrow(cache.data_barrier)?;
    device.run(data_clean).await?;
    device.run(data_barrier).await?;
    if target == Target::Code {
        device.run(narrow(cache.instruction_invalidate)?).await?;
        device.run(data_barrier).await?;
        device.run(narrow(cache.instruction_barrier)?).await?;
    }
    Ok(())
}

/// Apply a decoded [`ModsBin`] to a live camera through `device`.
///
/// Order: qualify, verify stock code, verify every word's `old` and every
/// payload's replaced span (all read-only), then write the words and payloads
/// in place, then maintain the cache for `target`. Returns [`ApplyReport`].
///
/// `target` classifies the written regions for cache maintenance (see the
/// module docs). An empty [`ModsBin`] qualifies, verifies stock, and reports
/// `synced: None`.
pub async fn apply<D: QueryHeap>(
    device: &mut D,
    execution: &FirmwareExecution,
    mods: &ModsBin,
    target: Target,
) -> Result<ApplyReport, ApplyError> {
    let (_, cache) = mechanism(execution)?;

    // 1. Qualify, 2. verify stock FIRST, 3+4. verify every precondition.
    device.qualify().await?;
    verify_stock(device, execution).await?;
    verify_words(device, &mods.words).await?;
    verify_payloads(device, &mods.payloads).await?;

    // Only now, with every gate passed, does the first write happen.
    for edit in &mods.words {
        write_verified(device, edit.address, &edit.new.to_le_bytes()).await?;
    }
    for payload in &mods.payloads {
        write_verified(device, payload.address, &payload.bytes).await?;
    }

    let wrote = !mods.words.is_empty() || !mods.payloads.is_empty();
    if wrote {
        maintain_cache(device, cache, target).await?;
    }

    Ok(ApplyReport {
        words_written: mods.words.len(),
        payloads_written: mods.payloads.len(),
        synced: wrote.then_some(target),
    })
}

/// Place executable `image` into a freshly allocated query-heap region and make
/// it coherent, mirroring `callback::Arena::upload` semantics.
///
/// Allocates `image.len()` bytes, requires the reservation reads back
/// zero-filled, writes the image, verifies the readback, then runs the full
/// code cache-maintenance sequence. Returns the region base. The caller
/// [`release`](QueryHeap::release)s it when the published code is no longer live.
pub async fn upload_code<D: QueryHeap>(
    device: &mut D,
    execution: &FirmwareExecution,
    image: &[u8],
) -> Result<u32, ApplyError> {
    let (_, cache) = mechanism(execution)?;
    device.qualify().await?;
    verify_stock(device, execution).await?;

    let size = narrow_len(image.len() as u64)?;
    let base = device.allocate(size).await?;
    if base == 0 {
        return Err(ApplyError::AllocationFailed { size });
    }
    if device.read(base, size).await?.iter().any(|&byte| byte != 0) {
        return Err(ApplyError::Reservation { address: base });
    }
    write_verified(device, base, image).await?;
    maintain_cache(device, cache, Target::Code).await?;
    Ok(base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mods_bin::{ModsBin, Payload, WordEdit};
    use fujimod_catalog_bulk::CodeCheck;
    use fujimod_catalog_execution::{
        CacheSynchronization, Configuration, EXECUTION_SCHEMA_URI, ExecutionMechanism,
        FirmwareExecution, HeapAllocation,
    };
    use futures_lite::future::block_on;
    use std::collections::BTreeMap;

    const CODE_ALIAS: u32 = 0x4000_0000;
    const DATA_CLEAN: u64 = 0x100;
    const INSTRUCTION_INVALIDATE: u64 = 0x200;
    const DATA_BARRIER: u64 = 0x300;
    const INSTRUCTION_BARRIER: u64 = 0x400;
    const ALLOCATE: u64 = 0x500;
    const RELEASE: u64 = 0x504;
    const STOCK_ADDR: u64 = 0x1000;

    /// A recording stand-in for a qualified query-heap session. It serves canned
    /// reads from one backing store shared by the cached and uncached aliases,
    /// records every write and every stock-routine invocation in order, and can
    /// be told to fail a specific step.
    struct MockDevice {
        mem: BTreeMap<u32, u8>,
        writes: Vec<(u32, Vec<u8>)>,
        runs: Vec<u32>,
        allocations: Vec<u32>,
        releases: Vec<u32>,
        qualified: bool,
        alloc_base: u32,
    }

    impl MockDevice {
        fn new() -> Self {
            Self {
                mem: BTreeMap::new(),
                writes: Vec::new(),
                runs: Vec::new(),
                allocations: Vec::new(),
                releases: Vec::new(),
                qualified: false,
                alloc_base: 0,
            }
        }
        fn physical(address: u32) -> u32 {
            address & !CODE_ALIAS
        }
        /// Seed canned bytes without recording a write (cached/uncached share).
        fn seed(&mut self, address: u32, bytes: &[u8]) {
            let base = Self::physical(address);
            for (index, &byte) in bytes.iter().enumerate() {
                self.mem.insert(base + index as u32, byte);
            }
        }
    }

    impl QueryHeap for MockDevice {
        async fn qualify(&mut self) -> Result<(), DeviceError> {
            self.qualified = true;
            Ok(())
        }
        async fn read(&mut self, address: u32, len: u32) -> Result<Vec<u8>, DeviceError> {
            let base = Self::physical(address);
            (0..len)
                .map(|offset| {
                    self.mem
                        .get(&(base + offset))
                        .copied()
                        .ok_or_else(|| DeviceError(format!("unmapped read at {:#x}", base + offset)))
                })
                .collect()
        }
        async fn write(&mut self, address: u32, bytes: &[u8]) -> Result<(), DeviceError> {
            self.writes.push((address, bytes.to_vec()));
            self.seed(address, bytes);
            Ok(())
        }
        async fn run(&mut self, entry: u32) -> Result<(), DeviceError> {
            self.runs.push(entry);
            Ok(())
        }
        async fn allocate(&mut self, size: u32) -> Result<u32, DeviceError> {
            self.allocations.push(size);
            if self.alloc_base != 0 {
                // A fresh reservation reads back zero-filled.
                self.seed(self.alloc_base, &vec![0u8; size as usize]);
            }
            Ok(self.alloc_base)
        }
        async fn release(&mut self, base: u32) -> Result<(), DeviceError> {
            self.releases.push(base);
            Ok(())
        }
    }

    /// Execution facts with one small stock code check whose digest matches the
    /// bytes the test seeds at `STOCK_ADDR`.
    fn execution(stock: &[u8]) -> FirmwareExecution {
        FirmwareExecution {
            schema_uri: EXECUTION_SCHEMA_URI.to_owned(),
            schema: 1,
            id: "xt1-552-execution".to_owned(),
            firmware_id: "xt1-552".to_owned(),
            product: "X-T1".to_owned(),
            internal_version: "2.39".to_owned(),
            code_alias: u64::from(CODE_ALIAS),
            mechanism: ExecutionMechanism::Exr2QueryHeap {
                allocation: HeapAllocation {
                    allocate: ALLOCATE,
                    release: RELEASE,
                    configuration: Configuration::Pointer { address: 0x600 },
                },
                cache: CacheSynchronization {
                    data_clean: DATA_CLEAN,
                    instruction_invalidate: INSTRUCTION_INVALIDATE,
                    data_barrier: DATA_BARRIER,
                    instruction_barrier: INSTRUCTION_BARRIER,
                },
                code_checks: vec![CodeCheck {
                    name: "exr2_execution_0".to_owned(),
                    address: STOCK_ADDR,
                    size: stock.len() as u64,
                    sha256: sha256_hex(stock),
                }],
            },
        }
    }

    /// A device seeded with matching stock bytes at the uncached alias.
    fn ready_device(stock: &[u8]) -> MockDevice {
        let mut device = MockDevice::new();
        device.seed(STOCK_ADDR as u32 | CODE_ALIAS, stock);
        device
    }

    const ISO_H1: u32 = 0x00AD_A210;
    const ISO_H2: u32 = 0x00AD_A214;

    #[test]
    fn happy_path_verifies_old_writes_new_and_syncs_code() {
        let stock = b"stock-routine-32";
        let mut device = ready_device(stock);
        // The confirmed X-T1 ISO patch: two words currently holding zero.
        device.seed(ISO_H1, &0u32.to_le_bytes());
        device.seed(ISO_H2, &0u32.to_le_bytes());
        let mods = ModsBin {
            version: 1,
            words: vec![
                WordEdit {
                    address: ISO_H1,
                    old: 0,
                    new: 0x7,
                },
                WordEdit {
                    address: ISO_H2,
                    old: 0,
                    new: 0x3200,
                },
            ],
            payloads: Vec::new(),
            execution: None,
        };
        let report = block_on(apply(&mut device, &execution(stock), &mods, Target::Code)).unwrap();
        assert_eq!(report.words_written, 2);
        assert_eq!(report.synced, Some(Target::Code));
        assert!(device.qualified);
        // New values written little-endian.
        assert_eq!(device.writes[0], (ISO_H1, 0x7u32.to_le_bytes().to_vec()));
        assert_eq!(device.writes[1], (ISO_H2, 0x3200u32.to_le_bytes().to_vec()));
    }

    #[test]
    fn code_patch_runs_the_full_sync_sequence_in_order() {
        let stock = b"stock-routine-32";
        let mut device = ready_device(stock);
        device.seed(ISO_H1, &0u32.to_le_bytes());
        let mods = ModsBin {
            version: 1,
            words: vec![WordEdit {
                address: ISO_H1,
                old: 0,
                new: 0x7,
            }],
            payloads: Vec::new(),
            execution: None,
        };
        block_on(apply(&mut device, &execution(stock), &mods, Target::Code)).unwrap();
        assert_eq!(
            device.runs,
            vec![
                DATA_CLEAN as u32,
                DATA_BARRIER as u32,
                INSTRUCTION_INVALIDATE as u32,
                DATA_BARRIER as u32,
                INSTRUCTION_BARRIER as u32,
            ]
        );
    }

    #[test]
    fn data_patch_cleans_and_barriers_but_does_not_invalidate() {
        let stock = b"stock-routine-32";
        let mut device = ready_device(stock);
        device.seed(0x8000, &[0, 0, 0, 0]);
        let mods = ModsBin {
            version: 1,
            words: vec![WordEdit {
                address: 0x8000,
                old: 0,
                new: 0x11,
            }],
            payloads: Vec::new(),
            execution: None,
        };
        block_on(apply(&mut device, &execution(stock), &mods, Target::Data)).unwrap();
        assert_eq!(device.runs, vec![DATA_CLEAN as u32, DATA_BARRIER as u32]);
    }

    #[test]
    fn empty_mods_qualifies_and_verifies_stock_without_writing_or_syncing() {
        let stock = b"stock-routine-32";
        let mut device = ready_device(stock);
        let report =
            block_on(apply(&mut device, &execution(stock), &ModsBin::new(), Target::Code)).unwrap();
        assert_eq!(report.synced, None);
        assert!(device.writes.is_empty());
        assert!(device.runs.is_empty());
    }

    #[test]
    fn aborts_when_a_code_check_fails() {
        let stock = b"stock-routine-32";
        let facts = execution(stock);
        // Device holds different stock bytes than the catalog digest expects.
        let mut device = ready_device(b"TAMPERED-ROUTINE");
        device.seed(ISO_H1, &0u32.to_le_bytes());
        let mods = ModsBin {
            version: 1,
            words: vec![WordEdit {
                address: ISO_H1,
                old: 0,
                new: 0x7,
            }],
            payloads: Vec::new(),
            execution: None,
        };
        let error = block_on(apply(&mut device, &facts, &mods, Target::Code)).unwrap_err();
        assert!(matches!(error, ApplyError::StockMismatch(name) if name == "exr2_execution_0"));
        assert!(device.writes.is_empty(), "no write after a stock mismatch");
    }

    #[test]
    fn aborts_on_word_old_mismatch_with_no_write() {
        let stock = b"stock-routine-32";
        let mut device = ready_device(stock);
        // First word matches; second holds a surprise value.
        device.seed(ISO_H1, &0u32.to_le_bytes());
        device.seed(ISO_H2, &0xDEAD_BEEFu32.to_le_bytes());
        let mods = ModsBin {
            version: 1,
            words: vec![
                WordEdit {
                    address: ISO_H1,
                    old: 0,
                    new: 0x7,
                },
                WordEdit {
                    address: ISO_H2,
                    old: 0,
                    new: 0x3200,
                },
            ],
            payloads: Vec::new(),
            execution: None,
        };
        let error = block_on(apply(&mut device, &execution(stock), &mods, Target::Code)).unwrap_err();
        assert_eq!(
            error,
            ApplyError::WordMismatch {
                address: ISO_H2,
                expected: 0,
                found: 0xDEAD_BEEF,
            }
        );
        // Verify-all-first: the matching first word is NOT written either.
        assert!(device.writes.is_empty(), "no half-applied state");
        assert!(device.runs.is_empty(), "no cache maintenance on abort");
    }

    #[test]
    fn payload_hash_verify_passes_then_writes() {
        let stock = b"stock-routine-32";
        let mut device = ready_device(stock);
        let old_span = vec![0xAAu8; 16];
        let new_bytes = vec![0x55u8; 16];
        device.seed(0x2_0000, &old_span);
        let mods = ModsBin {
            version: 1,
            words: Vec::new(),
            payloads: vec![Payload {
                address: 0x2_0000,
                bytes: new_bytes.clone(),
                replaces: Some(<[u8; 32]>::from(Sha256::digest(&old_span))),
            }],
            execution: None,
        };
        let report = block_on(apply(&mut device, &execution(stock), &mods, Target::Code)).unwrap();
        assert_eq!(report.payloads_written, 1);
        assert_eq!(device.writes, vec![(0x2_0000, new_bytes)]);
    }

    #[test]
    fn aborts_on_payload_hash_mismatch_with_no_write() {
        let stock = b"stock-routine-32";
        let mut device = ready_device(stock);
        // Seeded span differs from the digest the payload claims it replaces.
        device.seed(0x2_0000, &[0u8; 16]);
        let mods = ModsBin {
            version: 1,
            words: Vec::new(),
            payloads: vec![Payload {
                address: 0x2_0000,
                bytes: vec![0x55u8; 16],
                replaces: Some(<[u8; 32]>::from(Sha256::digest([0xAAu8; 16]))),
            }],
            execution: None,
        };
        let error = block_on(apply(&mut device, &execution(stock), &mods, Target::Code)).unwrap_err();
        assert_eq!(error, ApplyError::PayloadHashMismatch { address: 0x2_0000 });
        assert!(device.writes.is_empty());
    }

    #[test]
    fn upload_code_allocates_checks_zero_uploads_and_syncs() {
        let stock = b"stock-routine-32";
        let mut device = ready_device(stock);
        device.alloc_base = 0x30_0000;
        let image = vec![0xEFu8; 64];
        let base = block_on(upload_code(&mut device, &execution(stock), &image)).unwrap();
        assert_eq!(base, 0x30_0000);
        assert_eq!(device.allocations, vec![64]);
        assert_eq!(device.writes, vec![(0x30_0000, image)]);
        // Fresh code gets the full coherence sequence.
        assert_eq!(
            device.runs,
            vec![
                DATA_CLEAN as u32,
                DATA_BARRIER as u32,
                INSTRUCTION_INVALIDATE as u32,
                DATA_BARRIER as u32,
                INSTRUCTION_BARRIER as u32,
            ]
        );
    }

    #[test]
    fn upload_code_reports_allocation_failure() {
        let stock = b"stock-routine-32";
        let mut device = ready_device(stock);
        device.alloc_base = 0; // confirmed NULL allocation
        let error = block_on(upload_code(&mut device, &execution(stock), &[0xEFu8; 64])).unwrap_err();
        assert_eq!(error, ApplyError::AllocationFailed { size: 64 });
    }

    #[test]
    fn invalid_execution_facts_are_refused_before_any_traffic() {
        let stock = b"stock-routine-32";
        let mut facts = execution(stock);
        facts.schema = 2; // validate() rejects
        let mut device = ready_device(stock);
        let error =
            block_on(apply(&mut device, &facts, &ModsBin::new(), Target::Code)).unwrap_err();
        assert!(matches!(error, ApplyError::Catalog(_)));
        assert!(!device.qualified, "no session work on invalid facts");
    }
}
