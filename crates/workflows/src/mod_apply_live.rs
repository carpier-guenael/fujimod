//! Live wiring of the [`mod_apply`](crate::mod_apply) applier to a real camera.
//!
//! [`mod_apply`](crate::mod_apply) owns every safety gate and the cache
//! maintenance but talks to the device only through its
//! [`QueryHeap`](crate::mod_apply::QueryHeap) trait. This module is the one
//! concrete implementation of that trait over a live
//! [`fujimod_usb::ff80::Session`] for an EXR II body (X-T1, firmware `xt1-552`,
//! transport `exr2-query-heap`). It adds no new device logic: every exchange is
//! produced by the proven primitives in [`crate::bulk`], [`crate::callback`] and
//! [`crate::flash::exr2`].
//!
//! # Mapping (the 1:1 seam `mod_apply` documents)
//!
//! | [`QueryHeap`](crate::mod_apply::QueryHeap) method | Primitive reused here |
//! |---------------------------------------------------|-----------------------|
//! | `qualify` | [`require_debug_access`] + [`Qualified::prepare`] + build the [`Query`] exactly as [`flash::exr2`](crate::flash::exr2) does |
//! | `read`    | [`Access::raw`](crate::bulk) slow memory read |
//! | `write`   | [`Access::write`](crate::bulk) slow memory write (no readback; the applier reads back) |
//! | `run`     | [`Query::invoke`] of the cache routine, no argument, void success tolerated |
//! | `allocate` / `release` | [`Query::invoke`] of the heap `allocate` / `release` entry from the execution facts |
//!
//! The query callback facts (`callback_table` / `callback_offset`,
//! `stock_callback`, `source_state`) come from the `FirmwareBulk::Query` source;
//! the `allocate` / `release` entries come from the `Exr2QueryHeap` execution
//! mechanism. Nothing here names a firmware address of its own.
//!
//! # Lifecycle
//!
//! The trait exposes no teardown, so the adapter adds [`finish`](LiveQueryHeap::finish)
//! for the real caller to restore the qualified bulk source and re-verify the
//! configuration flags, mirroring `flash::exr2`'s cleanup. Construction does no
//! I/O, so a test can build the adapter over a scripted session and the
//! production constructor is never exercised against hardware here.

use crate::{
    Limits,
    bulk::Qualified,
    callback::word,
    flash::exr2::{Query, require_debug_access, verify_configuration_flags},
    mod_apply::{DeviceError, QueryHeap},
};
use fujimod_catalog_bulk::{BulkRange, BulkSource, FirmwareBulk};
use fujimod_catalog_execution::{ExecutionMechanism, FirmwareExecution, HeapAllocation};
use fujimod_usb::ff80::Session;

/// Turn any primitive error into the trait's transport error.
fn fault<E: std::fmt::Display>(error: E) -> DeviceError {
    DeviceError(error.to_string())
}

fn not_qualified() -> DeviceError {
    DeviceError("query-heap session is not qualified".to_owned())
}

/// The adapter's progression: a borrowed session, then a qualified reader with
/// its resolved query callback, then spent (consumed or failed to qualify).
enum Stage<'a> {
    Fresh(&'a mut Session),
    Ready {
        reader: Qualified<'a>,
        query: Query,
    },
    Spent,
}

/// A [`QueryHeap`](crate::mod_apply::QueryHeap) over a live EXR II query-heap
/// session. Hold the borrowed session and the firmware's bulk and execution
/// facts; [`qualify`](QueryHeap::qualify) establishes the reader and callback.
pub struct LiveQueryHeap<'a> {
    bulk: &'a FirmwareBulk,
    execution: &'a FirmwareExecution,
    limits: Limits,
    /// Configuration flags observed at qualification, re-verified in `finish`.
    flags: Option<[u8; 2]>,
    stage: Stage<'a>,
}

impl<'a> LiveQueryHeap<'a> {
    /// Wrap a session and the firmware facts. Does no I/O; call
    /// [`qualify`](QueryHeap::qualify) before any other method.
    pub fn new(
        session: &'a mut Session,
        bulk: &'a FirmwareBulk,
        execution: &'a FirmwareExecution,
        limits: Limits,
    ) -> Self {
        Self {
            bulk,
            execution,
            limits,
            flags: None,
            stage: Stage::Fresh(session),
        }
    }

    fn allocation(&self) -> &'a HeapAllocation {
        let ExecutionMechanism::Exr2QueryHeap { allocation, .. } = &self.execution.mechanism;
        allocation
    }

    fn entry(address: u64) -> Result<u32, DeviceError> {
        u32::try_from(address)
            .map_err(|_| DeviceError(format!("stock entry {address:#x} is beyond the 32-bit core")))
    }

    /// Restore the qualified source and re-verify the configuration flags, as
    /// `flash::exr2` does after a capture. The `QueryHeap` trait has no teardown
    /// hook, so the real caller invokes this when the applier returns.
    pub async fn finish(mut self) -> Result<(), DeviceError> {
        let Stage::Ready { reader, .. } = &mut self.stage else {
            return Ok(());
        };
        reader.restore().await.map_err(fault)?;
        if let Some(before) = self.flags {
            verify_configuration_flags(reader.access.session, self.limits, before)
                .await
                .map_err(fault)?;
        }
        Ok(())
    }
}

/// Resolve the query callback from the bulk facts, reading the callback-table
/// pointer through the reader exactly as `flash::exr2::read` does.
async fn build_query(
    reader: &mut Qualified<'_>,
    bulk: &FirmwareBulk,
) -> Result<Query, DeviceError> {
    let BulkSource::Query {
        callback_table,
        callback_offset,
        stock_callback,
        source_state,
        ..
    } = bulk.source
    else {
        return Err(DeviceError(
            "firmware bulk source is not an EXR II query".to_owned(),
        ));
    };
    let table = word(&reader.access.raw(callback_table, 4).await.map_err(fault)?) & !bulk.code_alias;
    let slot = table + callback_offset;
    if !bulk.window.contains(BulkRange {
        address: slot | bulk.code_alias,
        size: 4,
    }) {
        return Err(DeviceError(
            "query callback slot is outside DRAM".to_owned(),
        ));
    }
    Ok(Query {
        callback: slot,
        stock: stock_callback as u32,
        outputs: source_state & !bulk.code_alias,
    })
}

impl QueryHeap for LiveQueryHeap<'_> {
    async fn qualify(&mut self) -> Result<(), DeviceError> {
        let session = match std::mem::replace(&mut self.stage, Stage::Spent) {
            Stage::Fresh(session) => session,
            Stage::Ready { reader, query } => {
                self.stage = Stage::Ready { reader, query };
                return Ok(());
            }
            Stage::Spent => {
                return Err(DeviceError(
                    "query-heap session already consumed".to_owned(),
                ));
            }
        };
        // Debug access first, exactly as flash::exr2 requires before any write.
        let flags = require_debug_access(session, self.limits)
            .await
            .map_err(fault)?;
        let mut reader = Qualified::prepare(session, self.bulk, self.limits)
            .await
            .map_err(fault)?;
        let query = match build_query(&mut reader, self.bulk).await {
            Ok(query) => query,
            Err(error) => {
                // Best-effort restore of the source the prepare just published.
                let _ = reader.restore().await;
                return Err(error);
            }
        };
        self.flags = Some(flags);
        self.stage = Stage::Ready { reader, query };
        Ok(())
    }

    async fn read(&mut self, address: u32, len: u32) -> Result<Vec<u8>, DeviceError> {
        let Stage::Ready { reader, .. } = &mut self.stage else {
            return Err(not_qualified());
        };
        reader
            .access
            .raw(u64::from(address), u64::from(len))
            .await
            .map_err(fault)
    }

    async fn write(&mut self, address: u32, bytes: &[u8]) -> Result<(), DeviceError> {
        let Stage::Ready { reader, .. } = &mut self.stage else {
            return Err(not_qualified());
        };
        reader
            .access
            .write(u64::from(address), bytes)
            .await
            .map_err(fault)
    }

    async fn run(&mut self, entry: u32) -> Result<(), DeviceError> {
        let Stage::Ready { reader, query } = &mut self.stage else {
            return Err(not_qualified());
        };
        // The applier only drives cache routines through `run`; those are void,
        // so the stock "no error data" reply is tolerated like exr2's `sync`.
        query
            .invoke(reader, entry, 0, [0, 0], true)
            .await
            .map_err(fault)?;
        Ok(())
    }

    async fn allocate(&mut self, size: u32) -> Result<u32, DeviceError> {
        let entry = Self::entry(self.allocation().allocate)?;
        let Stage::Ready { reader, query } = &mut self.stage else {
            return Err(not_qualified());
        };
        // The allocator returns its base in the first output word; a confirmed
        // NULL is reported to the applier as a zero base, not an error.
        let result = query
            .invoke(reader, entry, size, [0, 0], false)
            .await
            .map_err(fault)?;
        let base: [u8; 4] = result
            .get(..4)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| DeviceError("query output shorter than one word".to_owned()))?;
        Ok(u32::from_le_bytes(base))
    }

    async fn release(&mut self, base: u32) -> Result<(), DeviceError> {
        let entry = Self::entry(self.allocation().release)?;
        let Stage::Ready { reader, query } = &mut self.stage else {
            return Err(not_qualified());
        };
        query
            .invoke(reader, entry, base, [0, 0], false)
            .await
            .map_err(fault)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bulk::tests::{data, diagnostic, limits, opened, qualified, query_camera, read, words, write};
    use crate::mod_apply::{Target, apply};
    use crate::mods_bin::{ModsBin, WordEdit};
    use fujimod_catalog_bulk::CodeCheck;
    use fujimod_catalog_execution::{
        CacheSynchronization, Configuration, EXECUTION_SCHEMA_URI, HeapAllocation,
    };
    use fujimod_usb::ff80::commands::configuration::{
        ConfigurationLocation, ConfigurationView, ReadConfiguration,
    };
    use fujimod_usb::testing::Exchange as E;
    use futures_lite::future::block_on;
    use sha2::{Digest, Sha256};

    // Synthetic query camera (from crate::bulk::tests::query_camera):
    //   product X-M5 / 2.06, code_alias 0, window [0x1000, 0x2000),
    //   callback_table 0x1100 -> 0x1500, callback slot 0x150c (stock 0x2000),
    //   source_state / outputs scratch 0x1200, selected value [0x1000, 32].
    const CALLBACK: u32 = 0x150c;
    const STOCK: u32 = 0x2000;
    const OUTPUTS: u32 = 0x1200;
    // Execution facts chosen to sit outside the bulk window; code_alias 0.
    const STOCK_CHECK: u32 = 0x3000;
    const PATCH: u32 = 0x3100;
    const ALLOCATE: u32 = 0x4000;
    const RELEASE: u32 = 0x4004;
    const DATA_CLEAN: u32 = 0x5000;
    const INSTRUCTION_INVALIDATE: u32 = 0x5004;
    const DATA_BARRIER: u32 = 0x5008;
    const INSTRUCTION_BARRIER: u32 = 0x500c;
    const STOCK_BYTES: &[u8] = b"CHEK";

    fn sha256_hex(bytes: &[u8]) -> String {
        <[u8; 32]>::from(Sha256::digest(bytes))
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn execution() -> FirmwareExecution {
        FirmwareExecution {
            schema_uri: EXECUTION_SCHEMA_URI.to_owned(),
            schema: 1,
            id: "xt1-552-execution".to_owned(),
            firmware_id: "xt1-552".to_owned(),
            product: "X-M5".to_owned(),
            internal_version: "2.06".to_owned(),
            code_alias: 0,
            mechanism: ExecutionMechanism::Exr2QueryHeap {
                allocation: HeapAllocation {
                    allocate: u64::from(ALLOCATE),
                    release: u64::from(RELEASE),
                    configuration: Configuration::Pointer { address: 0x4008 },
                },
                cache: CacheSynchronization {
                    data_clean: u64::from(DATA_CLEAN),
                    instruction_invalidate: u64::from(INSTRUCTION_INVALIDATE),
                    data_barrier: u64::from(DATA_BARRIER),
                    instruction_barrier: u64::from(INSTRUCTION_BARRIER),
                },
                code_checks: vec![CodeCheck {
                    name: "exr2_execution_0".to_owned(),
                    address: u64::from(STOCK_CHECK),
                    size: STOCK_BYTES.len() as u64,
                    sha256: sha256_hex(STOCK_BYTES),
                }],
            },
        }
    }

    fn configuration_read(offset: u32, value: u8) -> Vec<E> {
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

    fn checked_write(steps: &mut Vec<E>, at: u32, bytes: &[u8]) {
        steps.extend(write(at, bytes));
        steps.extend(read(at, bytes));
    }

    /// The selected source_state value after qualification (reused as the
    /// invoke output scratch, saved and restored by every call).
    fn selected() -> Vec<u8> {
        words(&[0x1000, 32])
    }

    /// The ff80 exchanges for one `Query::invoke`: ownership check, output
    /// seeding, callback publication, the Research command, result read, then
    /// callback and scratch restoration.
    fn invoke_steps(entry: u32, argument: u32, result: &[u8]) -> Vec<E> {
        let stock = STOCK.to_le_bytes();
        let saved = selected();
        let entry_bytes = entry.to_le_bytes();
        let mut steps = read(CALLBACK, &stock); // callback holds stock
        steps.extend(read(OUTPUTS, &saved)); // save output scratch
        checked_write(&mut steps, OUTPUTS, &[0u8; 8]); // seed output [0, 0]
        checked_write(&mut steps, CALLBACK, &entry_bytes); // publish entry
        steps.extend(diagnostic(0x450006, argument, 0)); // Research(argument) -> Success
        steps.extend(read(CALLBACK, &entry_bytes)); // callback still the entry
        steps.extend(read(OUTPUTS, result)); // read 8-byte result
        steps.extend(read(CALLBACK, &entry_bytes)); // cleanup: ownership recheck
        checked_write(&mut steps, CALLBACK, &stock); // restore stock callback
        checked_write(&mut steps, OUTPUTS, &saved); // restore scratch
        steps
    }

    /// Debug-access check, full `Qualified::prepare` for the query camera, and
    /// the extra callback-table read `build_query` performs.
    fn qualify_steps() -> Vec<E> {
        let mut steps = configuration_read(0xa3, 1);
        steps.extend(configuration_read(0xf7, 1));
        steps.extend(qualified()); // identity + stock code (0x1000)
        steps.extend(read(0x1100, &words(&[0x1500]))); // callback-table pointer
        steps.extend(read(CALLBACK, &words(&[0x2000]))); // slot holds stock
        steps.extend(diagnostic(0x450006, 0x80, 32)); // bulk source query
        steps.extend(read(OUTPUTS, &words(&[0x1000, 32]))); // source_state
        steps.extend(read(0x1000, b"stoc")); // probe slow read
        steps.extend(data(0, b"stoc")); // probe bulk read
        steps.extend(read(0x1100, &words(&[0x1500]))); // build_query re-reads table
        steps
    }

    #[test]
    fn apply_drives_a_word_patch_end_to_end_over_a_scripted_session() {
        let zero8 = [0u8; 8];
        let mut steps = qualify_steps();
        steps.extend(read(STOCK_CHECK, STOCK_BYTES)); // verify_stock
        steps.extend(read(PATCH, &0u32.to_le_bytes())); // verify_words: old == 0
        checked_write(&mut steps, PATCH, &0x7u32.to_le_bytes()); // write + readback
        // maintain_cache(Code): clean, barrier, invalidate, barrier, barrier.
        steps.extend(invoke_steps(DATA_CLEAN, 0, &zero8));
        steps.extend(invoke_steps(DATA_BARRIER, 0, &zero8));
        steps.extend(invoke_steps(INSTRUCTION_INVALIDATE, 0, &zero8));
        steps.extend(invoke_steps(DATA_BARRIER, 0, &zero8));
        steps.extend(invoke_steps(INSTRUCTION_BARRIER, 0, &zero8));
        // finish(): source restore is a no-op for a query source; re-verify flags.
        steps.extend(configuration_read(0xa3, 1));
        steps.extend(configuration_read(0xf7, 1));

        let (mut session, script) = opened(steps);
        let bulk = query_camera();
        let exec = execution();
        let mods = ModsBin {
            version: 1,
            words: vec![WordEdit {
                address: PATCH,
                old: 0,
                new: 0x7,
            }],
            payloads: Vec::new(),
            execution: None,
        };
        let mut device = LiveQueryHeap::new(&mut session, &bulk, &exec, limits());
        let report = block_on(apply(&mut device, &exec, &mods, Target::Code)).unwrap();
        assert_eq!(report.words_written, 1);
        assert_eq!(report.synced, Some(Target::Code));
        block_on(device.finish()).unwrap();
        assert_eq!(script.remaining(), 0);
    }

    #[test]
    fn empty_mods_qualify_read_only_then_finish() {
        let mut steps = qualify_steps();
        steps.extend(read(STOCK_CHECK, STOCK_BYTES)); // verify_stock only
        steps.extend(configuration_read(0xa3, 1)); // finish re-verifies flags
        steps.extend(configuration_read(0xf7, 1));
        let (mut session, script) = opened(steps);
        let bulk = query_camera();
        let exec = execution();
        let mut device = LiveQueryHeap::new(&mut session, &bulk, &exec, limits());
        let report = block_on(apply(&mut device, &exec, &ModsBin::new(), Target::Code)).unwrap();
        assert_eq!(report.synced, None);
        block_on(device.finish()).unwrap();
        assert_eq!(script.remaining(), 0);
    }

    #[test]
    fn allocate_and_release_go_through_the_query_callback() {
        let base = 0x30_0000u32;
        let mut steps = qualify_steps();
        steps.extend(invoke_steps(ALLOCATE, 0x40, &words(&[base, 0])));
        steps.extend(invoke_steps(RELEASE, base, &[0u8; 8]));
        let (mut session, script) = opened(steps);
        let bulk = query_camera();
        let exec = execution();
        let mut device = LiveQueryHeap::new(&mut session, &bulk, &exec, limits());
        block_on(device.qualify()).unwrap();
        assert_eq!(block_on(device.allocate(0x40)).unwrap(), base);
        block_on(device.release(base)).unwrap();
        assert_eq!(script.remaining(), 0);
    }

    #[test]
    fn methods_before_qualify_fail_without_touching_the_session() {
        let (mut session, script) = opened(Vec::new());
        let bulk = query_camera();
        let exec = execution();
        let mut device = LiveQueryHeap::new(&mut session, &bulk, &exec, limits());
        assert!(block_on(device.read(PATCH, 4)).is_err());
        assert!(block_on(device.write(PATCH, &[0u8; 4])).is_err());
        assert!(block_on(device.run(DATA_CLEAN)).is_err());
        assert_eq!(script.remaining(), 0);
    }
}
