//! On-card binary container "MODS.BIN" for the X-T1 (EXR2, 32-bit addresses).
//!
//! A host-side encoder and decoder for the file a future SD-card loader reads
//! and applies to the camera. This module defines the FORMAT and the
//! ENCODE/DECODE only: it never applies an edit, touches a device, or does any
//! SD I/O. Apply logic and storage live elsewhere.
//!
//! All integers are little-endian. Addresses are `u32`: the X-T1 EXR2 core is
//! 32-bit, so this format never uses 8-byte addresses.
//!
//! Byte layout (every field little-endian):
//!
//! ```text
//! Header (16 bytes)
//!   [0x00] u32  magic         = 0x444D4A46  ("FJMD", see tools/load-sd-mods.js)
//!   [0x04] u32  version       = 1
//!   [0x08] u32  word_count
//!   [0x0C] u32  payload_count
//!
//! Word section: word_count records, 12 bytes each
//!   [+0x00] u32  address
//!   [+0x04] u32  old           live word at `address` must equal this
//!   [+0x08] u32  new           value written in its place
//!
//! Payload section: payload_count records, 44 + length bytes each
//!   [+0x00] u32       address
//!   [+0x04] u32       flags         bit0 = "verify replaced span"
//!   [+0x08] u32       length
//!   [+0x0C] [u8; 32]  replaced_sha256
//!   [+0x2C] [u8; length] bytes
//!
//! Execution section (OPTIONAL, 28 bytes, present iff bytes remain after the
//! last payload record; version 2 only)
//!   [+0x00] u32  exec_magic        = 0x48425456  ("VTBH")
//!   [+0x04] u32  vtable_slot        firmware vtable entry to hook
//!   [+0x08] u32  stock_fn           expected stock pointer at the slot (guard)
//!   [+0x0C] u32  research_tag       Research() tag that calls the slot
//!   [+0x10] u32  stub_scratch       free DRAM the stub is uploaded to
//!   [+0x14] u32  signature_addr     free DRAM the stub writes to on success
//!   [+0x18] u32  signature_value    value the stub writes there
//! ```
//!
//! A word record is the data + code word-patch primitive. A payload record is
//! a variable-length byte write (for example a computed curve blob). When a
//! payload's `flags` bit0 is set, `replaced_sha256` is the SHA-256 the existing
//! `length` bytes at `address` must match before being overwritten; when clear,
//! those 32 bytes are zero and ignored.
//!
//! The execution section carries the firmware-located facts for the X-T1
//! vtable-hook apply path (see [`crate::mod_stub`]). These addresses were found
//! by hand, not by the catalog's discovery generator, so they live in this
//! authored artifact rather than in a `*.generated.*` file. They are *data*
//! here; the stub code that uses them holds no firmware address.

/// Header magic, `u32` little-endian spelling "FJMD".
///
/// Mirrors `MODS_MAGIC` in `tools/load-sd-mods.js`.
pub const MODS_MAGIC: u32 = 0x444D_4A46;

/// Current format version. Version 2 adds the optional execution section; a
/// version-1 file is still accepted on decode (it simply has no execution
/// section), so older `MODS.BIN` artifacts keep loading.
pub const FORMAT_VERSION: u32 = 2;

/// Marker that opens the optional execution section, `u32` little-endian "VTBH".
const EXEC_MAGIC: u32 = 0x4842_5456;
/// Byte length of the execution section (marker + six `u32` facts).
const EXEC_LEN: usize = 4 + 6 * 4;

const HEADER_LEN: usize = 16;
const WORD_LEN: usize = 12;
/// Fixed part of a payload record: address + flags + length + sha256.
const PAYLOAD_HEADER_LEN: usize = 4 + 4 + 4 + 32;

/// Only bit currently defined in a payload's `flags` word.
const FLAG_VERIFY_REPLACED: u32 = 1;

/// Largest record count accepted for either section, to bound allocation on a
/// malformed or hostile file before any per-record read.
const MAX_RECORDS: u32 = 1 << 20;
/// Largest byte count accepted for one payload's `bytes`.
const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;
/// Largest total container accepted by [`ModsBin::decode`].
const MAX_TOTAL_LEN: usize = 64 * 1024 * 1024;

/// One 32-bit word the loader must find holding `old`, then replace with `new`.
///
/// Shape mirrors `fujimod-recovery`'s `WordEdit` and `fujimod-runtime-install`'s
/// `HookWord`, narrowed to a `u32` address for the 32-bit EXR2 core.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WordEdit {
    pub address: u32,
    pub old: u32,
    pub new: u32,
}

/// A variable-length byte write at `address`.
///
/// `replaces` is `Some(sha256)` when the loader must check that the existing
/// `bytes.len()` bytes at `address` hash to that SHA-256 before overwriting
/// them, and `None` when no such check applies. Mirrors the `replaces` field of
/// `fujimod-recovery`'s `Payload`, carried here as the raw 32-byte digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Payload {
    pub address: u32,
    pub bytes: Vec<u8>,
    pub replaces: Option<[u8; 32]>,
}

/// Firmware-located facts for the X-T1 vtable-hook apply path, carried as data.
///
/// Every field is a 32-bit firmware or free-DRAM address (or a tag/value). See
/// the module layout and [`crate::mod_stub`] for how the apply path uses them:
/// upload the stub to `stub_scratch`, confirm the slot holds `stock_fn`, publish
/// the stub at `vtable_slot`, fire `Research(research_tag)`, then read
/// `signature_addr` and require `signature_value` before restoring the slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VtableHook {
    pub vtable_slot: u32,
    pub stock_fn: u32,
    pub research_tag: u32,
    pub stub_scratch: u32,
    pub signature_addr: u32,
    pub signature_value: u32,
}

/// A decoded MODS.BIN container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModsBin {
    pub version: u32,
    pub words: Vec<WordEdit>,
    pub payloads: Vec<Payload>,
    /// Present when the file carries a vtable-hook execution section.
    pub execution: Option<VtableHook>,
}

impl Default for ModsBin {
    fn default() -> Self {
        Self::new()
    }
}

impl ModsBin {
    /// An empty container at the current [`FORMAT_VERSION`].
    pub fn new() -> Self {
        Self {
            version: FORMAT_VERSION,
            words: Vec::new(),
            payloads: Vec::new(),
            execution: None,
        }
    }

    /// Serializes this container to the on-card byte layout documented above.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            HEADER_LEN
                + self.words.len() * WORD_LEN
                + self
                    .payloads
                    .iter()
                    .map(|p| PAYLOAD_HEADER_LEN + p.bytes.len())
                    .sum::<usize>(),
        );
        out.extend_from_slice(&MODS_MAGIC.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&(self.words.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.payloads.len() as u32).to_le_bytes());
        for word in &self.words {
            out.extend_from_slice(&word.address.to_le_bytes());
            out.extend_from_slice(&word.old.to_le_bytes());
            out.extend_from_slice(&word.new.to_le_bytes());
        }
        for payload in &self.payloads {
            out.extend_from_slice(&payload.address.to_le_bytes());
            let flags = if payload.replaces.is_some() {
                FLAG_VERIFY_REPLACED
            } else {
                0
            };
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&(payload.bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(&payload.replaces.unwrap_or([0u8; 32]));
            out.extend_from_slice(&payload.bytes);
        }
        if let Some(exec) = &self.execution {
            out.extend_from_slice(&EXEC_MAGIC.to_le_bytes());
            out.extend_from_slice(&exec.vtable_slot.to_le_bytes());
            out.extend_from_slice(&exec.stock_fn.to_le_bytes());
            out.extend_from_slice(&exec.research_tag.to_le_bytes());
            out.extend_from_slice(&exec.stub_scratch.to_le_bytes());
            out.extend_from_slice(&exec.signature_addr.to_le_bytes());
            out.extend_from_slice(&exec.signature_value.to_le_bytes());
        }
        out
    }

    /// Parses a MODS.BIN container, validating magic, version, counts against
    /// the actual byte length, payload flags, and the absence of trailing
    /// bytes. Returns a clear error on any malformation; never panics.
    pub fn decode(bytes: &[u8]) -> Result<ModsBin, String> {
        if bytes.len() > MAX_TOTAL_LEN {
            return Err(format!(
                "MODS.BIN too large: {} bytes exceeds the {MAX_TOTAL_LEN}-byte limit",
                bytes.len()
            ));
        }
        let mut cur = Cursor::new(bytes);
        let magic = cur.u32("header magic")?;
        if magic != MODS_MAGIC {
            return Err(format!(
                "bad magic: 0x{magic:08X} (expected 0x{MODS_MAGIC:08X})"
            ));
        }
        let version = cur.u32("header version")?;
        if version != 1 && version != FORMAT_VERSION {
            return Err(format!(
                "unsupported version {version} (this build reads versions 1 and {FORMAT_VERSION})"
            ));
        }
        let word_count = cur.u32("header word_count")?;
        let payload_count = cur.u32("header payload_count")?;
        if word_count > MAX_RECORDS {
            return Err(format!(
                "word_count {word_count} exceeds the {MAX_RECORDS}-record limit"
            ));
        }
        if payload_count > MAX_RECORDS {
            return Err(format!(
                "payload_count {payload_count} exceeds the {MAX_RECORDS}-record limit"
            ));
        }

        let mut words = Vec::with_capacity(word_count as usize);
        for index in 0..word_count {
            let what = "word record";
            let address = cur.u32_at(what, index)?;
            let old = cur.u32_at(what, index)?;
            let new = cur.u32_at(what, index)?;
            words.push(WordEdit { address, old, new });
        }

        let mut payloads = Vec::with_capacity(payload_count as usize);
        for index in 0..payload_count {
            let what = "payload record";
            let address = cur.u32_at(what, index)?;
            let flags = cur.u32_at(what, index)?;
            let length = cur.u32_at(what, index)? as usize;
            let sha = cur.sha256_at(index)?;
            if flags & !FLAG_VERIFY_REPLACED != 0 {
                return Err(format!(
                    "payload record {index} has unknown flag bits: 0x{flags:08X}"
                ));
            }
            if length > MAX_PAYLOAD_LEN {
                return Err(format!(
                    "payload record {index} length {length} exceeds the {MAX_PAYLOAD_LEN}-byte limit"
                ));
            }
            let replaces = if flags & FLAG_VERIFY_REPLACED != 0 {
                Some(sha)
            } else {
                if sha != [0u8; 32] {
                    return Err(format!(
                        "payload record {index} clears the verify flag but its sha256 field is not zero"
                    ));
                }
                None
            };
            let bytes = cur.take_at("payload bytes", index, length)?.to_vec();
            payloads.push(Payload {
                address,
                bytes,
                replaces,
            });
        }

        let execution = if cur.is_at_end() {
            None
        } else {
            if version == 1 {
                return Err(format!(
                    "version 1 file has {} byte(s) after the last payload record",
                    cur.remaining()
                ));
            }
            if cur.remaining() != EXEC_LEN {
                return Err(format!(
                    "execution section is {} byte(s); expected exactly {EXEC_LEN}",
                    cur.remaining()
                ));
            }
            let magic = cur.u32("execution magic")?;
            if magic != EXEC_MAGIC {
                return Err(format!(
                    "bad execution magic: 0x{magic:08X} (expected 0x{EXEC_MAGIC:08X})"
                ));
            }
            Some(VtableHook {
                vtable_slot: cur.u32("vtable_slot")?,
                stock_fn: cur.u32("stock_fn")?,
                research_tag: cur.u32("research_tag")?,
                stub_scratch: cur.u32("stub_scratch")?,
                signature_addr: cur.u32("signature_addr")?,
                signature_value: cur.u32("signature_value")?,
            })
        };
        Ok(ModsBin {
            version,
            words,
            payloads,
            execution,
        })
    }
}

/// Bounds-checked little-endian reader over the container bytes. Every read
/// returns `Err` rather than panicking when it would run past the end.
struct Cursor<'a> {
    bytes: &'a [u8],
    off: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, off: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.off
    }

    fn is_at_end(&self) -> bool {
        self.off == self.bytes.len()
    }

    fn take(&mut self, what: &str, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .off
            .checked_add(n)
            .ok_or_else(|| format!("{what}: length overflow"))?;
        let slice = self
            .bytes
            .get(self.off..end)
            .ok_or_else(|| format!("truncated {what}: need {n} more byte(s)"))?;
        self.off = end;
        Ok(slice)
    }

    fn take_at(&mut self, what: &str, index: u32, n: usize) -> Result<&'a [u8], String> {
        self.take(&format!("{what} [{index}]"), n)
    }

    fn u32(&mut self, what: &str) -> Result<u32, String> {
        let slice = self.take(what, 4)?;
        Ok(u32::from_le_bytes(slice.try_into().unwrap()))
    }

    fn u32_at(&mut self, what: &str, index: u32) -> Result<u32, String> {
        self.u32(&format!("{what} [{index}]"))
    }

    fn sha256_at(&mut self, index: u32) -> Result<[u8; 32], String> {
        let slice = self.take_at("payload sha256", index, 32)?;
        Ok(slice.try_into().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn edit(address: u32, old: u32, new: u32) -> WordEdit {
        WordEdit { address, old, new }
    }

    fn payload(address: u32, bytes: &[u8], replaces: Option<[u8; 32]>) -> Payload {
        Payload {
            address,
            bytes: bytes.to_vec(),
            replaces,
        }
    }

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn roundtrip(original: &ModsBin) {
        let encoded = original.encode();
        let decoded = ModsBin::decode(&encoded).expect("decode of self-encoded bytes");
        assert_eq!(&decoded, original);
        // Re-encoding the decoded value is byte-identical: the layout is canonical.
        assert_eq!(decoded.encode(), encoded);
    }

    #[test]
    fn roundtrip_empty() {
        let bin = ModsBin::new();
        roundtrip(&bin);
        // An empty container is exactly the 16-byte header.
        assert_eq!(bin.encode().len(), HEADER_LEN);
    }

    #[test]
    fn roundtrip_words_only() {
        let bin = ModsBin {
            version: FORMAT_VERSION,
            words: vec![
                edit(0x0000_0000, 0, 1),
                edit(0x00AD_A210, 0, 0x7),
                edit(0xFFFF_FFFC, 0xDEAD_BEEF, 0),
            ],
            payloads: Vec::new(),
            execution: None,
        };
        roundtrip(&bin);
    }

    #[test]
    fn roundtrip_payloads_only() {
        let span = b"stock curve bytes here..".to_vec();
        let bin = ModsBin {
            version: FORMAT_VERSION,
            words: Vec::new(),
            payloads: vec![
                payload(0x6020_0000, &[], None),
                payload(0x6020_0010, &[1, 2, 3, 4, 5], None),
                payload(0x0100_0000, &span, Some(sha256(&span))),
            ],
            execution: None,
        };
        roundtrip(&bin);
    }

    #[test]
    fn roundtrip_mixed() {
        let span = vec![0xAu8; 64];
        let bin = ModsBin {
            version: FORMAT_VERSION,
            words: vec![edit(0x00AD_A210, 0, 0x7), edit(0x00AD_A214, 0, 0x3200)],
            payloads: vec![
                payload(0x6030_0000, &[0xDE, 0xAD, 0xBE, 0xEF], None),
                payload(0x0020_0000, &span, Some(sha256(&span))),
            ],
            execution: None,
        };
        roundtrip(&bin);
    }

    #[test]
    fn realistic_xt1_iso_patch_encodes() {
        // The confirmed X-T1 ISO extension: two words at 0x00ADA210/0x00ADA214.
        let bin = ModsBin {
            version: FORMAT_VERSION,
            words: vec![edit(0x00AD_A210, 0, 0x7), edit(0x00AD_A214, 0, 0x3200)],
            payloads: Vec::new(),
            execution: None,
        };
        let encoded = bin.encode();
        // 16-byte header + two 12-byte word records.
        assert_eq!(encoded.len(), HEADER_LEN + 2 * WORD_LEN);
        // Header fields, little-endian.
        assert_eq!(&encoded[0..4], &MODS_MAGIC.to_le_bytes()); // "FJMD"
        assert_eq!(&encoded[0..4], b"FJMD");
        assert_eq!(&encoded[4..8], &FORMAT_VERSION.to_le_bytes());
        assert_eq!(&encoded[8..12], &2u32.to_le_bytes());
        assert_eq!(&encoded[12..16], &0u32.to_le_bytes());
        // First word record: address, old, new.
        assert_eq!(&encoded[16..20], &0x00AD_A210u32.to_le_bytes());
        assert_eq!(&encoded[20..24], &0u32.to_le_bytes());
        assert_eq!(&encoded[24..28], &0x7u32.to_le_bytes());
        // Second word record: 0x00ADA214 new = 0x3200.
        assert_eq!(&encoded[28..32], &0x00AD_A214u32.to_le_bytes());
        assert_eq!(&encoded[36..40], &0x3200u32.to_le_bytes());
        roundtrip(&bin);
    }

    #[test]
    fn verify_flag_sets_bit0_and_carries_the_digest() {
        let span = vec![0x55u8; 16];
        let digest = sha256(&span);
        let bin = ModsBin {
            version: FORMAT_VERSION,
            words: Vec::new(),
            payloads: vec![payload(0x0010_0000, &span, Some(digest))],
            execution: None,
        };
        let encoded = bin.encode();
        // flags word of the sole payload record immediately follows address.
        let flags = u32::from_le_bytes(encoded[20..24].try_into().unwrap());
        assert_eq!(flags & FLAG_VERIFY_REPLACED, FLAG_VERIFY_REPLACED);
        let stored = &encoded[28..60];
        assert_eq!(stored, &digest);
        roundtrip(&bin);
    }

    #[test]
    fn decode_rejects_bad_magic() {
        let mut bytes = ModsBin::new().encode();
        bytes[0] ^= 0xFF;
        let err = ModsBin::decode(&bytes).unwrap_err();
        assert!(err.contains("magic"), "{err}");
    }

    #[test]
    fn decode_rejects_bad_version() {
        let mut bytes = ModsBin::new().encode();
        bytes[4..8].copy_from_slice(&99u32.to_le_bytes());
        let err = ModsBin::decode(&bytes).unwrap_err();
        assert!(err.contains("version"), "{err}");
    }

    #[test]
    fn decode_rejects_truncated_header() {
        for len in 0..HEADER_LEN {
            let bytes = &ModsBin::new().encode()[..len];
            assert!(ModsBin::decode(bytes).is_err(), "len {len} should fail");
        }
    }

    #[test]
    fn decode_rejects_truncated_body() {
        let bin = ModsBin {
            version: FORMAT_VERSION,
            words: vec![edit(0x00AD_A210, 0, 0x7)],
            payloads: vec![payload(0x6020_0000, &[1, 2, 3, 4], None)],
            execution: None,
        };
        let full = bin.encode();
        // Every proper prefix past the header must be rejected (never panic).
        for len in HEADER_LEN..full.len() {
            let err = ModsBin::decode(&full[..len]).unwrap_err();
            assert!(err.contains("truncated"), "len {len}: {err}");
        }
    }

    #[test]
    fn decode_rejects_declared_count_overflow() {
        // Header claims a huge word_count the body cannot satisfy.
        let mut bytes = ModsBin::new().encode();
        bytes[8..12].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let err = ModsBin::decode(&bytes).unwrap_err();
        assert!(err.contains("exceeds"), "{err}");

        // A count within the record cap but larger than the body is a truncation.
        let mut bytes = ModsBin::new().encode();
        bytes[8..12].copy_from_slice(&3u32.to_le_bytes());
        let err = ModsBin::decode(&bytes).unwrap_err();
        assert!(err.contains("truncated"), "{err}");

        // Likewise for payloads: an oversized declared count is rejected.
        let mut bytes = ModsBin::new().encode();
        bytes[12..16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let err = ModsBin::decode(&bytes).unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        // A version-1 file must have nothing after its last record.
        let mut bytes = ModsBin::new().encode();
        bytes[4..8].copy_from_slice(&1u32.to_le_bytes());
        bytes.push(0);
        let err = ModsBin::decode(&bytes).unwrap_err();
        assert!(err.contains("after the last payload record"), "{err}");

        // A version-2 file rejects a leftover that is not a full execution
        // section (28 bytes).
        let mut bytes = ModsBin::new().encode();
        bytes.push(0);
        let err = ModsBin::decode(&bytes).unwrap_err();
        assert!(err.contains("execution section is 1 byte"), "{err}");
    }

    #[test]
    fn execution_section_round_trips_and_guards_its_length() {
        let exec = VtableHook {
            vtable_slot: 0x0175_CBC8,
            stock_fn: 0x010E_95B4,
            research_tag: 0x10,
            stub_scratch: 0x6010_0000,
            signature_addr: 0x6030_0000,
            signature_value: 0xDEAD_BEEF,
        };
        let bin = ModsBin {
            version: FORMAT_VERSION,
            words: vec![edit(0x00AD_A210, 0x7, 0x7)],
            payloads: Vec::new(),
            execution: Some(exec),
        };
        let encoded = bin.encode();
        assert_eq!(encoded.len(), HEADER_LEN + WORD_LEN + EXEC_LEN);
        assert_eq!(ModsBin::decode(&encoded).unwrap(), bin);

        // A corrupt execution marker is rejected.
        let mut bad = encoded.clone();
        let exec_off = HEADER_LEN + WORD_LEN;
        bad[exec_off] ^= 0xFF;
        assert!(
            ModsBin::decode(&bad)
                .unwrap_err()
                .contains("execution magic")
        );

        // A version-1 file may not carry an execution section.
        let mut v1 = encoded.clone();
        v1[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert!(ModsBin::decode(&v1).is_err());
    }

    #[test]
    fn decode_rejects_unknown_payload_flags() {
        let bin = ModsBin {
            version: FORMAT_VERSION,
            words: Vec::new(),
            payloads: vec![payload(0x6020_0000, &[1, 2, 3, 4], None)],
            execution: None,
        };
        let mut bytes = bin.encode();
        // flags word of the first (only) payload is at header + address(4).
        bytes[20..24].copy_from_slice(&0x2u32.to_le_bytes());
        let err = ModsBin::decode(&bytes).unwrap_err();
        assert!(err.contains("unknown flag"), "{err}");
    }

    #[test]
    fn decode_rejects_nonzero_sha_without_verify_flag() {
        let bin = ModsBin {
            version: FORMAT_VERSION,
            words: Vec::new(),
            payloads: vec![payload(0x6020_0000, &[1, 2, 3, 4], None)],
            execution: None,
        };
        let mut bytes = bin.encode();
        // sha256 field: header(16) + address(4) + flags(4) + length(4) = offset 28.
        bytes[28] = 1;
        let err = ModsBin::decode(&bytes).unwrap_err();
        assert!(err.contains("sha256"), "{err}");
    }

    #[test]
    fn decode_rejects_oversized_total() {
        // A buffer past the total cap is refused before any parsing.
        let bytes = vec![0u8; MAX_TOTAL_LEN + 1];
        let err = ModsBin::decode(&bytes).unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }
}
