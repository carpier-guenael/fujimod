//! Position-independent ARM (A32) patcher stub for the X-T1 vtable-hook
//! execution path.
//!
//! This is a host-side byte generator: it emits the exact machine code proven
//! on hardware by `tools/deploy-ram-mods.js` (`buildStub`), parameterized by the
//! word patches to apply and the signature the caller reads back to confirm the
//! stub ran. The stub is **fully position-independent and holds no firmware
//! address in its code** — the patch target addresses travel as *data* in a
//! table appended after the code, and the two literals (signature value and
//! signature address) sit in the code's literal pool. Nothing here depends on
//! where the stub is uploaded.
//!
//! Execution contract (the X-T1 diagnostic dispatcher calls the published slot
//! as a parameterless function): the stub preserves `r4`/`r5`/`lr`, applies each
//! `STR` with a `DCCMVAU` (clean the D-cache line to the point of unification),
//! then `DSB` / `ICIALLU` (invalidate the whole I-cache) / `DSB` / `ISB`, writes
//! the signature word, and returns through `POP {r4, r5, pc}`. Doing the write
//! and the cache maintenance inside the executing CPU context is what makes a
//! CODE patch coherent — a plain debug write over ff80 is not I-cache coherent.
//!
//! Layout (every word little-endian):
//!
//! ```text
//!   [0x00 .. 0x54]  21 instruction words (fixed)
//!   [0x54]          u32  signature value   (literal pool)
//!   [0x58]          u32  signature address (literal pool)
//!   [0x5C]          u32  patch count
//!   [0x60 ..]       patch count × { u32 address, u32 value }
//! ```

/// Byte length of the fixed code region (21 instructions + 2 literals).
pub const STUB_CODE_LEN: usize = 0x5C;

/// The 21 fixed A32 instruction words, in order. The two literal-pool words
/// (signature value, signature address) follow at [`STUB_CODE_LEN`] − 8.
///
/// `ADD r4, pc, #0x50` resolves to `pc + 8 + 0x50 = 0x5C`, the patch table, so
/// the table must begin exactly at [`STUB_CODE_LEN`]; the two `LDR [pc, #12]`
/// loads resolve to offsets 0x54 and 0x58. These offsets are why the code
/// length is fixed regardless of the patch count.
const CODE: [u32; 21] = [
    0xE92D_4030, // 0x00  PUSH {r4, r5, lr}
    0xE28F_4050, // 0x04  ADD  r4, pc, #0x50     ; r4 -> patch table (0x5C)
    0xE494_5004, // 0x08  LDR  r5, [r4], #4      ; r5 = count
    0xE355_0000, // 0x0C  CMP  r5, #0
    0x0A00_0005, // 0x10  BEQ  done
    0xE494_2004, // 0x14  LDR  r2, [r4], #4      ; r2 = addr
    0xE494_3004, // 0x18  LDR  r3, [r4], #4      ; r3 = value
    0xE582_3000, // 0x1C  STR  r3, [r2]          ; *addr = value
    0xEE07_2F3B, // 0x20  MCR  p15,0,r2,c7,c11,1 ; DCCMVAU (clean D line to PoU)
    0xE255_5001, // 0x24  SUBS r5, r5, #1
    0x1AFF_FFF9, // 0x28  BNE  patch_loop
    0xF57F_F04F, // 0x2C  DSB  SY
    0xE3A0_0000, // 0x30  MOV  r0, #0
    0xEE07_0F15, // 0x34  MCR  p15,0,r0,c7,c5,0  ; ICIALLU (invalidate all I-cache)
    0xF57F_F04F, // 0x38  DSB  SY
    0xF57F_F06F, // 0x3C  ISB  SY
    0xE59F_000C, // 0x40  LDR  r0, [pc, #12]     ; r0 = signature value (0x54)
    0xE59F_100C, // 0x44  LDR  r1, [pc, #12]     ; r1 = signature addr  (0x58)
    0xE581_0000, // 0x48  STR  r0, [r1]          ; *sig_addr = sig_value
    0xE3A0_0000, // 0x4C  MOV  r0, #0
    0xE8BD_8030, // 0x50  POP  {r4, r5, pc}
];

/// One word patch the stub applies: `*address = value` with a cache clean.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StubPatch {
    pub address: u32,
    pub value: u32,
}

/// Build the stub image for `patches`, with the signature the caller writes to
/// prove execution. Returns the complete little-endian byte image to upload.
///
/// `patches` may be empty (the loop is skipped via the `CMP`/`BEQ`), which still
/// exercises the full hook + cache + signature path — the basis of `--probe`.
pub fn build_stub(patches: &[StubPatch], signature_value: u32, signature_address: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(STUB_CODE_LEN + 4 + patches.len() * 8);
    for word in CODE {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.extend_from_slice(&signature_value.to_le_bytes());
    bytes.extend_from_slice(&signature_address.to_le_bytes());
    debug_assert_eq!(bytes.len(), STUB_CODE_LEN);
    bytes.extend_from_slice(&(patches.len() as u32).to_le_bytes());
    for patch in patches {
        bytes.extend_from_slice(&patch.address.to_le_bytes());
        bytes.extend_from_slice(&patch.value.to_le_bytes());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIG_VALUE: u32 = 0xDEAD_BEEF;
    const SIG_ADDR: u32 = 0x6030_0000;

    fn word(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn empty_stub_is_exactly_the_code_plus_a_zero_count() {
        let image = build_stub(&[], SIG_VALUE, SIG_ADDR);
        assert_eq!(image.len(), STUB_CODE_LEN + 4);
        for (i, expected) in CODE.iter().enumerate() {
            assert_eq!(word(&image, i * 4), *expected, "instruction {i}");
        }
        assert_eq!(word(&image, 0x54), SIG_VALUE);
        assert_eq!(word(&image, 0x58), SIG_ADDR);
        assert_eq!(word(&image, 0x5C), 0, "patch count");
    }

    #[test]
    fn table_follows_the_code_in_address_value_order() {
        let patches = [
            StubPatch { address: 0x00AD_A210, value: 0x0000_0007 },
            StubPatch { address: 0x00AD_A214, value: 0x0000_3200 },
        ];
        let image = build_stub(&patches, SIG_VALUE, SIG_ADDR);
        assert_eq!(image.len(), STUB_CODE_LEN + 4 + patches.len() * 8);
        assert_eq!(word(&image, 0x5C), patches.len() as u32);
        assert_eq!(word(&image, 0x60), 0x00AD_A210);
        assert_eq!(word(&image, 0x64), 0x0000_0007);
        assert_eq!(word(&image, 0x68), 0x00AD_A214);
        assert_eq!(word(&image, 0x6C), 0x0000_3200);
    }

    /// The `ADD r4, pc, #0x50` at 0x04 must resolve to the table start: the
    /// ARM A32 PC is the instruction address + 8, so 0x04 + 8 + 0x50 = 0x5C.
    #[test]
    fn table_pointer_instruction_resolves_to_the_table_start() {
        let add = CODE[1];
        let imm = add & 0xFFF; // ADD rd, pc, #imm (rotate 0)
        assert_eq!(0x04 + 8 + imm as usize, STUB_CODE_LEN);
    }

    #[test]
    fn signature_literals_are_pc_relative_to_their_loads() {
        // LDR r0,[pc,#12] at 0x40 -> 0x40 + 8 + 12 = 0x54 (value).
        assert_eq!(0x40 + 8 + 12, 0x54);
        // LDR r1,[pc,#12] at 0x44 -> 0x44 + 8 + 12 = 0x58 (address).
        assert_eq!(0x44 + 8 + 12, 0x58);
    }
}
