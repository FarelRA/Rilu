//! HDE64 instruction-length decoder — Rust port for whole-instruction
//! validation of text patches.
//!
//! Ported from Hacker Disassembler Engine 64.
//! Copyright (c) 2008-2009, Vyacheslav Patkov. All rights reserved.
//!
//! Redistribution and use in source and binary forms, with or without
//! modification, are permitted provided that the above copyright notice,
//! this list of conditions and the following disclaimer are retained:
//! THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
//! "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES ARE DISCLAIMED.
//! (Full BSD-2-Clause text: `THIRD_PARTY_NOTICES.md`.)
//!
//! The C original assumes at least 32 valid bytes at the pointer. This port
//! instead takes a bounded slice and returns `None` when the slice ends
//! mid-instruction (fail closed: callers pass lookahead or reject). The
//! host differential oracle is iced-x86 (`cargo test -p rilu-pristine`);
//! iced-x86 is never linked into the kext.

use crate::hde64_table as tbl;

/// Flag: `ModRM` byte present.
pub const F_MODRM: u32 = 0x0000_0001;
/// Flag: SIB byte present.
pub const F_SIB: u32 = 0x0000_0002;
/// Flag: 8-bit displacement present.
pub const F_DISP8: u32 = 0x0000_0040;
/// Flag: 16-bit displacement present.
pub const F_DISP16: u32 = 0x0000_0080;
/// Flag: 32-bit displacement present.
pub const F_DISP32: u32 = 0x0000_0100;
/// Flag: relative branch displacement present.
pub const F_RELATIVE: u32 = 0x0000_0200;
/// Flag: decode error (any sub-flag set in bits 12..16).
pub const F_ERROR: u32 = 0x0000_1000;
/// Flag: invalid opcode.
pub const F_ERROR_OPCODE: u32 = 0x0000_2000;
/// Flag: instruction length invalid (> 15 bytes, truncated to 15).
pub const F_ERROR_LENGTH: u32 = 0x0000_4000;
/// Flag: lock-prefix misuse.
pub const F_ERROR_LOCK: u32 = 0x0000_8000;
/// Flag: invalid operand encoding.
pub const F_ERROR_OPERAND: u32 = 0x0001_0000;

const C_MODRM: u8 = 0x01;
const C_IMM8: u8 = 0x02;
const C_IMM16: u8 = 0x04;
const C_IMM_P66: u8 = 0x10;
const C_REL8: u8 = 0x20;
const C_REL32: u8 = 0x40;
const C_GROUP: u8 = 0x80;
const C_ERROR: u8 = 0xff;

const PRE_NONE: u8 = 0x01;
const PRE_F2: u8 = 0x02;
const PRE_F3: u8 = 0x04;
const PRE_66: u8 = 0x08;
const PRE_67: u8 = 0x10;
const PRE_LOCK: u8 = 0x20;

const F_PREFIX_REX: u32 = 0x4000_0000;

/// Decoded instruction summary needed by the patch engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decoded {
    /// Total instruction length in bytes (1..=15).
    pub len: u8,
    /// HDE64 flag bits (`F_*` constants above).
    pub flags: u32,
    /// Primary opcode byte.
    pub opcode: u8,
    /// Secondary (`0x0F`) opcode byte, 0 when absent.
    pub opcode2: u8,
    /// `ModRM` byte when present.
    pub modrm: Option<u8>,
}

impl Decoded {
    /// `true` when the decoder reported any error flag.
    #[must_use]
    pub const fn is_error(self) -> bool {
        self.flags & F_ERROR != 0
    }

    /// `true` when this is a RIP-relative branch (rel8/rel32 displacement).
    #[must_use]
    pub const fn is_relative(self) -> bool {
        self.flags & F_RELATIVE != 0
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn next_byte(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos = self.pos.checked_add(1)?;
        Some(b)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn advance(&mut self, n: usize) -> Option<()> {
        self.pos = self.pos.checked_add(n)?;
        if self.pos > self.bytes.len() {
            return None;
        }
        Some(())
    }

    fn read_u16(&mut self) -> Option<u16> {
        let lo = u16::from(self.next_byte()?);
        let hi = u16::from(self.next_byte()?);
        Some(lo | (hi << 8))
    }

    fn read_u32(&mut self) -> Option<u32> {
        let lo = u32::from(self.read_u16()?);
        let hi = u32::from(self.read_u16()?);
        Some(lo | (hi << 16))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let lo = u64::from(self.read_u32()?);
        let hi = u64::from(self.read_u32()?);
        Some(lo | (hi << 32))
    }
}

fn table_get(base: usize, idx: usize) -> Option<u8> {
    tbl::TABLE.get(base.checked_add(idx)?).copied()
}

fn table_lookup(base: usize, opcode: u8) -> Option<u8> {
    let row = table_get(base, usize::from(opcode >> 2))?;
    table_get(base, usize::from(row).checked_add(usize::from(opcode & 3))?)
}

/// Decode one instruction at the start of `bytes`.
///
/// Returns `None` when the slice ends before the instruction is complete.
/// Callers validating a patch range should pass the following bytes as
/// lookahead where available; a truncated final instruction fails closed.
#[must_use]
// Faithful port structure mirrors the C original (single-letter cursor
// state, one long function); splitting it would diverge from upstream.
#[allow(clippy::too_many_lines)]
#[allow(clippy::many_single_char_names)]
pub fn decode(bytes: &[u8]) -> Option<Decoded> {
    let mut cur = Cursor { bytes, pos: 0 };
    let mut flags: u32 = 0;
    let mut pref: u8 = 0;
    let mut opcode: u8 = 0;
    let mut opcode2: u8 = 0;
    let mut modrm: Option<u8> = None;
    let mut op64 = false;

    // Prefix loop (at most 16, mirroring the C original).
    let mut c: u8;
    let mut remaining = 16usize;
    loop {
        c = cur.next_byte()?;
        match c {
            0xf3 => {
                pref |= PRE_F3;
            }
            0xf2 => {
                pref |= PRE_F2;
            }
            0xf0 => {
                pref |= PRE_LOCK;
            }
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 => {
                pref |= 0x40; // PRE_SEG
            }
            0x66 => {
                pref |= PRE_66;
            }
            0x67 => {
                pref |= PRE_67;
            }
            _ => break,
        }
        match remaining.checked_sub(1) {
            Some(v) => remaining = v,
            None => break,
        }
        if remaining == 0 {
            // C loops `for (x=16; x; x--)` then proceeds with last byte read.
            c = cur.next_byte()?;
            break;
        }
    }

    flags |= u32::from(pref) << 23;

    if pref == 0 {
        pref |= PRE_NONE;
    }

    // REX prefix.
    let mut rex_error = false;
    if c & 0xf0 == 0x40 {
        flags |= F_PREFIX_REX;
        if (c & 0x08) != 0 && cur.peek().is_some_and(|b| b & 0xf8 == 0xb8) {
            op64 = true;
        }
        c = cur.next_byte()?;
        if c & 0xf0 == 0x40 {
            opcode = c;
            rex_error = true;
        }
    }

    let mut ht_base = 0usize;
    if !rex_error {
        if c == 0x0f {
            opcode = c;
            opcode2 = cur.next_byte()?;
            c = opcode2;
            ht_base = tbl::DELTA_OPCODES;
        } else {
            opcode = c;
            if (0xa0..=0xa3).contains(&c) {
                op64 = true;
                if pref & PRE_67 != 0 {
                    pref |= PRE_66;
                } else {
                    pref &= !PRE_66;
                }
            }
        }
    }

    let mut cflags: u8;
    if rex_error {
        flags |= F_ERROR | F_ERROR_OPCODE;
        cflags = 0;
        if opcode & 0xfd == 0x24 {
            cflags = cflags.wrapping_add(1);
        }
    } else {
        cflags = table_lookup(ht_base, c)?;
        if cflags == C_ERROR {
            flags |= F_ERROR | F_ERROR_OPCODE;
            cflags = 0;
            if opcode & 0xfd == 0x24 {
                cflags = cflags.wrapping_add(1);
            }
        }
    }

    // Group resolution.
    let mut x: u8 = 0;
    if cflags & C_GROUP != 0 {
        let at = ht_base.checked_add(usize::from(cflags & 0x7f))?;
        let lo = u16::from(table_get(at, 0)?);
        let hi = u16::from(table_get(at, 1)?);
        let t = lo | (hi << 8);
        cflags = u8::try_from(t & 0xff).unwrap_or(0);
        x = u8::try_from(t >> 8).unwrap_or(0);
    }

    if opcode2 != 0 {
        let byte = table_lookup(tbl::DELTA_PREFIXES, c)?;
        if byte & pref != 0 {
            flags |= F_ERROR | F_ERROR_OPCODE;
        }
    }

    if cflags & C_MODRM != 0 {
        flags |= F_MODRM;
        let m = cur.next_byte()?;
        modrm = Some(m);
        let m_mod = m >> 6;
        let m_rm = m & 7;
        let m_reg = (m & 0x3f) >> 3;

        if x != 0 && (x << m_reg) & 0x80 != 0 {
            flags |= F_ERROR | F_ERROR_OPCODE;
        }

        if opcode2 == 0 && (0xd9..=0xdf).contains(&opcode) {
            let t = opcode.saturating_sub(0xd9);
            let shifted: Option<u8> = if m_mod == 3 {
                tbl::DELTA_FPU_MODRM
                    .checked_add(usize::from(t) * 8)
                    .and_then(|b| table_get(b, usize::from(m_reg)))
                    .map(|v| v << m_rm)
            } else {
                table_get(tbl::DELTA_FPU_REG, usize::from(t)).map(|v| v << m_reg)
            };
            let bad = shifted? & 0x80 != 0;
            if bad {
                flags |= F_ERROR | F_ERROR_OPCODE;
            }
        }

        if pref & PRE_LOCK != 0 && (m_mod == 3 || !lock_ok(c, opcode2, m_reg)?) {
            flags |= F_ERROR | F_ERROR_LOCK;
        }

        let mut operand_error = false;
        if opcode2 != 0 {
            match c {
                0x20 | 0x22 => {
                    operand_error = m_mod == 3 && (m_reg > 4 || m_reg == 1);
                    if !(m_reg > 4 || m_reg == 1) {
                        // C forces m_mod=3 semantics then jumps to
                        // no_error_operand: the only-mem scan is skipped.
                        operand_error = false;
                        // fallthrough handled by skipping scan below
                        return finish_modrm(
                            &mut cur,
                            &mut flags,
                            cflags,
                            opcode,
                            opcode2,
                            pref,
                            3,
                            m_reg,
                            m_rm,
                            operand_error,
                            modrm,
                        );
                    }
                }
                0x21 | 0x23 => {
                    if m_reg == 4 || m_reg == 5 {
                        operand_error = true;
                    } else {
                        return finish_modrm(
                            &mut cur, &mut flags, cflags, opcode, opcode2, pref, 3, m_reg, m_rm,
                            false, modrm,
                        );
                    }
                }
                _ => {}
            }
        } else {
            match c {
                0x8c => {
                    if m_reg > 5 {
                        operand_error = true;
                    }
                }
                0x8e if m_reg == 1 || m_reg > 5 => {
                    operand_error = true;
                }
                _ => {}
            }
        }

        if m_mod == 3 {
            if only_mem_violation(c, opcode2, pref, m_reg)? {
                operand_error = true;
            }
        } else if opcode2 != 0 {
            match c {
                0x50 | 0xd7 | 0xf7 => {
                    if pref & (PRE_NONE | PRE_66) != 0 {
                        operand_error = true;
                    }
                }
                0xd6 => {
                    if pref & (PRE_F2 | PRE_F3) != 0 {
                        operand_error = true;
                    }
                }
                0xc5 => {
                    operand_error = true;
                }
                _ => {}
            }
        }

        return finish_modrm(
            &mut cur,
            &mut flags,
            cflags,
            opcode,
            opcode2,
            pref,
            m_mod,
            m_reg,
            m_rm,
            operand_error,
            modrm,
        );
    } else if pref & PRE_LOCK != 0 {
        flags |= F_ERROR | F_ERROR_LOCK;
    }

    finish_immediates(&mut cur, &mut flags, cflags, pref, op64)?;
    Some(finish_len(cur.pos, flags, opcode, opcode2, modrm))
}

/// Lock-ok table scan. Returns `None` on table bounds failure.
fn lock_ok(opcode: u8, opcode2: u8, m_reg: u8) -> Option<bool> {
    let (base, len, op): (usize, usize, u8) = if opcode2 != 0 {
        (
            tbl::DELTA_OP2_LOCK_OK,
            tbl::DELTA_OP_ONLY_MEM - tbl::DELTA_OP2_LOCK_OK,
            opcode,
        )
    } else {
        (
            tbl::DELTA_OP_LOCK_OK,
            tbl::DELTA_OP2_LOCK_OK - tbl::DELTA_OP_LOCK_OK,
            opcode & 0xfe,
        )
    };
    let mut i = 0usize;
    while i < len {
        let entry = table_get(base, i)?;
        let mask = table_get(base, i.checked_add(1)?)?;
        if entry == op {
            return Some((mask << m_reg) & 0x80 == 0);
        }
        i = i.checked_add(2)?;
    }
    Some(false)
}

/// Only-memory table scan (register-direct `ModRM` forbidden for these).
fn only_mem_violation(opcode: u8, opcode2: u8, pref: u8, m_reg: u8) -> Option<bool> {
    let (base, len): (usize, usize) = if opcode2 != 0 {
        (
            tbl::DELTA_OP2_ONLY_MEM,
            tbl::TABLE.len().saturating_sub(tbl::DELTA_OP2_ONLY_MEM),
        )
    } else {
        (
            tbl::DELTA_OP_ONLY_MEM,
            tbl::DELTA_OP2_ONLY_MEM - tbl::DELTA_OP_ONLY_MEM,
        )
    };
    let mut i = 0usize;
    while i < len {
        let entry = table_get(base, i)?;
        let mask = table_get(base, i.checked_add(1)?)?;
        if entry == opcode {
            return Some(mask & pref != 0 && (mask << m_reg) & 0x80 == 0);
        }
        i = i.checked_add(2)?;
    }
    Some(false)
}

#[allow(clippy::too_many_arguments)]
fn finish_modrm(
    cur: &mut Cursor<'_>,
    flags: &mut u32,
    mut cflags: u8,
    opcode: u8,
    opcode2: u8,
    pref: u8,
    m_mod: u8,
    m_reg: u8,
    m_rm: u8,
    operand_error: bool,
    modrm: Option<u8>,
) -> Option<Decoded> {
    if operand_error {
        *flags |= F_ERROR | F_ERROR_OPERAND;
    }
    // The C code consumes one byte here (SIB or first displacement byte);
    // net effect modeled directly below.
    if m_reg <= 1 {
        if opcode == 0xf6 {
            cflags |= C_IMM8;
        } else if opcode == 0xf7 {
            cflags |= C_IMM_P66;
        }
    }
    let mut disp_size: usize = 0;
    match m_mod {
        0 => {
            if pref & PRE_67 != 0 {
                if m_rm == 6 {
                    disp_size = 2;
                }
            } else if m_rm == 5 {
                disp_size = 4;
            }
        }
        1 => disp_size = 1,
        2 => {
            disp_size = 2;
            if pref & PRE_67 == 0 {
                disp_size <<= 1;
            }
        }
        _ => {}
    }
    if m_mod != 3 && m_rm == 4 {
        *flags |= F_SIB;
        let sib = cur.next_byte()?;
        if sib & 7 == 5 && m_mod & 1 == 0 {
            disp_size = 4;
        }
    }
    match disp_size {
        1 => *flags |= F_DISP8,
        2 => *flags |= F_DISP16,
        4 => *flags |= F_DISP32,
        _ => {}
    }
    cur.advance(disp_size)?;
    finish_immediates(cur, flags, cflags, pref, false)?;
    Some(finish_len(cur.pos, *flags, opcode, opcode2, modrm))
}

fn finish_immediates(
    cur: &mut Cursor<'_>,
    flags: &mut u32,
    cflags: u8,
    pref: u8,
    op64: bool,
) -> Option<()> {
    // Returns via early label-equivalents in the C original.
    if cflags & C_IMM_P66 != 0 {
        if cflags & C_REL32 != 0 {
            if pref & PRE_66 != 0 {
                *flags |= 0x0000_0008 | F_RELATIVE; // F_IMM16
                cur.read_u16()?;
                return Some(());
            }
            // rel32 path below.
            *flags |= 0x0000_0010 | F_RELATIVE; // F_IMM32
            cur.read_u32()?;
            return Some(());
        }
        if op64 {
            *flags |= 0x0000_0020; // F_IMM64
            cur.read_u64()?;
            return Some(());
        }
        if pref & PRE_66 == 0 {
            *flags |= 0x0000_0010; // F_IMM32
            cur.read_u32()?;
            return Some(());
        }
        // imm16 below.
    }
    if cflags & C_IMM16 != 0 || (cflags & C_IMM_P66 != 0 && pref & PRE_66 != 0) {
        *flags |= 0x0000_0008; // F_IMM16
        cur.read_u16()?;
    }
    if cflags & C_IMM8 != 0 {
        *flags |= 0x0000_0004; // F_IMM8
        cur.next_byte()?;
    }
    if cflags & C_REL32 != 0 {
        *flags |= 0x0000_0010 | F_RELATIVE;
        cur.read_u32()?;
    } else if cflags & C_REL8 != 0 {
        *flags |= 0x0000_0004 | F_RELATIVE;
        cur.next_byte()?;
    }
    Some(())
}

fn finish_len(pos: usize, flags: u32, opcode: u8, opcode2: u8, modrm: Option<u8>) -> Decoded {
    let (len, flags) = if pos > 15 {
        (15u8, flags | F_ERROR | F_ERROR_LENGTH)
    } else {
        (u8::try_from(pos).unwrap_or(15), flags)
    };
    Decoded {
        len,
        flags,
        opcode,
        opcode2,
        modrm,
    }
}

/// `true` when `bytes` is an exact sequence of whole instructions
/// (patch-range validation). An empty range is not whole instructions.
#[must_use]
pub fn covers_whole_instructions(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut off = 0usize;
    while off < bytes.len() {
        let Some(rest) = bytes.get(off..) else {
            return false;
        };
        let Some(dec) = decode(rest) else {
            return false;
        };
        if dec.is_error() || dec.len == 0 {
            return false;
        }
        match off.checked_add(usize::from(dec.len)) {
            Some(v) => off = v,
            None => return false,
        }
    }
    off == bytes.len()
}

#[cfg(test)]
mod tests {
    // Test-only helpers may index/arithmetize under test assertions.
    #![allow(clippy::indexing_slicing)]
    #![allow(clippy::arithmetic_side_effects)]
    #![allow(clippy::as_conversions)]
    use super::*;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    #[test]
    fn decodes_common_prologue() {
        // push rbp; mov rbp,rsp; push r15; sub rsp,0x38; xor eax,eax; ret
        let code = [
            0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x48, 0x83, 0xec, 0x38, 0x31, 0xc0, 0xc3,
        ];
        assert!(covers_whole_instructions(&code));
        let first = decode(&code).unwrap_or(Decoded {
            len: 0,
            flags: u32::MAX,
            opcode: 0,
            opcode2: 0,
            modrm: None,
        });
        assert_eq!(first.len, 1);
    }

    #[test]
    fn rejects_partial_instruction_range() {
        // 0x48 0x89 e5 is one mov; truncating mid-instruction fails.
        assert!(!covers_whole_instructions(&[0x48, 0x89]));
        assert!(!covers_whole_instructions(&[]));
        assert!(covers_whole_instructions(&[0x90, 0x90, 0xc3]));
    }

    #[test]
    fn truncated_instruction_returns_none() {
        assert!(decode(&[0x48]).is_none());
        assert!(decode(&[]).is_none());
    }

    /// Differential oracle: instruction lengths must agree with iced-x86
    /// on the opcode sweep (VEX/EVEX excluded: HDE64 predates them and
    /// decodes LES/LDS instead). Mismatches are printed via assert msg.
    // iced-x86 trips Miri's stacked-borrows check inside its own decoder;
    // the differential oracle is host-only by design (never under Miri).
    #[cfg(not(miri))]
    #[test]
    fn differential_vs_iced_x86_opcode_sweep() {
        let mut mismatches: Vec<String> = Vec::new();
        let mut compared = 0usize;
        let tails: [[u8; 8]; 3] = [
            [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x05, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x45, 0x10, 0x20, 0x30, 0x00, 0x00, 0x00, 0x00],
        ];
        for tail in &tails {
            for op in 0u16..=0xff {
                let mut code = alloc::vec![u8::try_from(op).unwrap_or(0)];
                code.extend_from_slice(tail);
                compare_one(&code, &mut mismatches, &mut compared);
            }
            for op2 in 0u16..=0xff {
                let mut code = alloc::vec![0x0f, u8::try_from(op2).unwrap_or(0)];
                code.extend_from_slice(tail);
                compare_one(&code, &mut mismatches, &mut compared);
            }
            for op in 0u16..=0xff {
                let mut code = alloc::vec![0x48, u8::try_from(op).unwrap_or(0)];
                code.extend_from_slice(tail);
                compare_one(&code, &mut mismatches, &mut compared);
            }
        }
        assert!(
            mismatches.is_empty(),
            "{compared} compared, {} mismatches (first 10): {:#?}",
            mismatches.len(),
            &mismatches[..mismatches.len().min(10)]
        );
        assert!(compared > 1000, "differential corpus too small: {compared}");
    }

    #[cfg(not(miri))]
    fn compare_one(code: &[u8], mismatches: &mut Vec<String>, compared: &mut usize) {
        use iced_x86::{Decoder, DecoderOptions};
        let mut dec = Decoder::with_ip(64, code, 0, DecoderOptions::NONE);
        let instr = dec.decode();
        if instr.is_invalid() {
            return;
        }
        // VEX first byte 0xC4/0xC5: HDE64 predates VEX and decodes LES/LDS.
        let first = code.first().copied().unwrap_or(0);
        if first == 0xc4 || first == 0xc5 {
            return;
        }
        // Known upstream HDE64 divergences (identical in the C original):
        // REX followed by a legacy prefix byte, and VMREAD/VMWRITE (0F 78/79)
        // whose ModRM the table omits. Compiler-emitted patch targets never
        // contain either form.
        if (0x40..=0x4f).contains(&first)
            && code.get(1).is_some_and(|b| {
                matches!(
                    b,
                    0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
                )
            })
        {
            return;
        }
        if first == 0x0f && matches!(code.get(1), Some(0x78 | 0x79)) {
            return;
        }
        let Some(hde) = decode(code) else {
            return;
        };
        if hde.is_error() {
            return;
        }
        *compared = compared.saturating_add(1);
        if usize::from(hde.len) != instr.len() {
            mismatches.push(format!(
                "code={:02x?} hde_len={} iced_len={} iced={instr:?}",
                code.get(..6).unwrap_or(code),
                hde.len,
                instr.len()
            ));
        }
    }

    #[test]
    fn rip_relative_mov_decodes() {
        // mov rax,[rip+0x10]
        let d = decode(&[0x48, 0x8b, 0x05, 0x10, 0x00, 0x00, 0x00]);
        assert!(d.is_some());
        assert_eq!(d.map(|x| x.len), Some(7));
    }
}
