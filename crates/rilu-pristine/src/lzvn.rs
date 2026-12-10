//! LZVN decompression (single-shot, bounded).
//!
//! Ported from Apple's LZVN reference decoder (`lzvn.c`, Copyright (c)
//! 2015-2016 Apple Inc., BSD-3-Clause — see `THIRD_PARTY_NOTICES.md`):
//! same opcode classification (including the `udef` invalid ranges) and
//! truncation rules, simplified to one-shot semantics: the output buffer
//! must be exactly large enough, the stream must end with `eos`, and any
//! truncation/overflow/invalid distance is an error — never a partial
//! write past `dst` bounds. Match copies are byte-by-byte (overlap
//! semantics exactly as the reference).

use rilu_abi::Status;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    SmlD,
    MedD,
    LrgD,
    PreD,
    LrgL,
    SmlL,
    LrgM,
    SmlM,
    Nop,
    Eos,
    Udef,
}

fn classify(opc: u8) -> Op {
    match opc {
        0x00..=0x05
        | 0x08..=0x0d
        | 0x10..=0x15
        | 0x18..=0x1d
        | 0x20..=0x25
        | 0x28..=0x2d
        | 0x30..=0x35
        | 0x38..=0x3d
        | 0x40..=0x45
        | 0x48..=0x4d
        | 0x50..=0x55
        | 0x58..=0x5d
        | 0x60..=0x65
        | 0x68..=0x6d
        | 0x80..=0x85
        | 0x88..=0x8d
        | 0x90..=0x95
        | 0x98..=0x9d
        | 0xc0..=0xc5
        | 0xc8..=0xcd => Op::SmlD,
        0xa0..=0xbf => Op::MedD,
        0x07 | 0x0f | 0x17 | 0x1f | 0x27 | 0x2f | 0x37 | 0x3f | 0x47 | 0x4f | 0x57 | 0x5f
        | 0x67 | 0x6f | 0x77 | 0x7f | 0x87 | 0x8f | 0x97 | 0x9f | 0xc7 | 0xcf => Op::LrgD,
        0x46 | 0x4e | 0x56 | 0x5e | 0x66 | 0x6e | 0x86 | 0x8e | 0x96 | 0x9e | 0xc6 | 0xce => {
            Op::PreD
        }
        0xe0 => Op::LrgL,
        0xe1..=0xef => Op::SmlL,
        0xf0 => Op::LrgM,
        0xf1..=0xff => Op::SmlM,
        0x0e | 0x16 => Op::Nop,
        0x06 => Op::Eos,
        _ => Op::Udef,
    }
}

fn extract(opc: u8, lsb: u32, width: u32) -> usize {
    // width <= 4 at every call site: shift cannot overflow u32.
    #[allow(clippy::arithmetic_side_effects)]
    let mask: u32 = (1u32 << width).wrapping_sub(1);
    usize::try_from((u32::from(opc) >> lsb) & mask).unwrap_or(0)
}

/// Decompress a complete LZVN stream into `dst`, returning bytes written.
///
/// # Errors
/// `INVALID_ARGUMENT` on truncated input, invalid opcode, invalid match
/// distance, or missing `eos`; `IO` when `dst` is too small.
#[allow(clippy::too_many_lines)]
// one opcode dispatch, mirroring the reference decoder
// sp/dp only advance after the per-opcode `remaining` checks below bound
// them by the input/output lengths; arithmetic is thereby range-proven.
#[allow(clippy::arithmetic_side_effects)]
pub fn decompress(src: &[u8], dst: &mut [u8]) -> Result<usize, Status> {
    let mut sp = 0usize;
    let mut dp = 0usize;
    let mut distance: usize = 0;
    loop {
        if sp >= src.len() {
            return Err(Status::INVALID_ARGUMENT);
        }
        let opc = src.get(sp).copied().ok_or(Status::INVALID_ARGUMENT)?;
        let remaining = src.len() - sp;
        match classify(opc) {
            Op::Eos => {
                if remaining < 8 {
                    return Err(Status::INVALID_ARGUMENT);
                }
                return Ok(dp);
            }
            Op::Udef => return Err(Status::INVALID_ARGUMENT),
            Op::Nop => {
                if remaining <= 1 {
                    return Err(Status::INVALID_ARGUMENT);
                }
                sp += 1;
            }
            Op::SmlD => {
                let opc_len = 2usize;
                let l = extract(opc, 6, 2);
                let m = extract(opc, 3, 3) + 3;
                if remaining <= opc_len + l {
                    return Err(Status::INVALID_ARGUMENT);
                }
                let d = (extract(opc, 0, 3) << 8)
                    | usize::from(src.get(sp + 1).copied().ok_or(Status::INVALID_ARGUMENT)?);
                distance = d;
                sp += opc_len;
                copy_literal(src, &mut sp, dst, &mut dp, l)?;
                copy_match(dst, &mut dp, m, distance)?;
            }
            Op::MedD => {
                let opc_len = 3usize;
                let l = extract(opc, 3, 2);
                if remaining <= opc_len + l {
                    return Err(Status::INVALID_ARGUMENT);
                }
                let b1 = src.get(sp + 1).copied().ok_or(Status::INVALID_ARGUMENT)?;
                let b2 = src.get(sp + 2).copied().ok_or(Status::INVALID_ARGUMENT)?;
                let opc23 = u16::from(b1) | (u16::from(b2) << 8);
                let m = ((extract(opc, 0, 3) << 2) | usize::from(opc23 & 0x3)) + 3;
                distance = usize::from(opc23 >> 2);
                sp += opc_len;
                copy_literal(src, &mut sp, dst, &mut dp, l)?;
                copy_match(dst, &mut dp, m, distance)?;
            }
            Op::LrgD => {
                let opc_len = 3usize;
                let l = extract(opc, 6, 2);
                let m = extract(opc, 3, 3) + 3;
                if remaining <= opc_len + l {
                    return Err(Status::INVALID_ARGUMENT);
                }
                let b1 = src.get(sp + 1).copied().ok_or(Status::INVALID_ARGUMENT)?;
                let b2 = src.get(sp + 2).copied().ok_or(Status::INVALID_ARGUMENT)?;
                distance = usize::from(b1) | (usize::from(b2) << 8);
                sp += opc_len;
                copy_literal(src, &mut sp, dst, &mut dp, l)?;
                copy_match(dst, &mut dp, m, distance)?;
            }
            Op::PreD => {
                let opc_len = 1usize;
                let l = extract(opc, 6, 2);
                let m = extract(opc, 3, 3) + 3;
                if remaining <= opc_len + l {
                    return Err(Status::INVALID_ARGUMENT);
                }
                sp += opc_len;
                copy_literal(src, &mut sp, dst, &mut dp, l)?;
                copy_match(dst, &mut dp, m, distance)?;
            }
            Op::SmlL => {
                let l = extract(opc, 0, 4);
                if remaining <= 1 + l {
                    return Err(Status::INVALID_ARGUMENT);
                }
                sp += 1;
                copy_literal(src, &mut sp, dst, &mut dp, l)?;
            }
            Op::LrgL => {
                if remaining <= 2 {
                    return Err(Status::INVALID_ARGUMENT);
                }
                let l = usize::from(src.get(sp + 1).copied().ok_or(Status::INVALID_ARGUMENT)?) + 16;
                if remaining <= 2 + l {
                    return Err(Status::INVALID_ARGUMENT);
                }
                sp += 2;
                copy_literal(src, &mut sp, dst, &mut dp, l)?;
            }
            Op::SmlM => {
                let m = extract(opc, 0, 4);
                if remaining <= 1 {
                    return Err(Status::INVALID_ARGUMENT);
                }
                sp += 1;
                copy_match(dst, &mut dp, m, distance)?;
            }
            Op::LrgM => {
                if remaining <= 2 {
                    return Err(Status::INVALID_ARGUMENT);
                }
                let m = usize::from(src.get(sp + 1).copied().ok_or(Status::INVALID_ARGUMENT)?) + 16;
                sp += 2;
                copy_match(dst, &mut dp, m, distance)?;
            }
        }
    }
}

fn copy_literal(
    src: &[u8],
    sp: &mut usize,
    dst: &mut [u8],
    dp: &mut usize,
    len: usize,
) -> Result<(), Status> {
    let end = sp.checked_add(len).ok_or(Status::INVALID_ARGUMENT)?;
    let dend = dp.checked_add(len).ok_or(Status::IO)?;
    if dend > dst.len() {
        return Err(Status::IO);
    }
    let s = src.get(*sp..end).ok_or(Status::INVALID_ARGUMENT)?;
    let d = dst.get_mut(*dp..dend).ok_or(Status::IO)?;
    d.copy_from_slice(s);
    *sp = end;
    *dp = dend;
    Ok(())
}

fn copy_match(dst: &mut [u8], dp: &mut usize, len: usize, distance: usize) -> Result<(), Status> {
    if distance == 0 || distance > *dp {
        return Err(Status::INVALID_ARGUMENT);
    }
    let end = dp.checked_add(len).ok_or(Status::IO)?;
    if end > dst.len() {
        return Err(Status::IO);
    }
    for i in 0..len {
        let at = dp.checked_add(i).ok_or(Status::INVALID_ARGUMENT)?;
        let from = at.checked_sub(distance).ok_or(Status::INVALID_ARGUMENT)?;
        let byte = dst.get(from).copied().ok_or(Status::INVALID_ARGUMENT)?;
        if let Some(slot) = dst.get_mut(at) {
            *slot = byte;
        }
    }
    *dp = end;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eos() -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = 0x06;
        b
    }

    #[test]
    fn literal_only_stream() {
        let mut src = alloc::vec![0xe3u8, b'a', b'b', b'c'];
        src.extend_from_slice(&eos());
        let mut dst = [0u8; 8];
        let n = decompress(&src, &mut dst).unwrap_or(usize::MAX);
        assert_eq!(n, 3);
        assert_eq!(&dst[..3], b"abc");
    }

    #[test]
    fn large_literal_stream() {
        let mut src = alloc::vec![0xe0u8, 0u8]; // len 16
        src.extend_from_slice(b"0123456789abcdef");
        src.extend_from_slice(&eos());
        let mut dst = [0u8; 32];
        let n = decompress(&src, &mut dst).unwrap_or(usize::MAX);
        assert_eq!(n, 16);
        assert_eq!(&dst[..16], b"0123456789abcdef");
    }

    #[test]
    fn small_match_repeats_pattern() {
        // literal "ab" (sml_l 0xE2), then sml_d L=0 M=3(000+3) D=2:
        // opc = 00 000 000 = 0x00, dist low byte 0x02 (D=2).
        let mut src = alloc::vec![0xe2u8, b'a', b'b', 0x00, 0x02];
        src.extend_from_slice(&eos());
        let mut dst = [0u8; 8];
        let n = decompress(&src, &mut dst).unwrap_or(usize::MAX);
        assert_eq!(n, 5);
        assert_eq!(&dst[..5], b"ababa");
    }

    #[test]
    fn previous_distance_match() {
        // "ab", sml_d D=2 M=3 as above, then pre_d: LL=00 MMM=001(->4) 110
        // opc = 00 001 110 = 0x0e is nop; use MMM=000: 0x06 is eos!
        // pre_d with M=3 needs LLMMM110 with MMM=000 -> 0x06 = eos opcode,
        // so use MMM=001 (M=4): opc = 00 001 110 = 0x0E... that's nop per
        // table (14). pre_d valid range starts at 0x46 (LL=01). Use
        // LL=01 (1 literal 'c') MMM=000: opc = 01 000 110 = 0x46, literal 'c',
        // match M=3 D=2 (prev) -> 'a','b','a' => "ababa" + 'c' + "aba"
        let mut src = alloc::vec![0xe2u8, b'a', b'b', 0x00, 0x02, 0x46, b'c'];
        src.extend_from_slice(&eos());
        let mut dst = [0u8; 16];
        let n = decompress(&src, &mut dst).unwrap_or(usize::MAX);
        assert_eq!(n, 9);
        assert_eq!(&dst[..9], b"ababacaca");
        // full: ababa + c + aca (D=2 from index 6: idx4='a', idx5='c', idx6='a')
    }

    #[test]
    fn truncated_and_invalid_inputs_fail() {
        let mut dst = [0u8; 8];
        assert!(decompress(&[0xe3, b'a'], &mut dst).is_err());
        assert!(decompress(&[0x06, 0, 0], &mut dst).is_err()); // eos needs 8 bytes
        // udef opcode 0x1e
        let mut src = alloc::vec![0x1eu8];
        src.extend_from_slice(&eos());
        assert!(decompress(&src, &mut dst).is_err());
        // match distance beyond output start
        let mut src2 = alloc::vec![0x02u8, 0x05]; // sml_d D=5 with no output yet
        src2.extend_from_slice(&eos());
        assert!(decompress(&src2, &mut dst).is_err());
    }

    #[test]
    fn output_too_small_fails_closed() {
        let mut src = alloc::vec![0xe3u8, b'a', b'b', b'c'];
        src.extend_from_slice(&eos());
        let mut dst = [0u8; 2];
        assert_eq!(decompress(&src, &mut dst), Err(Status::IO));
    }
}
