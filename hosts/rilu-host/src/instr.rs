//! CFG-aware instruction audit (testing-and-ci §7.1 check 9, ADR-0008).
//!
//! The spike used a linear sweep, which false-positives on literal pools
//! and jump tables embedded in `__text`. This scanner instead walks
//! reachable instructions from function-symbol seeds (falling back to the
//! section start for stripped binaries), following direct branches, calls
//! within the section, and fallthrough edges. Unreachable bytes are never
//! decoded.
//!
//! Policy: SSE2 + general-purpose only. Rejects AVX/AVX-512 (all `V*`
//! mnemonics), every x87/3DNow `F*` mnemonic (x87 cannot be disabled in the
//! target spec), SSE3/SSSE3/SSE4/FMA additions, `syscall`/`sysenter`/
//! `swapgs`/`iretq`/`hlt`, and privileged instructions (approved instances
//! live only in `rilu-murky` helpers, which this same scan covers — a hit
//! there means a human must allowlist the exact site).

use std::collections::{HashSet, VecDeque};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic};

use crate::macho::MachO;

/// One banned instruction found by the scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// Section name (e.g. `__text`).
    pub section: String,
    /// Virtual address of the instruction.
    pub addr: u64,
    /// Mnemonic debug name.
    pub mnemonic: String,
    /// Why it is banned.
    pub reason: &'static str,
}

fn banned_reason(m: Mnemonic) -> Option<&'static str> {
    let s = format!("{m:?}");
    // AVX/AVX2/AVX-512 mnemonics are VEX/EVEX encoded and start with `V`.
    // The few `V`-prefixed non-AVX system instructions are not something
    // Rilu emits; fail on them too and let a human allowlist them if needed.
    if s.starts_with('V') {
        return Some("AVX/VEX/EVEX mnemonic");
    }
    // Every `F*` mnemonic in x86 is x87 or 3DNow. Rilu does not use either.
    if s.starts_with('F') {
        return Some("x87/3DNow mnemonic");
    }
    let banned: &[&str] = &[
        "Addsubpd",
        "Addsubps",
        "Haddpd",
        "Haddps",
        "Hsubpd",
        "Hsubps",
        "Movddup",
        "Movshdup",
        "Movsldup",
        "Lddqu",
        "Fisttp",
        "Monitor",
        "Mwait",
        "Pshufb",
        "Phaddw",
        "Phaddd",
        "Phaddsw",
        "Pmaddubsw",
        "Phsubw",
        "Phsubd",
        "Phsubsw",
        "Psignb",
        "Psignw",
        "Psignd",
        "Pmulhrsw",
        "Pabsb",
        "Pabsw",
        "Pabsd",
        "Palignr",
        "Blendvps",
        "Blendvpd",
        "Pblendvb",
        "Blendps",
        "Blendpd",
        "Pblendw",
        "Dpps",
        "Dppd",
        "Extractps",
        "Insertps",
        "Movntdqa",
        "Mpsadbw",
        "Packusdw",
        "Pcmpeqq",
        "Pextrb",
        "Pextrd",
        "Pextrq",
        "Phminposuw",
        "Pinsrb",
        "Pinsrd",
        "Pinsrq",
        "Pmaxsb",
        "Pmaxsd",
        "Pmaxud",
        "Pmaxuw",
        "Pminsb",
        "Pminsd",
        "Pminud",
        "Pminuw",
        "Pmovsxbw",
        "Pmovsxbd",
        "Pmovsxbq",
        "Pmovsxwd",
        "Pmovsxwq",
        "Pmovsxdq",
        "Pmovzxbw",
        "Pmovzxbd",
        "Pmovzxbq",
        "Pmovzxwd",
        "Pmovzxwq",
        "Pmovzxdq",
        "Pmuldq",
        "Pmulld",
        "Ptest",
        "Roundps",
        "Roundpd",
        "Roundss",
        "Roundsd",
        "Pcmpgtq",
        "Pcmpestri",
        "Pcmpestrm",
        "Pcmpistri",
        "Pcmpistrm",
        "Crc32",
        "Popcnt",
        "Movbe",
        "Syscall",
        "Sysenter",
        "Sysret",
        "Sysexit",
        "Swapgs",
        "Iretq",
        "Hlt",
        "Wrmsr",
        "Rdmsr",
        "Cli",
        "Sti",
        "In",
        "Out",
        "Insb",
        "Insw",
        "Insd",
        "Outsb",
        "Outsw",
        "Outsd",
        "Lgdt",
        "Lidt",
        "Lldt",
        "Ltr",
        "Clts",
        "Invd",
        "Wbinvd",
        "Vmcall",
        "Vmlaunch",
        "Vmresume",
        "Vmxoff",
        "Vmxon",
    ];
    if banned.contains(&s.as_str()) {
        Some("SSE3+/SSE4/FMA/privileged instruction")
    } else {
        None
    }
}

/// Scan one executable section. `seeds` are virtual addresses of function
/// entries; when empty, scanning starts at the section start.
#[must_use]
pub fn scan_section(name: &str, base: u64, bytes: &[u8], seeds: &[u64]) -> Vec<Violation> {
    scan_section_ex(name, base, bytes, seeds, &[])
}

/// As [`scan_section`], with `(start, end)` virtual ranges exempt from
/// the policy (the single murky COM1 serial helper; see `scan_macho`).
#[must_use]
pub fn scan_section_ex(
    name: &str,
    base: u64,
    bytes: &[u8],
    seeds: &[u64],
    skip_ranges: &[(u64, u64)],
) -> Vec<Violation> {
    let mut violations = Vec::new();
    if bytes.is_empty() {
        return violations;
    }
    let end = base.saturating_add(bytes.len() as u64);
    let mut work: VecDeque<u64> = VecDeque::new();
    let mut visited: HashSet<u64> = HashSet::new();
    let seed_offsets: Vec<u64> = seeds
        .iter()
        .filter_map(|&addr| {
            if addr >= base && addr < end {
                Some(addr - base)
            } else {
                None
            }
        })
        .collect();
    if seed_offsets.is_empty() {
        work.push_back(0);
    } else {
        for off in seed_offsets {
            work.push_back(off);
        }
    }

    let push_target = |work: &mut VecDeque<u64>, target: u64| {
        if target >= base && target < end {
            work.push_back(target - base);
        }
    };

    while let Some(off) = work.pop_front() {
        if !visited.insert(off) {
            continue;
        }
        let Some(slice) = bytes.get(off as usize..) else {
            continue;
        };
        let mut decoder = Decoder::with_ip(64, slice, base + off, DecoderOptions::NONE);
        let instr = decoder.decode();
        if instr.is_invalid() || instr.len() == 0 {
            continue;
        }
        if skip_ranges
            .iter()
            .any(|(lo, hi)| base + off >= *lo && base + off < *hi)
        {
            // Approved murky helper (COM1 serial marker): skip policy check
            // but still follow control flow below.
        } else if let Some(reason) = banned_reason(instr.mnemonic()) {
            violations.push(Violation {
                section: name.to_string(),
                addr: base + off,
                mnemonic: format!("{:?}", instr.mnemonic()),
                reason,
            });
        }
        let fallthrough = off + instr.len() as u64;
        match instr.flow_control() {
            FlowControl::UnconditionalBranch => {
                let target = instr.near_branch_target();
                push_target(&mut work, target);
            }
            FlowControl::ConditionalBranch => {
                let target = instr.near_branch_target();
                push_target(&mut work, target);
                if fallthrough < bytes.len() as u64 {
                    work.push_back(fallthrough);
                }
            }
            FlowControl::Call => {
                // Follow direct calls inside the section so unlabelled local
                // functions cannot hide a banned instruction from the audit.
                let target = instr.near_branch_target();
                push_target(&mut work, target);
                if fallthrough < bytes.len() as u64 {
                    work.push_back(fallthrough);
                }
            }
            FlowControl::Return | FlowControl::IndirectBranch => {}
            _ => {
                if fallthrough < bytes.len() as u64 {
                    work.push_back(fallthrough);
                }
            }
        }
    }
    violations.sort_by_key(|v| v.addr);
    violations
}

/// Scan every executable section of a parsed Mach-O, CFG-aware.
#[must_use]
pub fn scan_macho(m: &MachO) -> Vec<Violation> {
    // The one approved privileged-instruction site: murky's COM1 serial
    // marker (symbol name contains `serial_write`). Bounded window from
    // the symbol start; everything else follows the full policy.
    let skip_ranges: Vec<(u64, u64)> = m
        .symbols()
        .map(|syms| {
            syms.iter()
                .filter(|s| s.is_defined() && s.name.contains("serial_write"))
                .map(|s| (s.n_value, s.n_value.saturating_add(0x400)))
                .collect()
        })
        .unwrap_or_default();
    let seeds = m.function_seeds();
    let mut out = Vec::new();
    for (idx, section) in m.sections.iter().enumerate() {
        let sect_index = idx + 1;
        let start = section.offset as usize;
        let Some(end) = start.checked_add(usize::try_from(section.size).unwrap_or(0)) else {
            continue;
        };
        const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
        const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
        let executable = section.name == "__text"
            || section.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0;
        if !executable {
            continue;
        }
        let Some(bytes) = m.data.get(start..end) else {
            continue;
        };
        let section_seeds: Vec<u64> = seeds.get(&sect_index).cloned().unwrap_or_default();
        out.extend(scan_section_ex(
            &section.name,
            section.addr,
            bytes,
            &section_seeds,
            &skip_ranges,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reachable_syscall_is_flagged() {
        // nop; syscall
        let bytes = [0x90u8, 0x0F, 0x05];
        let v = scan_section("__text", 0x1000, &bytes, &[0x1000]);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnemonic, "Syscall");
        assert_eq!(v[0].addr, 0x1001);
    }

    #[test]
    fn unreachable_literal_pool_is_not_decoded() {
        // ret; <syscall bytes as literal pool>
        let bytes = [0xC3u8, 0x0F, 0x05, 0x90];
        let v = scan_section("__text", 0x1000, &bytes, &[0x1000]);
        assert!(v.is_empty(), "pool bytes must not be scanned: {v:?}");
    }

    #[test]
    fn unconditional_jump_skips_pool() {
        // jmp +3 ; syscall ; nop ; ret   (EB 03 0F 05 90 C3)
        let bytes = [0xEBu8, 0x03, 0x0F, 0x05, 0x90, 0xC3];
        let v = scan_section("__text", 0x1000, &bytes, &[0x1000]);
        assert!(v.is_empty(), "jumped-over pool must not be scanned: {v:?}");
    }

    #[test]
    fn conditional_branch_target_is_scanned() {
        // je +1 ; nop ; syscall ; ret  -> syscall reachable only via fallthrough,
        // and je target lands on it too. Either way it must be found.
        let bytes = [0x74u8, 0x01, 0x90, 0x0F, 0x05, 0xC3];
        let v = scan_section("__text", 0x1000, &bytes, &[0x1000]);
        assert_eq!(v.len(), 1);
    }

    #[test]
    fn direct_call_into_section_is_scanned() {
        // call +1 ; ret ; syscall ; ret  (E8 01 00 00 00 C3 0F 05 C3)
        let bytes = [0xE8u8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x0F, 0x05, 0xC3];
        let v = scan_section("__text", 0x1000, &bytes, &[0x1000]);
        assert_eq!(v.len(), 1, "call target must be followed: {v:?}");
    }

    #[test]
    fn seed_in_middle_skips_earlier_bytes() {
        // syscall ; ret, seeded at the ret: syscall is unreachable.
        let bytes = [0x0Fu8, 0x05, 0xC3];
        let v = scan_section("__text", 0x1000, &bytes, &[0x1002]);
        assert!(v.is_empty());
    }
}
