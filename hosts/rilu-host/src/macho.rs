//! Mach-O structure auditor for Rilu kext artifacts (`rilu-host macho audit`).
//!
//! Ported from the feasibility spike and calibrated against real Lilu 1.7.2
//! (testing-and-ci §7). It intentionally does not use `object` or any other
//! parser: the rules it enforces are Rilu's, and the parser must be
//! auditable. The host-side release tool may use `object` for additional
//! cross-checks, but this module is the independent oracle.
//!
//! Host-only crate: kernel lint restrictions (no indexing/`as`/arithmetic)
//! do not apply; bounds are still checked and every parse error is a clean
//! `Err`, never a panic on malformed input (the `macho_parse` fuzz target
//! owns that invariant at M4).

use std::collections::BTreeSet;

pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const MH_KEXT_BUNDLE: u32 = 0xb;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;

pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_SYMTAB: u32 = 0x2;
pub const LC_DYSYMTAB: u32 = 0xb;
pub const LC_UUID: u32 = 0x1b;
pub const LC_VERSION_MIN_MACOSX: u32 = 0x24;
pub const LC_VERSION_MIN_IPHONEOS: u32 = 0x25;
pub const LC_VERSION_MIN_TVOS: u32 = 0x2f;
pub const LC_VERSION_MIN_WATCHOS: u32 = 0x30;
pub const LC_SOURCE_VERSION: u32 = 0x2a;
pub const LC_BUILD_VERSION: u32 = 0x32;
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
pub const LC_DYLD_INFO: u32 = 0x22;
pub const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
pub const LC_FUNCTION_STARTS: u32 = 0x26;
pub const LC_DATA_IN_CODE: u32 = 0x29;
pub const LC_DYLIB_CODE_SIGN_DRS: u32 = 0x2b;
pub const LC_SEGMENT_SPLIT_INFO: u32 = 0x2e;
pub const LC_NOTE: u32 = 0x31;
pub const LC_MAIN: u32 = 0x8000_0028;
pub const LC_UNIXTHREAD: u32 = 0x5;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;

const N_STAB: u8 = 0xe0;
const N_TYPE: u8 = 0x0e;
const N_UNDF: u8 = 0x0;
const N_SECT: u8 = 0x0e;
const N_EXT: u8 = 0x01;

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub segment: String,
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub flags: u32,
}

#[derive(Debug, Clone)]
pub struct Segment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub sections: Vec<Section>,
}

#[derive(Debug, Clone, Copy)]
pub struct Symtab {
    pub symoff: u32,
    pub nsyms: u32,
    pub stroff: u32,
    pub strsize: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct Dysymtab {
    pub extreloff: u32,
    pub nextrel: u32,
    pub locreloff: u32,
    pub nlocrel: u32,
}

#[derive(Debug, Clone)]
pub struct Symbol {
    pub name: String,
    pub n_type: u8,
    pub n_sect: u8,
    pub n_value: u64,
}

impl Symbol {
    pub fn is_defined(&self) -> bool {
        self.n_type & N_STAB == 0 && self.n_type & N_TYPE == N_SECT && self.n_sect != 0
    }

    pub fn is_undefined(&self) -> bool {
        self.n_type & N_STAB == 0 && self.n_type & N_TYPE == N_UNDF && self.n_type & N_EXT != 0
    }
}

#[derive(Debug, Clone)]
pub struct MachO {
    pub data: Vec<u8>, // slice-owned copy; the input file may be a fat container
    pub cputype: u32,
    pub filetype: u32,
    pub flags: u32,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    pub symtab: Option<Symtab>,
    pub dysymtab: Option<Dysymtab>,
    pub load_cmd_ids: Vec<u32>,
    pub has_pagezero: bool,
    pub has_chained_fixups: bool,
    pub has_exports_trie: bool,
    pub has_dyld_info: bool,
    pub has_text: bool,
    pub has_linkedit: bool,
}

impl MachO {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        // Fat container? FAT_MAGIC is big-endian 0xcafebabe in the file.
        if data.len() >= 8 {
            let be_magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            if be_magic == 0xcafe_babe || be_magic == 0xcafe_babf {
                return Self::parse_fat(data, be_magic == 0xcafe_babf);
            }
        }

        Self::parse_thin(data.to_vec())
    }

    fn parse_fat(data: &[u8], is_64: bool) -> Result<Self, String> {
        let nfat = be_u32(data, 4)?;
        let arch_size = if is_64 { 32 } else { 20 };
        let header = 8usize;
        for i in 0..nfat {
            let off = header
                .checked_add((i as usize).checked_mul(arch_size).ok_or("fat overflow")?)
                .ok_or("fat overflow")?;
            if is_64 {
                let cputype = be_u32(data, off)?;
                let _cpusubtype = be_u32(data, off + 4)?;
                let offset = be_u64(data, off + 8)?;
                let size = be_u64(data, off + 16)?;
                if cputype == CPU_TYPE_X86_64 {
                    let start = usize::try_from(offset).map_err(|_| "fat offset too large")?;
                    let len = usize::try_from(size).map_err(|_| "fat size too large")?;
                    let end = start.checked_add(len).ok_or("fat range overflow")?;
                    let slice = data.get(start..end).ok_or("fat slice out of bounds")?;
                    return Self::parse_thin(slice.to_vec());
                }
            } else {
                let cputype = be_u32(data, off)?;
                let _cpusubtype = be_u32(data, off + 4)?;
                let offset = be_u32(data, off + 8)?;
                let size = be_u32(data, off + 12)?;
                if cputype == CPU_TYPE_X86_64 {
                    let start = offset as usize;
                    let end = start
                        .checked_add(size as usize)
                        .ok_or("fat range overflow")?;
                    let slice = data.get(start..end).ok_or("fat slice out of bounds")?;
                    return Self::parse_thin(slice.to_vec());
                }
            }
        }
        Err("fat container has no x86_64 slice".into())
    }

    fn parse_thin(data: Vec<u8>) -> Result<Self, String> {
        if data.len() < 32 {
            return Err("file too small for a 64-bit Mach-O header".into());
        }
        let magic = le_u32(&data, 0)?;
        if magic != MH_MAGIC_64 {
            return Err(format!("not a 64-bit Mach-O (magic {magic:#x})"));
        }
        let cputype = le_u32(&data, 4)?;
        let filetype = le_u32(&data, 12)?;
        let ncmds = le_u32(&data, 16)?;
        let sizeofcmds = le_u32(&data, 20)?;
        let flags = le_u32(&data, 24)?;

        let cmds_end = 32usize
            .checked_add(sizeofcmds as usize)
            .ok_or("sizeofcmds overflow")?;
        if cmds_end > data.len() {
            return Err("load commands extend past end of file".into());
        }

        let mut segments = Vec::new();
        let mut sections = Vec::new();
        let mut symtab = None;
        let mut dysymtab = None;
        let mut load_cmd_ids = Vec::new();
        let mut has_pagezero = false;
        let mut has_chained_fixups = false;
        let mut has_exports_trie = false;
        let mut has_dyld_info = false;
        let mut has_text = false;
        let mut has_linkedit = false;

        let mut off = 32usize;
        for _ in 0..ncmds {
            if off + 8 > cmds_end {
                return Err("truncated load command".into());
            }
            let cmd = le_u32(&data, off)?;
            let cmdsize = le_u32(&data, off + 4)? as usize;
            if cmdsize < 8 || off + cmdsize > cmds_end {
                return Err(format!("invalid cmdsize {cmdsize} for command {cmd:#x}"));
            }
            load_cmd_ids.push(cmd);

            match cmd {
                LC_SEGMENT_64 => {
                    if cmdsize < 72 {
                        return Err("LC_SEGMENT_64 too small".into());
                    }
                    let name = fixed_str(&data, off + 8, 16)?;
                    let vmaddr = le_u64(&data, off + 24)?;
                    let vmsize = le_u64(&data, off + 32)?;
                    let fileoff = le_u64(&data, off + 40)?;
                    let filesize = le_u64(&data, off + 48)?;
                    let nsects = le_u32(&data, off + 64)? as usize;
                    let sect_bytes = nsects.checked_mul(80).ok_or("nsects overflow")?;
                    if 72 + sect_bytes > cmdsize {
                        return Err("sections exceed segment command size".into());
                    }
                    let mut seg_sections = Vec::with_capacity(nsects);
                    for s in 0..nsects {
                        let so = off + 72 + s * 80;
                        let sectname = fixed_str(&data, so, 16)?;
                        let segname = fixed_str(&data, so + 16, 16)?;
                        let addr = le_u64(&data, so + 32)?;
                        let size = le_u64(&data, so + 40)?;
                        let offset = le_u32(&data, so + 48)?;
                        let flags = le_u32(&data, so + 64)?;
                        if sectname == "__text" && segname == "__TEXT" {
                            has_text = true;
                        }
                        let section = Section {
                            name: sectname,
                            segment: segname,
                            addr,
                            size,
                            offset,
                            flags,
                        };
                        seg_sections.push(section.clone());
                        sections.push(section);
                    }
                    if name == "__PAGEZERO" {
                        has_pagezero = true;
                    }
                    if name == "__LINKEDIT" {
                        has_linkedit = true;
                    }
                    segments.push(Segment {
                        name,
                        vmaddr,
                        vmsize,
                        fileoff,
                        filesize,
                        sections: seg_sections,
                    });
                }
                LC_SYMTAB => {
                    if cmdsize < 24 {
                        return Err("LC_SYMTAB too small".into());
                    }
                    symtab = Some(Symtab {
                        symoff: le_u32(&data, off + 8)?,
                        nsyms: le_u32(&data, off + 12)?,
                        stroff: le_u32(&data, off + 16)?,
                        strsize: le_u32(&data, off + 20)?,
                    });
                }
                LC_DYSYMTAB => {
                    if cmdsize < 80 {
                        return Err("LC_DYSYMTAB too small".into());
                    }
                    dysymtab = Some(Dysymtab {
                        extreloff: le_u32(&data, off + 64)?,
                        nextrel: le_u32(&data, off + 68)?,
                        locreloff: le_u32(&data, off + 72)?,
                        nlocrel: le_u32(&data, off + 76)?,
                    });
                }
                LC_DYLD_INFO | LC_DYLD_INFO_ONLY => has_dyld_info = true,
                LC_DYLD_CHAINED_FIXUPS => has_chained_fixups = true,
                LC_DYLD_EXPORTS_TRIE => has_exports_trie = true,
                _ => {}
            }

            off += cmdsize;
        }

        Ok(Self {
            data,
            cputype,
            filetype,
            flags,
            segments,
            sections,
            symtab,
            dysymtab,
            load_cmd_ids,
            has_pagezero,
            has_chained_fixups,
            has_exports_trie,
            has_dyld_info,
            has_text,
            has_linkedit,
        })
    }

    pub fn symbols(&self) -> Result<Vec<Symbol>, String> {
        let Some(st) = self.symtab else {
            return Ok(Vec::new());
        };
        let sym_bytes = (st.nsyms as usize)
            .checked_mul(16)
            .ok_or("nsyms overflow")?;
        let symoff = st.symoff as usize;
        if symoff + sym_bytes > self.data.len() {
            return Err("symbol table out of bounds".into());
        }
        let stroff = st.stroff as usize;
        let strend = stroff
            .checked_add(st.strsize as usize)
            .ok_or("string table overflow")?;
        if strend > self.data.len() {
            return Err("string table out of bounds".into());
        }

        let mut out = Vec::with_capacity(st.nsyms as usize);
        for i in 0..st.nsyms as usize {
            let o = symoff + i * 16;
            let n_strx = le_u32(&self.data, o)? as usize;
            let n_type = self.data[o + 4];
            let n_sect = self.data[o + 5];
            let n_value = le_u64(&self.data, o + 8)?;
            let name = if n_strx == 0 {
                String::new()
            } else {
                let start = stroff.checked_add(n_strx).ok_or("strx overflow")?;
                if start >= strend {
                    return Err("symbol string index out of bounds".into());
                }
                let bytes = &self.data[start..strend];
                let end = bytes
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or("unterminated symbol")?;
                String::from_utf8_lossy(&bytes[..end]).into_owned()
            };
            out.push(Symbol {
                name,
                n_type,
                n_sect,
                n_value,
            });
        }
        Ok(out)
    }

    pub fn text_bytes(&self) -> Option<&[u8]> {
        let s = self
            .sections
            .iter()
            .find(|s| s.name == "__text" && s.segment == "__TEXT")?;
        let start = s.offset as usize;
        let end = start.checked_add(usize::try_from(s.size).ok()?)?;
        self.data.get(start..end)
    }

    /// Iterate every section that contains executable instructions. macOS
    /// splits text across `__TEXT,__text`, `__TEXT_EXEC,__text`, and any
    /// section marked pure/some instructions.
    pub fn executable_sections(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.executable_sections_with_addr()
            .map(|(name, _addr, bytes)| (name, bytes))
    }

    /// Like [`MachO::executable_sections`], with each section's load address
    /// (needed to resolve symbol seeds and branch targets in the CFG walk).
    pub fn executable_sections_with_addr(&self) -> impl Iterator<Item = (&str, u64, &[u8])> {
        const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
        const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
        self.sections.iter().filter_map(|s| {
            let executable = s.name == "__text"
                || s.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0;
            if !executable {
                return None;
            }
            let start = s.offset as usize;
            let end = start.checked_add(usize::try_from(s.size).ok()?)?;
            self.data
                .get(start..end)
                .map(|bytes| (s.name.as_str(), s.addr, bytes))
        })
    }

    /// Defined-symbol entry offsets per executable section index (1-based
    /// `n_sect` over the flattened section list). Used as CFG walk seeds so
    /// literal pools inside `__text` are never decoded as instructions.
    pub fn function_seeds(&self) -> std::collections::BTreeMap<usize, Vec<u64>> {
        let mut out: std::collections::BTreeMap<usize, Vec<u64>> = Default::default();
        let Ok(symbols) = self.symbols() else {
            return out;
        };
        for sym in symbols.iter().filter(|s| s.is_defined()) {
            let Some(section) = self.sections.get(usize::from(sym.n_sect).saturating_sub(1)) else {
                continue;
            };
            if sym.n_value >= section.addr
                && sym.n_value < section.addr.saturating_add(section.size)
            {
                out.entry(usize::from(sym.n_sect))
                    .or_default()
                    .push(sym.n_value);
            }
        }
        out
    }

    pub fn kmod_info_symbol(&self) -> Result<Option<Symbol>, String> {
        Ok(self
            .symbols()?
            .into_iter()
            .find(|s| s.name == "_kmod_info" && s.is_defined()))
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditOptions {
    pub allowlist: Option<BTreeSet<String>>,
    pub require_host_api: bool,
    pub require_kmod_info: bool,
    /// Plugin kexts must define `_RILU_PLUGIN_V1` instead of the host table.
    pub require_plugin_api: bool,
    /// Rilu artifacts must import the stack-protector mechanism
    /// (`___stack_chk_guard` + `___stack_chk_fail`).
    pub require_stack_protector: bool,
}

#[derive(Debug, Default)]
pub struct AuditReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub undefined: Vec<String>,
    pub defined_host_api: bool,
}

impl AuditReport {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

pub fn audit(data: &[u8], opts: &AuditOptions) -> Result<AuditReport, String> {
    let m = MachO::parse(data)?;
    let mut r = AuditReport::default();

    if m.cputype != CPU_TYPE_X86_64 {
        r.errors
            .push(format!("cputype is {:#x}, expected x86_64", m.cputype));
    }
    if m.filetype != MH_KEXT_BUNDLE {
        r.errors.push(format!(
            "filetype is {:#x}, expected MH_KEXT_BUNDLE (0xb); kxld will reject this kext",
            m.filetype
        ));
    }
    if m.has_pagezero {
        r.errors.push("__PAGEZERO is not valid in a kext".into());
    }
    if m.has_chained_fixups {
        r.errors
            .push("LC_DYLD_CHAINED_FIXUPS is not a kxld kext load command".into());
    }
    if m.has_exports_trie {
        r.errors
            .push("LC_DYLD_EXPORTS_TRIE is not a kxld kext load command".into());
    }
    if m.has_dyld_info {
        r.warnings
            .push("LC_DYLD_INFO is present; kxld ignores it, but the external relocations are still required".into());
    }
    if !m.has_text {
        r.errors.push("missing __TEXT,__text section".into());
    }
    if !m.has_linkedit {
        r.warnings.push("missing __LINKEDIT segment".into());
    }

    let allowed = [
        LC_SEGMENT_64,
        LC_SYMTAB,
        LC_DYSYMTAB,
        LC_UUID,
        LC_VERSION_MIN_MACOSX,
        LC_VERSION_MIN_IPHONEOS,
        LC_VERSION_MIN_TVOS,
        LC_VERSION_MIN_WATCHOS,
        LC_SOURCE_VERSION,
        LC_BUILD_VERSION,
        LC_CODE_SIGNATURE,
        LC_DYLD_INFO,
        LC_DYLD_INFO_ONLY,
        LC_FUNCTION_STARTS,
        LC_DATA_IN_CODE,
        LC_DYLIB_CODE_SIGN_DRS,
        LC_SEGMENT_SPLIT_INFO,
        LC_NOTE,
    ];
    for cmd in &m.load_cmd_ids {
        if !allowed.contains(cmd) {
            let detail = match *cmd {
                LC_MAIN => " (LC_MAIN is not valid in a kext)",
                LC_UNIXTHREAD => " (LC_UNIXTHREAD is not valid in a kext)",
                LC_DYLD_CHAINED_FIXUPS => " (chained fixups are not supported by kxld)",
                LC_DYLD_EXPORTS_TRIE => " (exports trie is not a kext load command)",
                _ => "",
            };
            r.errors.push(format!(
                "load command {cmd:#x} is not accepted by kxld{detail}"
            ));
        }
    }

    let Some(st) = m.symtab else {
        r.errors.push("missing LC_SYMTAB".into());
        return Ok(r);
    };
    let _ = st;
    let symbols = m.symbols()?;

    if opts.require_kmod_info && m.kmod_info_symbol()?.is_none() {
        r.errors
            .push("missing defined _kmod_info symbol in the __DATA segment".into());
    }
    if opts.require_host_api {
        r.defined_host_api = symbols
            .iter()
            .any(|s| s.name == "_RILU_HOST_API_V1" && s.is_defined());
        if !r.defined_host_api {
            r.errors
                .push("missing defined _RILU_HOST_API_V1 symbol".into());
        }
    }
    if opts.require_plugin_api {
        let defined_plugin = symbols
            .iter()
            .any(|s| s.name == "_RILU_PLUGIN_V1" && s.is_defined());
        if !defined_plugin {
            r.errors
                .push("missing defined _RILU_PLUGIN_V1 symbol".into());
        }
    }

    let mut undef = Vec::new();
    for s in &symbols {
        if s.is_undefined() {
            undef.push(s.name.clone());
        }
    }
    undef.sort();
    undef.dedup();
    r.undefined = undef;

    if !r.undefined.is_empty() {
        match m.dysymtab {
            Some(d) if d.nextrel > 0 => {
                if d.extreloff == 0 || d.extreloff as usize >= m.data.len() {
                    r.errors
                        .push("LC_DYSYMTAB extreloff is invalid despite nextrel > 0".into());
                }
            }
            Some(_) => r.errors.push(
                "undefined symbols exist but LC_DYSYMTAB.nextrel is 0; kxld cannot bind them"
                    .into(),
            ),
            None => r.errors.push(
                "undefined symbols exist but LC_DYSYMTAB is missing; kxld cannot bind them".into(),
            ),
        }
    }

    if let Some(allow) = &opts.allowlist {
        for name in &r.undefined {
            if !allow.contains(name) {
                r.errors
                    .push(format!("undefined symbol {name} is not in the allowlist"));
            }
        }
    }

    if opts.require_stack_protector {
        for required in ["___stack_chk_guard", "___stack_chk_fail"] {
            if !r.undefined.iter().any(|u| u == required) {
                r.errors.push(format!(
                    "missing stack-protector import {required}; \
                     build with -Zstack-protector=strong"
                ));
            }
        }
    }

    Ok(r)
}

fn fixed_str(data: &[u8], off: usize, len: usize) -> Result<String, String> {
    let bytes = data
        .get(off..off + len)
        .ok_or("string field out of bounds")?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(len);
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn le_u32(data: &[u8], off: usize) -> Result<u32, String> {
    let b = data.get(off..off + 4).ok_or("u32 out of bounds")?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn le_u64(data: &[u8], off: usize) -> Result<u64, String> {
    let b = data.get(off..off + 8).ok_or("u64 out of bounds")?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn be_u32(data: &[u8], off: usize) -> Result<u32, String> {
    let b = data.get(off..off + 4).ok_or("be u32 out of bounds")?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn be_u64(data: &[u8], off: usize) -> Result<u64, String> {
    let b = data.get(off..off + 8).ok_or("be u64 out of bounds")?;
    Ok(u64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put32(v: &mut [u8], at: usize, x: u32) {
        v[at..at + 4].copy_from_slice(&x.to_le_bytes());
    }
    fn put64(v: &mut [u8], at: usize, x: u64) {
        v[at..at + 8].copy_from_slice(&x.to_le_bytes());
    }

    fn segment_cmd(
        v: &mut [u8],
        at: usize,
        name: &str,
        vmaddr: u64,
        fileoff: u64,
        filesize: u64,
        sect: (&str, u64, u64, u32),
    ) -> usize {
        put32(v, at, LC_SEGMENT_64);
        put32(v, at + 4, 152);
        v[at + 8..at + 8 + name.len()].copy_from_slice(name.as_bytes());
        put64(v, at + 24, vmaddr);
        put64(v, at + 32, filesize);
        put64(v, at + 40, fileoff);
        put64(v, at + 48, filesize);
        put32(v, at + 64, 1);
        let so = at + 72;
        v[so..so + sect.0.len()].copy_from_slice(sect.0.as_bytes());
        v[so + 16..so + 16 + name.len()].copy_from_slice(name.as_bytes());
        put64(v, so + 32, sect.1);
        put64(v, so + 40, sect.2);
        put32(v, so + 48, sect.3);
        152
    }

    fn synthetic_kext() -> Vec<u8> {
        let mut v = vec![0u8; 0x800];
        put32(&mut v, 0, MH_MAGIC_64);
        put32(&mut v, 4, CPU_TYPE_X86_64);
        put32(&mut v, 8, 3);
        put32(&mut v, 12, MH_KEXT_BUNDLE);
        put32(&mut v, 16, 5);
        put32(&mut v, 20, 152 + 152 + 24 + 80 + 24);
        put32(&mut v, 24, 0x85);

        let mut at = 32;
        at += segment_cmd(&mut v, at, "__TEXT", 0, 0, 0x480, ("__text", 0, 4, 0x400));
        at += segment_cmd(
            &mut v,
            at,
            "__DATA",
            0x480,
            0x480,
            0x40,
            ("__data", 0x480, 0x40, 0x480),
        );

        put32(&mut v, at, LC_SYMTAB);
        put32(&mut v, at + 4, 24);
        put32(&mut v, at + 8, 0x500);
        put32(&mut v, at + 12, 2);
        put32(&mut v, at + 16, 0x600);
        put32(&mut v, at + 20, 20);
        at += 24;

        put32(&mut v, at, LC_DYSYMTAB);
        put32(&mut v, at + 4, 80);
        put32(&mut v, at + 64, 0x640);
        put32(&mut v, at + 68, 1);
        at += 80;

        put32(&mut v, at, LC_UUID);
        put32(&mut v, at + 4, 24);
        at += 24;
        assert_eq!(at, 32 + 152 + 152 + 24 + 80 + 24);

        v[0x400..0x404].copy_from_slice(&[0x55, 0xc3, 0x90, 0x90]);

        // nlist_64: _kmod_info defined in section 2 (__DATA,__data), value 0x480.
        put32(&mut v, 0x500, 1);
        v[0x504] = N_SECT | N_EXT;
        v[0x505] = 2;
        put64(&mut v, 0x508, 0x480);
        // nlist_64: _IOLog undefined.
        put32(&mut v, 0x510, 12);
        v[0x514] = N_UNDF | N_EXT;
        v[0x515] = 0;
        put64(&mut v, 0x518, 0);

        let strings = b"\0_kmod_info\0_IOLog\0";
        v[0x600..0x600 + strings.len()].copy_from_slice(strings);
        v
    }

    #[test]
    fn synthetic_kext_passes() {
        let data = synthetic_kext();
        let mut allow = BTreeSet::new();
        allow.insert("_IOLog".to_string());
        let opts = AuditOptions {
            allowlist: Some(allow),
            require_host_api: false,
            require_kmod_info: true,
            ..AuditOptions::default()
        };
        let r = audit(&data, &opts).unwrap();
        assert!(r.is_ok(), "errors: {:#?}", r.errors);
        assert!(r.undefined == vec!["_IOLog".to_string()]);
    }

    #[test]
    fn rejects_mh_bundle() {
        let mut data = synthetic_kext();
        put32(&mut data, 12, 0x8);
        let r = audit(&data, &AuditOptions::default()).unwrap();
        assert!(r.errors.iter().any(|e| e.contains("MH_KEXT_BUNDLE")));
    }

    #[test]
    fn rejects_missing_external_relocations() {
        let mut data = synthetic_kext();
        put32(&mut data, 360 + 68, 0); // DYSYMTAB nextrel
        let r = audit(&data, &AuditOptions::default()).unwrap();
        assert!(r.errors.iter().any(|e| e.contains("nextrel is 0")));
    }

    #[test]
    fn rejects_chained_fixups() {
        let mut data = synthetic_kext();
        put32(&mut data, 440, LC_DYLD_CHAINED_FIXUPS); // UUID command id
        let r = audit(&data, &AuditOptions::default()).unwrap();
        assert!(r.errors.iter().any(|e| e.contains("chained fixups")));
    }

    #[test]
    fn rejects_lc_main() {
        let mut data = synthetic_kext();
        put32(&mut data, 440, LC_MAIN);
        let r = audit(&data, &AuditOptions::default()).unwrap();
        assert!(r.errors.iter().any(|e| e.contains("LC_MAIN")));
    }
}
