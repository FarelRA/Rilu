//! Kernel/kext image discovery: bounded Mach-O header parse over a
//! [`MemoryAccess`], slide computation, segment/region table, `LC_UUID`.
//!
//! Technique ported from Lilu's `MachInfo` (anatomy §5.2) with Rilu's
//! fail-closed rules: magic/cputype validation, bounded command counts,
//! every read through the memory trait (no raw dereference), and region
//! bounds the symbol/patch layers validate against.

use alloc::vec::Vec;

use rilu_abi::Status;
use rilu_murky::KernelAlloc;
use rilu_pristine::journal::MemoryAccess;

/// `MH_MAGIC_64`.
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
/// `CPU_TYPE_X86_64`.
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// `MH_KEXT_BUNDLE`.
pub const MH_KEXT_BUNDLE: u32 = 0xb;
const LC_SEGMENT_64: u32 = 0x19;
const LC_SYMTAB: u32 = 0x2;
const LC_UUID: u32 = 0x1b;
const MAX_CMDS: u32 = 256;
const MAX_CMDS_BYTES: u64 = 64 * 1024;

/// One section within a segment (linked addresses).
#[derive(Debug, Clone)]
pub struct SectionInfo {
    /// Section name bytes (trimmed at first NUL).
    pub name: Vec<u8, KernelAlloc>,
    /// Linked address.
    pub addr: u64,
    /// Size in bytes.
    pub size: u64,
}

/// One `LC_SEGMENT_64` segment (linked addresses, as stored in the file).
#[derive(Debug, Clone)]
pub struct Segment {
    /// Segment name bytes (trimmed at first NUL).
    pub name: Vec<u8, KernelAlloc>,
    /// Linked virtual address.
    pub vmaddr: u64,
    /// Linked virtual size.
    pub vmsize: u64,
    /// File offset.
    pub fileoff: u64,
    /// File size.
    pub filesize: u64,
    /// Sections in command order.
    pub sections: Vec<SectionInfo, KernelAlloc>,
}

impl Segment {
    /// Segment name as bytes.
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        &self.name
    }

    /// `true` when the (slide-adjusted) range contains `addr..addr+len`.
    #[must_use]
    pub fn contains(&self, slide: u64, addr: u64, len: u64) -> bool {
        let start = self.vmaddr.wrapping_add(slide);
        let Some(end) = start.checked_add(self.vmsize) else {
            return false;
        };
        let Some(req_end) = addr.checked_add(len) else {
            return false;
        };
        addr >= start && req_end <= end
    }
}

/// `LC_SYMTAB` location (file offsets + counts).
#[derive(Debug, Clone, Copy)]
pub struct SymtabLoc {
    /// File offset of `nlist_64` array.
    pub symoff: u64,
    /// Symbol count.
    pub nsyms: u64,
    /// File offset of string table.
    pub stroff: u64,
    /// String table size.
    pub strsize: u64,
}

/// Parsed image header facts.
#[derive(Debug, Clone)]
pub struct ImageInfo {
    /// Runtime header address (slide-adjusted base).
    pub base: u64,
    /// KASLR slide: `base - linked __TEXT vmaddr` (wrapping).
    pub slide: u64,
    /// `LC_UUID` bytes (zero when absent).
    pub uuid: [u8; 16],
    /// Segments in load-command order.
    pub segments: Vec<Segment, KernelAlloc>,
    /// Symbol table location, when present.
    pub symtab: Option<SymtabLoc>,
}

fn read_u32<M: MemoryAccess>(mem: &M, addr: u64) -> Result<u32, Status> {
    let mut b = [0u8; 4];
    mem.read_bytes(addr, &mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64<M: MemoryAccess>(mem: &M, addr: u64) -> Result<u64, Status> {
    let mut b = [0u8; 8];
    mem.read_bytes(addr, &mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_exact<M: MemoryAccess>(mem: &M, addr: u64, out: &mut [u8]) -> Result<(), Status> {
    mem.read_bytes(addr, out)
}

/// Parse and validate the Mach-O header at runtime address `base`.
/// # Errors
/// `NOT_FOUND` when the header does not validate as an `x86_64` Mach-O;
/// `INVALID_ARGUMENT` on truncated/oversized command metadata;
/// `NO_MEMORY` on allocation failure; backend errors propagate.
#[allow(clippy::too_many_lines)] // one bounded header walk; splitting hurts auditability
pub fn parse_image<M: MemoryAccess>(mem: &M, base: u64) -> Result<ImageInfo, Status> {
    if base == 0 {
        return Err(Status::NOT_FOUND);
    }
    let magic = read_u32(mem, base)?;
    rilu_murky::serial_write(b"RILU-PARSE-MAGIC-OK\n");
    {
        let mut hexbuf = *b"RILU-MAGIC=0x00000000";
        let mut v = u64::from(magic);
        for i in (0..8).rev() {
            let digit = u8::try_from(v & 0xf).unwrap_or(0);
            let ch = if digit < 10 {
                b'0'.checked_add(digit).unwrap_or(b'0')
            } else {
                b'a'.checked_add(digit.wrapping_sub(10)).unwrap_or(b'a')
            };
            if let Some(idx) = 12usize.checked_add(i)
                && let Some(slot) = hexbuf.get_mut(idx)
            {
                *slot = ch;
            }
            v >>= 4;
        }
        rilu_murky::serial_write(&hexbuf);
        rilu_murky::serial_write(b"\n");
    }
    if magic != MH_MAGIC_64 {
        return Err(Status::NOT_FOUND);
    }
    let cputype = read_u32(mem, base.checked_add(4).ok_or(Status::INVALID_ARGUMENT)?)?;
    rilu_murky::serial_write(b"RILU-PARSE-CPU-OK\n");
    if cputype != CPU_TYPE_X86_64 {
        return Err(Status::NOT_FOUND);
    }
    let ncmds = read_u32(mem, base.checked_add(16).ok_or(Status::INVALID_ARGUMENT)?)?;
    rilu_murky::serial_write(b"RILU-PARSE-NCMDS-OK\n");
    let sizeofcmds = read_u32(mem, base.checked_add(20).ok_or(Status::INVALID_ARGUMENT)?)?;
    if ncmds > MAX_CMDS || u64::from(sizeofcmds) > MAX_CMDS_BYTES {
        return Err(Status::INVALID_ARGUMENT);
    }

    let mut segments: Vec<Segment, KernelAlloc> = Vec::new_in(KernelAlloc);
    let mut symtab: Option<SymtabLoc> = None;
    let mut uuid = [0u8; 16];
    let mut text_vmaddr: Option<u64> = None;

    let mut off: u64 = 32;
    let cmds_end = off
        .checked_add(u64::from(sizeofcmds))
        .ok_or(Status::INVALID_ARGUMENT)?;
    for _ in 0..ncmds {
        let cmd_addr = base.checked_add(off).ok_or(Status::INVALID_ARGUMENT)?;
        if off.checked_add(8).is_none_or(|v| v > cmds_end) {
            return Err(Status::INVALID_ARGUMENT);
        }
        let cmd = read_u32(mem, cmd_addr)?;
        let cmdsize = read_u32(
            mem,
            cmd_addr.checked_add(4).ok_or(Status::INVALID_ARGUMENT)?,
        )?;
        if cmdsize < 8 {
            return Err(Status::INVALID_ARGUMENT);
        }
        let cmdsize64 = u64::from(cmdsize);
        if off.checked_add(cmdsize64).is_none_or(|v| v > cmds_end) {
            return Err(Status::INVALID_ARGUMENT);
        }
        match cmd {
            LC_SEGMENT_64 => {
                if cmdsize < 72 {
                    return Err(Status::INVALID_ARGUMENT);
                }
                let mut raw_name = [0u8; 16];
                read_exact(
                    mem,
                    cmd_addr.checked_add(8).ok_or(Status::INVALID_ARGUMENT)?,
                    &mut raw_name,
                )?;
                let name_len = raw_name.iter().position(|&b| b == 0).unwrap_or(16);
                let mut name: Vec<u8, KernelAlloc> = Vec::new_in(KernelAlloc);
                name.try_reserve_exact(name_len)
                    .map_err(|_| Status::NO_MEMORY)?;
                if let Some(slice) = raw_name.get(..name_len) {
                    name.extend_from_slice(slice);
                }
                let vmaddr = read_u64(
                    mem,
                    cmd_addr.checked_add(24).ok_or(Status::INVALID_ARGUMENT)?,
                )?;
                let vmsize = read_u64(
                    mem,
                    cmd_addr.checked_add(32).ok_or(Status::INVALID_ARGUMENT)?,
                )?;
                let fileoff = read_u64(
                    mem,
                    cmd_addr.checked_add(40).ok_or(Status::INVALID_ARGUMENT)?,
                )?;
                let filesize = read_u64(
                    mem,
                    cmd_addr.checked_add(48).ok_or(Status::INVALID_ARGUMENT)?,
                )?;
                if name.as_slice() == b"__TEXT" {
                    text_vmaddr = Some(vmaddr);
                }
                // Sections follow the 72-byte segment header (80 bytes each).
                let nsects = read_u32(
                    mem,
                    cmd_addr.checked_add(64).ok_or(Status::INVALID_ARGUMENT)?,
                )?;
                if u64::from(nsects).checked_mul(80).is_none_or(|v| {
                    v.checked_add(72)
                        .is_none_or(|total| total > u64::from(cmdsize))
                }) {
                    return Err(Status::INVALID_ARGUMENT);
                }
                let mut sections: Vec<SectionInfo, KernelAlloc> = Vec::new_in(KernelAlloc);
                sections
                    .try_reserve_exact(
                        usize::try_from(nsects).map_err(|_| Status::INVALID_ARGUMENT)?,
                    )
                    .map_err(|_| Status::NO_MEMORY)?;
                for si in 0..nsects {
                    let sect_addr = cmd_addr
                        .checked_add(
                            u64::from(si)
                                .checked_mul(80)
                                .and_then(|v| v.checked_add(72))
                                .unwrap_or(u64::MAX),
                        )
                        .ok_or(Status::INVALID_ARGUMENT)?;
                    let mut raw_sect = [0u8; 16];
                    read_exact(mem, sect_addr, &mut raw_sect)?;
                    let sect_len = raw_sect.iter().position(|&b| b == 0).unwrap_or(16);
                    let mut sect_name: Vec<u8, KernelAlloc> = Vec::new_in(KernelAlloc);
                    sect_name
                        .try_reserve_exact(sect_len)
                        .map_err(|_| Status::NO_MEMORY)?;
                    if let Some(slice) = raw_sect.get(..sect_len) {
                        sect_name.extend_from_slice(slice);
                    }
                    let saddr = read_u64(
                        mem,
                        sect_addr.checked_add(32).ok_or(Status::INVALID_ARGUMENT)?,
                    )?;
                    let ssize = read_u64(
                        mem,
                        sect_addr.checked_add(40).ok_or(Status::INVALID_ARGUMENT)?,
                    )?;
                    sections.push(SectionInfo {
                        name: sect_name,
                        addr: saddr,
                        size: ssize,
                    });
                }
                segments.try_reserve(1).map_err(|_| Status::NO_MEMORY)?;
                segments.push(Segment {
                    name,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    sections,
                });
            }
            LC_SYMTAB => {
                if cmdsize < 24 {
                    return Err(Status::INVALID_ARGUMENT);
                }
                let symoff = u64::from(read_u32(
                    mem,
                    cmd_addr.checked_add(8).ok_or(Status::INVALID_ARGUMENT)?,
                )?);
                let nsyms = u64::from(read_u32(
                    mem,
                    cmd_addr.checked_add(12).ok_or(Status::INVALID_ARGUMENT)?,
                )?);
                let stroff = u64::from(read_u32(
                    mem,
                    cmd_addr.checked_add(16).ok_or(Status::INVALID_ARGUMENT)?,
                )?);
                let strsize = u64::from(read_u32(
                    mem,
                    cmd_addr.checked_add(20).ok_or(Status::INVALID_ARGUMENT)?,
                )?);
                symtab = Some(SymtabLoc {
                    symoff,
                    nsyms,
                    stroff,
                    strsize,
                });
            }
            LC_UUID if cmdsize >= 24 => {
                read_exact(
                    mem,
                    cmd_addr.checked_add(8).ok_or(Status::INVALID_ARGUMENT)?,
                    &mut uuid,
                )?;
            }
            _ => {}
        }
        off = off.checked_add(cmdsize64).ok_or(Status::INVALID_ARGUMENT)?;
    }

    rilu_murky::serial_write(b"RILU-PARSE-CMDS-OK\n");
    let linked_text = text_vmaddr.unwrap_or(0);
    let slide = base.wrapping_sub(linked_text);
    Ok(ImageInfo {
        base,
        slide,
        uuid,
        segments,
        symtab,
    })
}

impl ImageInfo {
    /// Runtime (slide-adjusted) address for a linked address.
    #[must_use]
    pub const fn slide_addr(&self, linked: u64) -> u64 {
        linked.wrapping_add(self.slide)
    }

    /// Map a file offset to a runtime address via the segment that
    /// contains it (used for symtab/string-table reads).
    #[must_use]
    pub fn fileoff_to_addr(&self, fileoff: u64) -> Option<u64> {
        for seg in &self.segments {
            if fileoff >= seg.fileoff
                && fileoff < seg.fileoff.checked_add(seg.filesize.max(seg.vmsize))?
            {
                let delta = fileoff.checked_sub(seg.fileoff)?;
                return seg
                    .vmaddr
                    .checked_add(delta)
                    .map(|v| v.wrapping_add(self.slide));
            }
        }
        None
    }

    /// Segment whose runtime range contains `addr..addr+len`.
    #[must_use]
    pub fn region_for(&self, addr: u64, len: u64) -> Option<&Segment> {
        self.segments
            .iter()
            .find(|s| s.contains(self.slide, addr, len))
    }

    /// Flattened section names in `n_sect` order (1-based in symtab).
    #[must_use]
    pub fn section_names(&self) -> Vec<&[u8]> {
        let mut out = Vec::new();
        for seg in &self.segments {
            for sect in &seg.sections {
                out.push(sect.name.as_slice());
            }
        }
        out
    }

    /// Is `addr..addr+len` inside the executable `__TEXT` segment?
    #[must_use]
    pub fn is_text_range(&self, addr: u64, len: u64) -> bool {
        self.segments
            .iter()
            .any(|s| s.name_bytes() == b"__TEXT" && s.contains(self.slide, addr, len))
    }
}
