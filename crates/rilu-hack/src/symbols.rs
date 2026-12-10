//! Symbol table loading and validated resolution over a parsed image.
//!
//! Rilu hardening over Lilu's `solveSymbol` (anatomy §5.3): section/type
//! validation, region bounds for reads, stable handles (index +
//! generation, never raw addresses on the plugin ABI), and bounded
//! reads. Names in `nlist_64` carry the Mach-O leading underscore;
//! resolution tries the exact name, then the underscore variants.

use alloc::vec::Vec;

use rilu_abi::Status;
use rilu_murky::KernelAlloc;
use rilu_pristine::journal::MemoryAccess;

use crate::image::{ImageInfo, SymtabLoc};

const N_TYPE: u8 = 0x0e;
const N_SECT: u8 = 0x0e;
const MAX_SYMBOLS: u64 = 1 << 20;
const MAX_STR_BYTES: usize = 4096;

/// Coarse symbol classification by section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    /// In `__text` (executable).
    Function,
    /// In `__data`/`__const`/`__DATA_CONST` etc.
    Data,
    /// Defined but section unknown to us.
    Unknown,
}

/// One loaded symbol (linked address; slide applied at resolve time).
#[derive(Debug, Clone)]
pub struct SymbolEntry {
    /// Name bytes (as stored, usually leading `_`).
    pub name: Vec<u8, KernelAlloc>,
    /// Linked value (`n_value`).
    pub value: u64,
    /// Section ordinal (`n_sect`, 1-based across segments).
    pub sect: u8,
    /// Type byte (`n_type`).
    pub n_type: u8,
    /// Classification.
    pub kind: SymbolKind,
}

/// Resolved symbol handed to the patch engine / plugin layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedSymbol {
    /// Opaque handle: `(generation << 32) | index`.
    pub handle: u64,
    /// Runtime (slide-adjusted) address.
    pub addr: u64,
    /// Classification.
    pub kind: SymbolKind,
}

/// Loaded symbol table for one image generation.
#[derive(Debug, Clone)]
pub struct SymbolTable {
    /// Entries in symtab order.
    pub entries: Vec<SymbolEntry, KernelAlloc>,
    /// Generation (bumped when the image is replaced/unloaded).
    pub generation: u64,
}

impl Default for SymbolTable {
    fn default() -> Self {
        Self {
            entries: Vec::new_in(KernelAlloc),
            generation: 0,
        }
    }
}

fn read_cstr<M: MemoryAccess>(
    mem: &M,
    addr: u64,
    max: usize,
) -> Result<Vec<u8, KernelAlloc>, Status> {
    let mut out: Vec<u8, KernelAlloc> = Vec::new_in(KernelAlloc);
    out.try_reserve(64).map_err(|_| Status::NO_MEMORY)?;
    let mut i = 0u64;
    loop {
        if usize::try_from(i).unwrap_or(usize::MAX) >= max {
            return Err(Status::INVALID_ARGUMENT);
        }
        let mut b = [0u8; 1];
        mem.read_bytes(addr.checked_add(i).ok_or(Status::INVALID_ARGUMENT)?, &mut b)?;
        let byte = b.first().copied().unwrap_or(0);
        if byte == 0 {
            break;
        }
        out.try_reserve(1).map_err(|_| Status::NO_MEMORY)?;
        out.push(byte);
        i = i.checked_add(1).ok_or(Status::INVALID_ARGUMENT)?;
    }
    Ok(out)
}

impl SymbolTable {
    /// Load the symtab described by `loc` from the image at runtime.
    /// Section classification needs section names: `sect_kinds[i]` is the
    /// kind for `n_sect == i+1` (built by the caller from segment data).
    ///
    /// # Errors
    /// `NOT_FOUND` when there is no symtab, `INVALID_ARGUMENT` on absurd
    /// counts, `NO_MEMORY` on allocation failure, backend errors propagate.
    pub fn load<M: MemoryAccess>(
        mem: &M,
        image: &ImageInfo,
        loc: &SymtabLoc,
        sect_kinds: &[SymbolKind],
        generation: u64,
    ) -> Result<Self, Status> {
        if loc.nsyms > MAX_SYMBOLS {
            return Err(Status::INVALID_ARGUMENT);
        }
        let symtab_addr = image.fileoff_to_addr(loc.symoff).ok_or(Status::NOT_FOUND)?;
        let str_start = image.fileoff_to_addr(loc.stroff).ok_or(Status::NOT_FOUND)?;
        let str_end = loc
            .stroff
            .checked_add(loc.strsize)
            .ok_or(Status::INVALID_ARGUMENT)?;
        let _ = str_end;
        let mut entries: Vec<SymbolEntry, KernelAlloc> = Vec::new_in(KernelAlloc);
        entries
            .try_reserve_exact(usize::try_from(loc.nsyms).map_err(|_| Status::INVALID_ARGUMENT)?)
            .map_err(|_| Status::NO_MEMORY)?;
        for i in 0..loc.nsyms {
            let at = symtab_addr
                .checked_add(i.checked_mul(16).ok_or(Status::INVALID_ARGUMENT)?)
                .ok_or(Status::INVALID_ARGUMENT)?;
            let mut raw = [0u8; 16];
            mem.read_bytes(at, &mut raw)?;
            let n_strx = u32::from_le_bytes([
                raw.first().copied().unwrap_or(0),
                raw.get(1).copied().unwrap_or(0),
                raw.get(2).copied().unwrap_or(0),
                raw.get(3).copied().unwrap_or(0),
            ]);
            let n_type = raw.get(4).copied().unwrap_or(0);
            let n_sect = raw.get(5).copied().unwrap_or(0);
            let n_value = u64::from_le_bytes([
                raw.get(8).copied().unwrap_or(0),
                raw.get(9).copied().unwrap_or(0),
                raw.get(10).copied().unwrap_or(0),
                raw.get(11).copied().unwrap_or(0),
                raw.get(12).copied().unwrap_or(0),
                raw.get(13).copied().unwrap_or(0),
                raw.get(14).copied().unwrap_or(0),
                raw.get(15).copied().unwrap_or(0),
            ]);
            let name: Vec<u8, KernelAlloc> = if n_strx == 0 {
                Vec::new_in(KernelAlloc)
            } else {
                let name_addr = str_start
                    .checked_add(u64::from(n_strx))
                    .ok_or(Status::INVALID_ARGUMENT)?;
                if u64::from(n_strx) >= loc.strsize
                    || image.region_for(name_addr, 1).is_none()
                {
                    return Err(Status::INVALID_ARGUMENT);
                }
                read_cstr(mem, name_addr, MAX_STR_BYTES)?
            };
            let kind = if n_sect == 0 {
                SymbolKind::Unknown
            } else {
                sect_kinds
                    .get(usize::from(n_sect).saturating_sub(1))
                    .copied()
                    .unwrap_or(SymbolKind::Unknown)
            };
            entries.push(SymbolEntry {
                name,
                value: n_value,
                sect: n_sect,
                n_type,
                kind,
            });
        }
        Ok(Self {
            entries,
            generation,
        })
    }

    fn is_defined(e: &SymbolEntry) -> bool {
        e.n_type & 0xe0 == 0 && e.n_type & N_TYPE == N_SECT && e.sect != 0
    }

    /// Resolve the first live alternative name. Exact match first, then
    /// underscore-stripped/added variants (Mach-O leading-underscore rule).
    ///
    /// # Errors
    /// `NOT_FOUND` when no alternative resolves to a defined symbol.
    pub fn resolve(&self, image: &ImageInfo, names: &[&str]) -> Result<ResolvedSymbol, Status> {
        for want in names {
            for (idx, entry) in self.entries.iter().enumerate() {
                if !Self::is_defined(entry) {
                    continue;
                }
                if names_match(&entry.name, want) {
                    let handle = (self.generation << 32) | u64::try_from(idx).unwrap_or(u64::MAX);
                    return Ok(ResolvedSymbol {
                        handle,
                        addr: image.slide_addr(entry.value),
                        kind: entry.kind,
                    });
                }
            }
        }
        Err(Status::NOT_FOUND)
    }

    /// Bounded read at `symbol.addr + offset`; the full range must lie
    /// inside the image's segments. Never a raw-address read.
    ///
    /// # Errors
    /// `NOT_FOUND` when the handle is stale/foreign or out of region;
    /// backend errors propagate.
    pub fn read<M: MemoryAccess>(
        &self,
        mem: &M,
        image: &ImageInfo,
        sym: &ResolvedSymbol,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(), Status> {
        let idx = usize::try_from(sym.handle & 0xffff_ffff).map_err(|_| Status::NOT_FOUND)?;
        let generation_val = sym.handle >> 32;
        if generation_val != self.generation {
            return Err(Status::NOT_FOUND);
        }
        let _entry = self.entries.get(idx).ok_or(Status::NOT_FOUND)?;
        let addr = sym.addr.checked_add(offset).ok_or(Status::NOT_FOUND)?;
        let len = u64::try_from(out.len()).map_err(|_| Status::INVALID_ARGUMENT)?;
        if image.region_for(addr, len).is_none() {
            return Err(Status::NOT_FOUND);
        }
        mem.read_bytes(addr, out)
    }
}

fn names_match(entry_name: &[u8], want: &str) -> bool {
    let want_bytes = want.as_bytes();
    if entry_name == want_bytes {
        return true;
    }
    // Entry stored without underscore, caller asked with it (or reverse).
    if let Some(stripped) = want.strip_prefix('_')
        && entry_name == stripped.as_bytes()
    {
        return true;
    }
    if entry_name.first().copied() == Some(b'_')
        && let Some(stripped) = entry_name.get(1..)
        && stripped == want_bytes
    {
        return true;
    }
    false
}
