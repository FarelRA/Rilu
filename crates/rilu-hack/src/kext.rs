//! Kext-load listening (M1 state machine + enumeration).
//!
//! Real delivery hooks (`OSKext::unload` / `saveLoadedKextPanicList`
//! routing, anatomy §4.2) need the generated C++ manifest (M3, experiment
//! E6) and typed hooks (M5); M1 lands the parts that are pure and
//! provable now:
//! - dependency verification: identifier + minimum version + **expected
//!   UUID checked before any `on_kext_loaded` delivery** (fail closed
//!   with `MISMATCH`, no callback — the registry honours this in M2);
//! - loaded-kext enumeration by walking the XNU `kmod_info` list,
//!   parsing each kext's `LC_UUID` from its Mach-O header.

use alloc::vec::Vec;

use rilu_abi::Status;
use rilu_murky::KernelAlloc;
use rilu_pristine::journal::MemoryAccess;
use rilu_pristine::version;

use crate::image;

/// One declared plugin dependency (mirrors `KextDependencyV1` fields).
#[derive(Debug, Clone)]
pub struct DeclaredDependency {
    /// Exact bundle identifier.
    pub identifier: Vec<u8, KernelAlloc>,
    /// Minimum `SemVer` string (empty = any).
    pub min_version: Vec<u8, KernelAlloc>,
    /// Expected UUID when `require_uuid` (else ignored).
    pub uuid: [u8; 16],
    /// Whether a UUID check is required.
    pub require_uuid: bool,
    /// Whether unload events are wanted.
    pub watch_unload: bool,
}

/// Loaded-kext identity delivered to plugins (copied; host-owned memory).
#[derive(Debug, Clone)]
pub struct LoadedKextInfo {
    /// Opaque handle: the `kmod_info` entry address (stable for the
    /// kext's loaded lifetime; used as the polling-diff key).
    pub kext_id: u64,
    /// Diagnostic load tag (kmod id).
    pub load_tag: u32,
    /// Bundle identifier (kmod name).
    pub identifier: Vec<u8, KernelAlloc>,
    /// Version string (kmod version).
    pub version: Vec<u8, KernelAlloc>,
    /// `LC_UUID` from the kext header (zero when unparsable).
    pub uuid: [u8; 16],
    /// Image size in bytes (kmod size field).
    pub size_bytes: u64,
    /// Runtime Mach-O header address (kmod address field).
    pub addr: u64,
}

fn parse_packed(bytes: &[u8]) -> Option<u32> {
    let s = core::str::from_utf8(bytes).ok()?;
    version::parse(s)
}

/// Verify `info` against a declared dependency. UUID/version are checked
/// **before** delivery by construction: callers must not call
/// `on_kext_loaded` unless this returns `Ok`.
///
/// # Errors
/// `NOT_FOUND` identifier mismatch, `INCOMPATIBLE` version too old,
/// `MISMATCH` UUID mismatch.
pub fn check_dependency(dep: &DeclaredDependency, info: &LoadedKextInfo) -> Result<(), Status> {
    if dep.identifier.as_slice() != info.identifier.as_slice() {
        return Err(Status::NOT_FOUND);
    }
    if !dep.min_version.is_empty() {
        let Some(want) = parse_packed(&dep.min_version) else {
            return Err(Status::INVALID_ARGUMENT);
        };
        let Some(have) = parse_packed(&info.version) else {
            // Unparseable running version cannot satisfy a minimum.
            return Err(Status::INCOMPATIBLE);
        };
        if have < want {
            return Err(Status::INCOMPATIBLE);
        }
    }
    if dep.require_uuid && dep.uuid != info.uuid {
        return Err(Status::MISMATCH);
    }
    Ok(())
}

fn read_c_string<M: MemoryAccess>(
    mem: &M,
    addr: u64,
    max: usize,
) -> Result<Vec<u8, KernelAlloc>, Status> {
    let mut out: Vec<u8, KernelAlloc> = Vec::new_in(KernelAlloc);
    out.try_reserve(32).map_err(|_| Status::NO_MEMORY)?;
    let mut i = 0u64;
    while usize::try_from(i).unwrap_or(usize::MAX) < max {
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

/// Enumerate loaded kexts by walking the `kmod_info` list whose head
/// pointer lives at `head_addr` (address of the `kmod` variable).
/// Bounded (1024 entries); malformed entries stop the walk with the
/// results collected so far (best-effort enumeration, per-entry parse
/// failures yield zero UUIDs rather than aborting Phase A).
///
/// # Errors
/// Backend read errors on the head pointer itself.
pub fn enumerate_loaded<M: MemoryAccess>(
    mem: &M,
    head_addr: u64,
) -> Result<Vec<LoadedKextInfo, KernelAlloc>, Status> {
    let mut out: Vec<LoadedKextInfo, KernelAlloc> = Vec::new_in(KernelAlloc);
    if head_addr == 0 {
        return Ok(out);
    }
    let mut current = read_u64(mem, head_addr)?;
    let mut walked = 0u32;
    while current != 0 && walked < 1024 {
        walked = walked.wrapping_add(1);
        let next = read_u64(mem, current.wrapping_add(0)).unwrap_or(0);
        let load_tag = read_u32(mem, current.wrapping_add(12)).unwrap_or(0);
        let identifier = read_c_string(mem, current.wrapping_add(16), 63)
            .unwrap_or_else(|_| Vec::new_in(KernelAlloc));
        let version = read_c_string(mem, current.wrapping_add(80), 63)
            .unwrap_or_else(|_| Vec::new_in(KernelAlloc));
        let address = read_u64(mem, current.wrapping_add(156)).unwrap_or(0);
        let size_bytes = read_u64(mem, current.wrapping_add(164)).unwrap_or(0);
        let uuid = if address != 0 {
            match image::parse_image(mem, address) {
                Ok(img) => img.uuid,
                Err(_) => [0u8; 16],
            }
        } else {
            [0u8; 16]
        };
        out.try_reserve(1).map_err(|_| Status::NO_MEMORY)?;
        out.push(LoadedKextInfo {
            // Stable across enumerations (polling-listener diff key):
            // the `kmod_info` entry address itself. Walk position is NOT
            // mixed in — list order changes as kexts load/unload.
            kext_id: current,
            load_tag,
            identifier,
            version,
            uuid,
            size_bytes,
            addr: address,
        });
        current = next;
    }
    Ok(out)
}
