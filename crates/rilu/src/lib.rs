//! Rilu host kext entry glue — mechanical items only (ADR-0006).
//!
//! This crate owns the exported symbols (`_kmod_info`, `_RILU_HOST_API_V1`),
//! the panic handler, and the global allocator instantiation. All policy
//! lives in `rilu-hack`; all unsafe kernel primitives live in `rilu-murky`.
//! The only unsafe here is the mechanical set the two-crate split forces:
//! `#[unsafe(no_mangle)]`, `link_section`, `Sync` wrappers, and the
//! `GlobalAlloc`/panic-handler glue.
//!
//! M0 state: the plugin registry does not exist yet (M1/M2), so `register`
//! fails closed with `DISABLED` instead of admitting a half-initialised
//! host — the same behaviour the feasibility spike proved linkable.

#![no_std]
#![deny(missing_docs)]
#![deny(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ffi::c_void;

use rilu_abi::{
    AbiVersion, HostApiV1, KERN_FAILURE, KERN_SUCCESS, KMOD_INFO_VERSION, KmodInfo,
    PluginDescriptorV1, RegisterResultV1, Status, StrRef,
};
use rilu_murky::{IOLog, alloc_aligned, free_aligned};

/// Build id advertised in `HostApiV1::build_id` (informational only).
pub const BUILD_ID: &[u8] = b"rilu-1.0.0";

const _: () = assert!(BUILD_ID.len() == 10);

/// Packed host version `0xMM_mm_pp`.
pub const HOST_VERSION: u32 = 0x0001_0000;

// ---- Global allocator (mechanical glue over murky) -------------------------

// Referenced only through lang items (global allocator); dead-code
// analysis cannot see the `#[global_allocator]` static in test builds.
#[allow(dead_code)]
struct GlobalKernel;

// SAFETY: alloc/dealloc/realloc delegate to murky's checked
// alloc_aligned/free_aligned pair; null is returned on OOM.
unsafe impl GlobalAlloc for GlobalKernel {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: GlobalAlloc contract — `layout` is valid; alloc_aligned
        // requires thread context. The kernel allocator is only reachable
        // from thread context in practice (no spinlock/IRQ allocation in
        // Rilu paths); OOM returns null, which alloc's fallback turns into
        // an abort only on infallible paths that lints ban in the kernel.
        unsafe { alloc_aligned(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        // SAFETY: GlobalAlloc contract — `ptr` came from alloc() above.
        unsafe { free_aligned(ptr) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, old_layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: checked Layout construction keeps the realloc contract;
        // on any failure the old allocation is left untouched and null is
        // returned, matching GlobalAlloc semantics.
        unsafe {
            let Ok(new_layout) = Layout::from_size_align(new_size, old_layout.align()) else {
                return core::ptr::null_mut();
            };
            let new = alloc_aligned(new_layout);
            if new.is_null() {
                return core::ptr::null_mut();
            }
            core::ptr::copy_nonoverlapping(ptr, new, old_layout.size().min(new_size));
            free_aligned(ptr);
            new
        }
    }
}

#[cfg(not(test))]
#[global_allocator]
static GLOBAL: GlobalKernel = GlobalKernel;

// ---- Panic handler -----------------------------------------------------------

#[allow(dead_code)] // used only by the cfg(not(test)) panic handler
struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl SliceWriter<'_> {
    #[allow(dead_code)] // used only by the cfg(not(test)) panic handler
    fn new(buf: &mut [u8]) -> SliceWriter<'_> {
        SliceWriter { buf, len: 0 }
    }
}

impl core::fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let Some(end) = self.len.checked_add(bytes.len()) else {
            return Err(core::fmt::Error);
        };
        let Some(dst) = self.buf.get_mut(self.len..end) else {
            return Err(core::fmt::Error);
        };
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic_handler(info: &core::panic::PanicInfo<'_>) -> ! {
    let mut buf = [0u8; 160];
    {
        use core::fmt::Write as _;
        let mut w = SliceWriter::new(&mut buf);
        let _ = write!(&mut w, "rilu panic: {info}\0");
    }
    // SAFETY: `buf` is a live, NUL-terminated (zero-initialised, writes stop
    // before the end) stack buffer for the duration of the panic() call;
    // panic is variadic printf-style and noreturn.
    unsafe { rilu_murky::panic(c"%s".as_ptr(), buf.as_ptr()) }
}

// ---- Host API table ----------------------------------------------------------

// SAFETY: the table is immutable after static initialisation and lives in
// read-only data; no field is ever written through this wrapper.
/// Immutable host table in read-only data.
#[repr(transparent)]
#[derive(Debug)]
pub struct SyncHostApi(HostApiV1);

// SAFETY: see SyncHostApi doc — HostApiV1 contains only fn pointers, raw
// pointers to immutable sub-tables, and Copy scalars.
unsafe impl Sync for SyncHostApi {}

unsafe extern "C" fn abi_log(_level: u32, msg: StrRef) {
    if msg.ptr.is_null() || msg.len == 0 {
        return;
    }
    let len_i32 = i32::try_from(msg.len).unwrap_or(i32::MAX);
    // SAFETY: the plugin contract (abi.md §4.1) requires the string to be
    // valid for the call; the SDK passes literals/stack buffers. Precision
    // truncates at the kernel side; no NUL termination is assumed on msg.
    unsafe {
        IOLog(c"%.*s".as_ptr(), len_i32, msg.ptr);
    }
}

unsafe extern "C" fn abi_register(
    _desc: *const PluginDescriptorV1,
    out: *mut RegisterResultV1,
) -> Status {
    if out.is_null() {
        return Status::INVALID_ARGUMENT;
    }
    // SAFETY: `out` is caller-provided writable storage per abi.md §4.2;
    // only scalar fields are written, and `desc` is never dereferenced
    // before the registry exists (M1 validates it inside murky/hack).
    unsafe {
        (*out).status = Status::DISABLED;
        (*out).token = 0;
        (*out).granted_capabilities = 0;
        (*out).host_version = HOST_VERSION;
        (*out).host_abi = RILU_ABI_VERSION_CONST;
    }
    Status::DISABLED
}

unsafe extern "C" fn abi_unregister(_token: u32) -> Status {
    // No registration can have succeeded yet (M0); fail closed.
    Status::DISABLED
}

/// ABI version re-exported for the table initializer.
const RILU_ABI_VERSION_CONST: AbiVersion = AbiVersion {
    major: rilu_abi::RILU_ABI_MAJOR,
    minor: rilu_abi::RILU_ABI_MINOR,
};

/// The single host symbol plugins import (`_RILU_HOST_API_V1`), read-only.
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = "__DATA_CONST,__const")]
pub static RILU_HOST_API_V1: SyncHostApi = SyncHostApi(HostApiV1 {
    size: 144, // asserted == size_of::<HostApiV1>() in rilu-abi
    abi: RILU_ABI_VERSION_CONST,
    host_version: HOST_VERSION,
    build_id: StrRef {
        ptr: BUILD_ID.as_ptr(),
        len: 10, // == BUILD_ID.len(), asserted below
    },
    log: abi_log,
    register: abi_register,
    unregister: abi_unregister,
    capabilities: core::ptr::null(),
    kernel: core::ptr::null(),
    symbols: core::ptr::null(),
    patches: core::ptr::null(),
    kexts: core::ptr::null(),
    user: core::ptr::null(),
    device: core::ptr::null(),
    efi: core::ptr::null(),
    nvram: core::ptr::null(),
    files: core::ptr::null(),
    boot: core::ptr::null(),
});

// ---- kmod_info ----------------------------------------------------------------

// Const context: slice `get` is not const-stable, so indexing with the
// explicit `i < 63 && i < name.len()` bound (both arrays >= 64 bytes for
// our literals) is the proof. The allow is scoped to this function.
#[allow(clippy::indexing_slicing)]
const fn fixed_name(name: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < name.len() && i < 63 {
        out[i] = name[i];
        match i.checked_add(1) {
            Some(v) => i = v,
            None => break,
        }
    }
    out
}

/// Exercise the fallible kernel allocator once at load (the spike's
/// allocator proof, kept live so `kern_os_malloc`/`kern_os_free` and the
/// panic handler survive LTO/dead-stripping into the final link).
/// Returns `None` on OOM — the caller logs and continues degraded.
fn self_test_alloc() -> Option<usize> {
    use alloc::vec::Vec;
    let mut v: Vec<usize, rilu_murky::KernelAlloc> = Vec::new_in(rilu_murky::KernelAlloc);
    v.try_reserve_exact(16).ok()?;
    for i in 0..16usize {
        v.push(i);
    }
    Some(v.iter().copied().sum())
}

unsafe extern "C" fn kmod_start(_ki: *mut KmodInfo, _data: *mut c_void) -> i32 {
    // SAFETY: IOLog with a string literal is always valid.
    unsafe {
        IOLog(c"rilu: loaded\n".as_ptr());
    }
    if self_test_alloc().is_none() {
        // SAFETY: IOLog with a string literal is always valid.
        unsafe {
            IOLog(c"rilu: WARN allocator self-test OOM, continuing degraded\n".as_ptr());
        }
    }
    // Phase A (ADR-0012): boot args, kernel image, symbols, kext list.
    // Essential failures fail the load (KERN_FAILURE); `rilu.off`
    // disables patching but loads inert for observability.
    match rilu_hack::boot::phase_a(rilu_murky::KernelMemory) {
        Ok(()) => {
            match rilu_hack::boot::schedule_phase_b() {
                Ok(()) => {}
                Err(e) => {
                    // SAFETY: IOLog with a string literal is always valid.
                    unsafe {
                        IOLog(
                            c"rilu: WARN phase B scheduling failed (status %u)\n".as_ptr(),
                            e.raw(),
                        );
                    }
                }
            }
            KERN_SUCCESS
        }
        Err(rilu_abi::Status::DISABLED) => KERN_SUCCESS,
        Err(e) => {
            // SAFETY: IOLog with a string literal is always valid.
            unsafe {
                IOLog(
                    c"rilu: phase A failed (status %u), refusing load\n".as_ptr(),
                    e.raw(),
                );
            }
            KERN_FAILURE
        }
    }
}

unsafe extern "C" fn kmod_stop(_ki: *mut KmodInfo, _data: *mut c_void) -> i32 {
    // Refuse unload with live patches (ADR-0012): plugins revert via
    // unregister -> on_stop -> revert_all; a retry does not re-call
    // on_stop (registry lands at M2). Until then, any live journal
    // record blocks unload.
    if rilu_hack::patch::live_patch_count() > 0 {
        // SAFETY: IOLog with a string literal is always valid.
        unsafe {
            IOLog(c"rilu: unload refused (live patches)\n".as_ptr());
        }
        return KERN_FAILURE;
    }
    KERN_SUCCESS
}

/// `kxld` writes `address`/`size`/`hdr_size` through this symbol, so the
/// cell makes that mutation legal Rust and the section keeps it writable.
/// Writable `kmod_info` cell (`kxld` mutates it during load).
#[repr(transparent)]
#[derive(Debug)]
pub struct KmodInfoCell(UnsafeCell<KmodInfo>);

// SAFETY: XNU owns the kmod list and mutates next/address/size during load,
// serialized by the kernel before any concurrent Rust reader exists.
unsafe impl Sync for KmodInfoCell {}

/// The kext entry point XNU finds by symbol (`_kmod_info`).
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = "__DATA,__data")]
pub static kmod_info: KmodInfoCell = KmodInfoCell(UnsafeCell::new(KmodInfo {
    next: core::ptr::null_mut(),
    info_version: KMOD_INFO_VERSION,
    id: u32::MAX,
    name: fixed_name(b"dev.rilu.Rilu"),
    version: fixed_name(b"1.0.0"),
    reference_count: -1,
    reference_list: core::ptr::null_mut(),
    address: 0,
    size: 0,
    hdr_size: 0,
    start: kmod_start,
    stop: kmod_stop,
}));
