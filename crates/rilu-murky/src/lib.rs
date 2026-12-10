//! The only unsafe library crate in Rilu (ADR-0001, ADR-0006).
//!
//! `rilu-murky` owns every direct XNU/IOKit FFI declaration, the kernel
//! allocator, CPU/memory primitives, and (from M1/M3) the audited
//! `global_asm!` EFI trampoline and the generated C++ ABI manifest calls.
//! Higher layers (`rilu-hack`, plugin glue) are safe code over these
//! primitives.
//!
//! M0 scope: the kernel allocator primitives proven by the feasibility
//! spike (over-aligned allocation on `kern_os_malloc`, whose XNU
//! implementation is `Z_WAITOK_ZERO` — may sleep, zeroed — so allocation is
//! thread-context only, never under a spinlock or in a rendezvous).
//! Real Lilu imports `kern_os_malloc`/`kern_os_realloc`/`kern_os_free` but
//! not `kern_os_calloc`; nothing here assumes it.

#![no_std]
#![deny(missing_docs)]
#![deny(clippy::undocumented_unsafe_blocks)]
// Pointer-to-integer casts are the purpose of this FFI crate (recovering
// allocation headers, converting kernel pointers); every cast site below
// carries a SAFETY comment. Arithmetic allowances are per-function.
#![allow(clippy::as_conversions)]

use core::ffi::{c_char, c_void};
use core::mem::size_of;
use core::ptr::NonNull;

unsafe extern "C" {
    /// XNU `kern_os_malloc` (`libkern/kalloc.c`): `Z_WAITOK_ZERO`, may sleep.
    pub fn kern_os_malloc(size: usize) -> *mut c_void;
    /// XNU `kern_os_free`.
    pub fn kern_os_free(ptr: *mut c_void);
    /// XNU `IOLog` (printf-style).
    pub fn IOLog(fmt: *const c_char, ...);
    /// XNU `panic` (printf-style, noreturn).
    pub fn panic(fmt: *const c_char, ...) -> !;
}

/// Header word stored immediately before every allocation interior.
pub const HDR: usize = size_of::<usize>();

/// Allocate `layout.size()` bytes with `layout.align()` alignment.
///
/// # Safety
/// The caller must be in a thread context where sleeping is allowed
/// (`kern_os_malloc` is `Z_WAITOK`), must not hold a spinlock or run a CPU
/// rendezvous, and must pair the result with [`free_aligned`] exactly once.
/// Returns null on overflow or OOM — never panics.
#[must_use]
// `align - 1` cannot underflow: Layout guarantees align is a non-zero
// power of two.
#[allow(clippy::arithmetic_side_effects)]
pub unsafe fn alloc_aligned(layout: core::alloc::Layout) -> *mut u8 {
    // SAFETY: align is a valid power of two (Layout invariant); the shift
    // arithmetic below is checked so an overflowing size becomes null.
    unsafe {
        let align = layout.align().max(size_of::<usize>());
        let Some(total) = layout
            .size()
            .checked_add(align)
            .and_then(|v| v.checked_add(HDR))
        else {
            return core::ptr::null_mut();
        };
        let base = kern_os_malloc(total).cast::<u8>();
        if base.is_null() {
            return core::ptr::null_mut();
        }
        let Some(start) = base.expose_provenance().checked_add(HDR) else {
            kern_os_free(base.cast());
            return core::ptr::null_mut();
        };
        // Round `start` up to `align` (a power of two by Layout invariant).
        let mask = align - 1;
        let Some(rounded) = start.checked_add(mask) else {
            kern_os_free(base.cast());
            return core::ptr::null_mut();
        };
        let aligned = rounded & !mask;
        if aligned == 0 {
            kern_os_free(base.cast());
            return core::ptr::null_mut();
        }
        let ptr: *mut u8 = core::ptr::with_exposed_provenance_mut(aligned);
        // SAFETY: `ptr - HDR` lies inside the fresh allocation (total sized
        // for header + alignment slack + payload). The header is written
        // unaligned so no alignment assumption beyond validity is needed.
        ptr.sub(HDR)
            .cast::<usize>()
            .write_unaligned(base.expose_provenance());
        ptr
    }
}

/// Free a pointer returned by [`alloc_aligned`].
///
/// # Safety
/// `ptr` must have come from [`alloc_aligned`], must not have been freed
/// already, and the interior allocation must still be live. Null is a no-op.
pub unsafe fn free_aligned(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: per the caller contract, the header word at `ptr - HDR` holds
    // the original `kern_os_malloc` base pointer.
    unsafe {
        let base_addr = ptr.sub(HDR).cast::<usize>().read_unaligned();
        let base = core::ptr::with_exposed_provenance_mut::<u8>(base_addr);
        kern_os_free(base.cast());
    }
}

/// Fallible kernel allocation usable as an `alloc::alloc::Allocator`.
///
/// Runtime paths must allocate through an explicit allocator value and
/// handle `Err(AllocError)` as `Status::NO_MEMORY`; infallible
/// `Vec::new`/`push` in kernel code is denied by lints (ADR-0007).
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelAlloc;

// SAFETY: allocate/deallocate pair exactly alloc_aligned/free_aligned;
// grow is allocate+copy+deallocate. Null from the kernel becomes Err.
unsafe impl core::alloc::Allocator for KernelAlloc {
    fn allocate(
        &self,
        layout: core::alloc::Layout,
    ) -> Result<NonNull<[u8]>, core::alloc::AllocError> {
        // SAFETY: thread-context contract is the caller's obligation; see
        // alloc_aligned. Null becomes Err, never a panic.
        let ptr = unsafe { alloc_aligned(layout) };
        NonNull::new(ptr)
            .map(|p| NonNull::slice_from_raw_parts(p, layout.size()))
            .ok_or(core::alloc::AllocError)
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, _layout: core::alloc::Layout) {
        // SAFETY: Allocator contract guarantees `ptr` came from allocate().
        unsafe { free_aligned(ptr.as_ptr()) };
    }

    unsafe fn grow(
        &self,
        ptr: NonNull<u8>,
        old_layout: core::alloc::Layout,
        new_layout: core::alloc::Layout,
    ) -> Result<NonNull<[u8]>, core::alloc::AllocError> {
        // SAFETY: allocate/deallocate pair per the Allocator contract; the
        // copy length is min(old, new) so neither side is overread.
        unsafe {
            let new = self.allocate(new_layout)?;
            core::ptr::copy_nonoverlapping(
                ptr.as_ptr(),
                new.as_ptr().cast(),
                old_layout.size().min(new_layout.size()),
            );
            self.deallocate(ptr, old_layout);
            Ok(new)
        }
    }
}
