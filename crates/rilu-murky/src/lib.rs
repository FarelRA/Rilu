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

extern crate alloc;

#[cfg(not(feature = "host-mock"))]
use core::ffi::c_char;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::NonNull;

#[cfg(not(feature = "host-mock"))]
unsafe extern "C" {
    /// XNU `kern_os_malloc` (`libkern/kalloc.c`): `Z_WAITOK_ZERO`, may sleep.
    pub fn kern_os_malloc(size: usize) -> *mut c_void;
    /// XNU `kern_os_free`.
    pub fn kern_os_free(ptr: *mut c_void);
    /// XNU `IOLog` (printf-style).
    pub fn IOLog(fmt: *const c_char, ...);
    /// XNU `panic` (printf-style, noreturn).
    pub fn panic(fmt: *const c_char, ...) -> !;
    /// XNU `mp_cpus_call`: run `func(arg)` on every CPU, wait for completion.
    pub fn mp_cpus_call(func: unsafe extern "C" fn(*mut c_void), arg: *mut c_void) -> i32;
    /// XNU `mp_ncpus`: number of processors (read-only after boot).
    pub static mp_ncpus: u32;
    /// XNU `thread_call_allocate`.
    pub fn thread_call_allocate() -> *mut c_void;
    /// XNU `thread_call_setup`.
    pub fn thread_call_setup(
        param: *mut c_void,
        func: unsafe extern "C" fn(*mut c_void, *mut c_void),
        arg: *mut c_void,
    );
    /// XNU `thread_call_enter`.
    pub fn thread_call_enter(param: *mut c_void);
    /// XNU `thread_call_free`.
    pub fn thread_call_free(param: *mut c_void);
    /// XNU `PE_parse_boot_argn`: 1 (non-zero) when the arg is present.
    pub fn PE_parse_boot_argn(name: *const c_char, arg: *mut c_void, size: *mut i32) -> u32;
    /// XNU `mach_absolute_time`.
    pub fn mach_absolute_time() -> u64;
    /// XNU `IOSimpleLockAlloc`.
    pub fn IOSimpleLockAlloc() -> *mut c_void;
    /// XNU `IOSimpleLockLock`.
    pub fn IOSimpleLockLock(lock: *mut c_void);
    /// XNU `IOSimpleLockUnlock`.
    pub fn IOSimpleLockUnlock(lock: *mut c_void);
    /// XNU `IOSimpleLockFree`.
    pub fn IOSimpleLockFree(lock: *mut c_void);
    /// Kernel Mach-O header (defined by the kernel image; its address is
    /// the kernel base including the KASLR slide).
    pub static mh_execute_header: u8;
    /// XNU `kmod`: head pointer variable for the loaded-kext list.
    pub static kmod: *mut c_void;
}

/// Address of the running kernel's Mach-O header (0 when unavailable).
#[must_use]
pub fn kernel_header_addr() -> u64 {
    #[cfg(feature = "host-mock")]
    {
        0
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: address-of a defined kernel symbol; the value is the
        // slide-adjusted header address kxld/XNU resolved at load.
        core::ptr::addr_of!(mh_execute_header).expose_provenance() as u64
    }
}

/// Address **of the variable** holding the first `kmod_info` pointer
/// (0 when unavailable). Callers read the pointer value from memory.
#[must_use]
pub fn kmod_list_head_addr() -> u64 {
    #[cfg(feature = "host-mock")]
    {
        0
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: as kernel_header_addr.
        core::ptr::addr_of!(kmod).expose_provenance() as u64
    }
}

/// Schedule `func(param, arg)` once on a kernel thread via `thread_call`.
/// The `thread_call` allocation is intentionally leaked (one-shot boot
/// use; freeing rules for a still-running callback would be racy).
/// Returns `UNSUPPORTED` when allocation fails (host-mock: runs inline).
// The pointer contract is documented on this function: `func` must be a
// valid trampoline and `arg` must outlive the one-shot callback (boot
// trampolines pass null). Flagged here rather than making every caller
// unsafe for a one-shot boot primitive.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn schedule_once(
    func: unsafe extern "C" fn(*mut c_void, *mut c_void),
    arg: *mut c_void,
) -> rilu_abi::Status {
    #[cfg(feature = "host-mock")]
    {
        // SAFETY: in the single-threaded host model the callback runs now;
        // function pointers passed here are the caller's trampolines.
        unsafe { func(core::ptr::null_mut(), arg) };
        rilu_abi::Status::OK
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: thread_call_allocate/setup/enter per XNU contracts; the
        // param allocation outlives the callback by intentional leak.
        unsafe {
            let param = thread_call_allocate();
            if param.is_null() {
                return rilu_abi::Status::NO_MEMORY;
            }
            thread_call_setup(param, func, arg);
            thread_call_enter(param);
        }
        rilu_abi::Status::OK
    }
}

/// Host-mock FFI backing store (test-only bump heap; freed memory leaks by
/// design — tests are short-lived and bounded).
#[cfg(feature = "host-mock")]
mod host_mock {
    use core::cell::UnsafeCell;
    use core::ffi::{c_char, c_void};
    use core::sync::atomic::{AtomicUsize, Ordering};

    struct Heap(UnsafeCell<[u8; 4 * 1024 * 1024]>);
    // SAFETY: bump allocation serializes through `off` fetch_add with
    // AcqRel ordering; each returned slice is disjoint.
    unsafe impl Sync for Heap {}
    static HEAP: Heap = Heap(UnsafeCell::new([0; 4 * 1024 * 1024]));
    static OFF: AtomicUsize = AtomicUsize::new(0);

    /// Mock `kern_os_malloc`: 16-byte-aligned bump allocation, null on OOM.
    #[must_use]
    pub fn kern_os_malloc(size: usize) -> *mut c_void {
        let want = match size.checked_add(15) {
            Some(v) => v & !15,
            None => usize::MAX,
        };
        let start = OFF.fetch_add(want, Ordering::AcqRel);
        if start
            .checked_add(want)
            .is_none_or(|end| end > 4 * 1024 * 1024)
        {
            return core::ptr::null_mut();
        }
        // SAFETY: the bump window [start, start+size) is exclusively ours.
        unsafe { HEAP.0.get().cast::<u8>().add(start) }.cast()
    }

    /// Mock `kern_os_free`: intentionally leaks (documented above).
    pub fn kern_os_free(_ptr: *mut c_void) {}

    /// Mock `IOLog`: discards output.
    ///
    /// # Safety
    /// Variadic C arguments are ignored; callers keep the real linkage
    /// contract (format pointer valid for the call).
    #[allow(non_snake_case)] // C ABI name
    pub unsafe extern "C" fn IOLog(_fmt: *const c_char, _: ...) {}

    /// Mock `panic`: spins forever (noreturn), as the real one never returns.
    ///
    /// # Safety
    /// Never returns; the format pointer is never dereferenced.
    pub unsafe extern "C" fn panic(_fmt: *const c_char, _: ...) -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
}

#[cfg(feature = "host-mock")]
pub use host_mock::{IOLog, kern_os_free, kern_os_malloc, panic};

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

// ---- sync: short critical-section spinlock (const-constructible) -----------

/// Spinlock for brief, non-sleeping critical sections only. Holding it
/// across any call that may sleep (allocation, rendezvous, logging) is a
/// contract violation: the holder would deadlock other CPUs.
pub struct SpinLock<T> {
    locked: core::sync::atomic::AtomicBool,
    cell: core::cell::UnsafeCell<T>,
}

// SAFETY: every `&T`/`&mut T` handed out is produced by `lock()`, which
// holds the atomic spinlock for the guard's lifetime; the UnsafeCell is
// only dereferenced by the guard. T itself crosses threads only via lock().
unsafe impl<T: Send> Sync for SpinLock<T> {}
// SAFETY: moving the lock moves the cell; no other thread can hold a
// reference across the move (guards borrow the lock).
unsafe impl<T: Send> Send for SpinLock<T> {}

impl<T> SpinLock<T> {
    /// Const-constructible lock wrapping `value` (usable in statics).
    pub const fn new(value: T) -> Self {
        Self {
            locked: core::sync::atomic::AtomicBool::new(false),
            cell: core::cell::UnsafeCell::new(value),
        }
    }

    /// Acquire the lock, spinning with `pause` until free.
    #[must_use]
    pub fn lock(&self) -> SpinGuard<'_, T> {
        use core::sync::atomic::Ordering;
        loop {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
            core::hint::spin_loop();
        }
        SpinGuard { lock: self }
    }
}

impl<T> core::fmt::Debug for SpinLock<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpinLock").finish_non_exhaustive()
    }
}

/// Guard returned by [`SpinLock::lock`]; unlocks on drop.
pub struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> core::ops::Deref for SpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the spinlock is held for this guard's whole lifetime, so
        // no other thread can mutate the cell concurrently; aligned access
        // is guaranteed by UnsafeCell<T> being a valid T allocation.
        unsafe { &*self.lock.cell.get() }
    }
}

impl<T> core::ops::DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as Deref, plus &mut self guarantees exclusive guard access.
        unsafe { &mut *self.lock.cell.get() }
    }
}

impl<T> core::fmt::Debug for SpinGuard<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpinGuard").finish_non_exhaustive()
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock
            .locked
            .store(false, core::sync::atomic::Ordering::Release);
    }
}

// ---- log / boot args / cpu ---------------------------------------------------

/// Log a message at `level` (0 error .. 4 trace) via `IOLog`.
/// The string is passed with precision (`%.*s`); no copy is made.
pub fn log_str(_level: u32, msg: &str) {
    let len = i32::try_from(msg.len()).unwrap_or(i32::MAX);
    // SAFETY: `msg` is a live &str for the call; IOLog reads exactly `len`
    // bytes via the precision specifier. The level is encoded by the caller
    // in the message (kernel IOLog has no levels; host prefixes instead).
    unsafe {
        IOLog(c"%.*s".as_ptr(), len, msg.as_ptr());
    }
}

/// Boot-arg presence/value lookup via `PE_parse_boot_argn`.
/// Returns `Some(len)` bytes written when present, `None` when absent.
/// `buf` must be writable for `buf.len()` bytes.
#[must_use]
pub fn boot_arg(name: &str, buf: &mut [u8]) -> Option<usize> {
    #[cfg(feature = "host-mock")]
    {
        let _ = (name, buf);
        None
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: name is a NUL-free &str from our own literals; append NUL by
        // using a fixed-size stack buffer copy with checked bounds.
        let mut fixed = [0u8; 64];
        let bytes = name.as_bytes();
        if bytes.len() >= fixed.len() || bytes.contains(&0) {
            return None;
        }
        fixed.get_mut(..bytes.len())?.copy_from_slice(bytes);
        let mut size: i32 = i32::try_from(buf.len()).unwrap_or(i32::MAX);
        // SAFETY: `fixed` is a live NUL-terminated C string for the call;
        // `buf` is writable for `size` bytes; size is in/out per XNU API.
        let found = unsafe {
            PE_parse_boot_argn(
                fixed.as_ptr().cast(),
                buf.as_mut_ptr().cast(),
                core::ptr::addr_of_mut!(size),
            )
        };
        if found != 0 && size > 0 {
            usize::try_from(size).ok().filter(|v| *v <= buf.len())
        } else {
            None
        }
    }
}

/// Number of CPUs (`mp_ncpus`), or 0 when unavailable.
#[must_use]
pub fn cpu_count() -> u32 {
    #[cfg(feature = "host-mock")]
    {
        1
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: `mp_ncpus` is a kernel-initialized read-only-after-boot
        // variable; a plain read of the aligned u32 is the XNU idiom.
        unsafe { core::ptr::addr_of!(mp_ncpus).read() }
    }
}

/// Monotonic absolute time in machine ticks (host-mock: always 0).
#[must_use]
pub fn now_ticks() -> u64 {
    #[cfg(feature = "host-mock")]
    {
        0
    }
    #[cfg(not(feature = "host-mock"))]
    {
        // SAFETY: mach_absolute_time is a pure counter read.
        unsafe { mach_absolute_time() }
    }
}

// ---- data write-protect (CR0.WP) --------------------------------------------

#[cfg(not(feature = "host-mock"))]
fn read_cr0() -> u64 {
    let cr0: u64;
    // SAFETY: reading CR0 has no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
    }
    cr0
}

#[cfg(not(feature = "host-mock"))]
fn write_cr0(value: u64) {
    // SAFETY: caller guarantees `value` is a sane CR0 (derived from a
    // read-modify-write of the live CR0 with only WP bit 16 toggled).
    unsafe {
        core::arch::asm!("mov cr0, {}", in(reg) value, options(nomem, nostack));
    }
}

/// Run `f` with CR0.WP cleared, then restore and verify the original CR0.
/// **Data patches only** — text patches must use the CPU rendezvous.
pub fn with_writable<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(feature = "host-mock")]
    {
        f()
    }
    #[cfg(not(feature = "host-mock"))]
    {
        let original = read_cr0();
        write_cr0(original & !(1u64 << 16));
        let result = f();
        write_cr0(original);
        debug_assert_eq!(read_cr0(), original, "CR0 restore verify failed");
        result
    }
}

// ---- kernel memory (pristine MemoryAccess over raw kernel pointers) --------

/// Real kernel memory access. Addresses are absolute kernel virtual
/// addresses already validated by `rilu-hack` against image regions;
/// murky performs the raw copy. Data writes go through CR0.WP clearing.
#[derive(Debug, Clone, Copy)]
pub struct KernelMemory;

impl rilu_pristine::journal::MemoryAccess for KernelMemory {
    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), rilu_abi::Status> {
        if addr == 0 || out.is_empty() {
            return Err(rilu_abi::Status::INVALID_ARGUMENT);
        }
        // SAFETY: caller (hack) validated [addr, addr+len) lies inside a
        // mapped kernel/kext region; `out` is a valid writable slice.
        unsafe {
            core::ptr::copy_nonoverlapping(addr as *const u8, out.as_mut_ptr(), out.len());
        }
        Ok(())
    }

    fn write_bytes(&self, addr: u64, bytes: &[u8]) -> Result<(), rilu_abi::Status> {
        if addr == 0 || bytes.is_empty() {
            return Err(rilu_abi::Status::INVALID_ARGUMENT);
        }
        with_writable(|| {
            // SAFETY: same region contract as read_bytes; WP cleared above.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len());
            }
        });
        Ok(())
    }
}

// ---- CPU rendezvous for text patches ------------------------------------------

#[cfg(not(feature = "host-mock"))]
struct RendezvousState {
    acks: core::sync::atomic::AtomicU32,
    release: core::sync::atomic::AtomicBool,
    done: core::sync::atomic::AtomicBool,
    #[allow(dead_code)] // retained for guard diagnostics
    ncpus: u32,
}

#[cfg(not(feature = "host-mock"))]
struct RendezvousGuardImpl {
    state: *mut RendezvousState,
    thread_param: *mut c_void,
}

// SAFETY: the guard is the sole owner of the state from quiesce() until
// release; the helper thread only touches it through the atomic fields.
#[cfg(not(feature = "host-mock"))]
unsafe impl Send for RendezvousGuardImpl {}

#[cfg(not(feature = "host-mock"))]
impl rilu_pristine::journal::RendezvousGuard for RendezvousGuardImpl {
    fn release(&mut self) {
        self.finish();
    }
}

#[cfg(not(feature = "host-mock"))]
impl RendezvousGuardImpl {
    fn finish(&mut self) {
        if self.state.is_null() {
            return;
        }
        // SAFETY: state is owned by this guard (allocated in quiesce,
        // freed below after the helper thread signals done).
        unsafe {
            (*self.state)
                .release
                .store(true, core::sync::atomic::Ordering::Release);
            // Bounded wait for the helper's mp_cpus_call to return.
            let mut spins = 0u32;
            while !(*self.state)
                .done
                .load(core::sync::atomic::Ordering::Acquire)
                && spins < 10_000_000
            {
                core::hint::spin_loop();
                spins = spins.wrapping_add(1);
            }
            #[cfg(not(feature = "host-mock"))]
            if !self.thread_param.is_null() {
                thread_call_free(self.thread_param);
            }
            <KernelAlloc as core::alloc::Allocator>::deallocate(
                &KernelAlloc,
                core::ptr::NonNull::new_unchecked(self.state.cast::<u8>()),
                core::alloc::Layout::new::<RendezvousState>(),
            );
        }
        self.state = core::ptr::null_mut();
        self.thread_param = core::ptr::null_mut();
    }
}

#[cfg(not(feature = "host-mock"))]
impl Drop for RendezvousGuardImpl {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(not(feature = "host-mock"))]
unsafe extern "C" fn ack_and_wait(arg: *mut c_void) {
    // SAFETY: arg is the RendezvousState owned by the guard; atomics make
    // concurrent access from all CPUs sound.
    unsafe {
        let state = &*arg.cast::<RendezvousState>();
        state
            .acks
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        let mut spins = 0u32;
        while !state.release.load(core::sync::atomic::Ordering::Acquire) && spins < 50_000_000 {
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
        }
    }
}

#[cfg(not(feature = "host-mock"))]
unsafe extern "C" fn rendezvous_thread(param: *mut c_void, arg: *mut c_void) {
    let _ = param;
    // SAFETY: arg is the RendezvousState; mp_cpus_call runs ack_and_wait on
    // every CPU and returns only after all complete (spin-bounded above).
    unsafe {
        let _ = mp_cpus_call(ack_and_wait, arg);
        (*arg.cast::<RendezvousState>())
            .done
            .store(true, core::sync::atomic::Ordering::Release);
    }
}

/// Real `mp_cpus_call` rendezvous (text patches).
///
/// Protocol: a helper kernel thread runs `mp_cpus_call(ack_and_wait)`;
/// each CPU increments `acks` and spins until `release`. The patcher
/// waits for `acks == ncpus` (bounded), patches, then releases. Any
/// failure (no helper thread, missing CPUs, timeout) is `UNSUPPORTED`
/// and no text is written — fail closed (experiment E3 gates the symbol).
#[derive(Debug, Clone, Copy)]
pub struct CpuRendezvous;

impl rilu_pristine::journal::TextRendezvous for CpuRendezvous {
    fn quiesce(
        &self,
    ) -> Result<alloc::boxed::Box<dyn rilu_pristine::journal::RendezvousGuard + '_>, rilu_abi::Status>
    {
        #[cfg(feature = "host-mock")]
        {
            // Single-threaded host model: nothing else can execute.
            Ok(alloc::boxed::Box::new(HostGuard))
        }
        #[cfg(not(feature = "host-mock"))]
        {
            let ncpus = cpu_count();
            if ncpus == 0 {
                return Err(rilu_abi::Status::UNSUPPORTED);
            }
            let layout = core::alloc::Layout::new::<RendezvousState>();
            let allocation =
                <KernelAlloc as core::alloc::Allocator>::allocate(&KernelAlloc, layout)
                    .map_err(|_| rilu_abi::Status::NO_MEMORY)?;
            let state_ptr: *mut RendezvousState = allocation.cast::<u8>().as_ptr().cast();
            // SAFETY: fresh allocation sized for RendezvousState; writing
            // the initial value once, before any sharing.
            unsafe {
                state_ptr.write(RendezvousState {
                    acks: core::sync::atomic::AtomicU32::new(0),
                    release: core::sync::atomic::AtomicBool::new(false),
                    done: core::sync::atomic::AtomicBool::new(false),
                    ncpus,
                });
            }
            // SAFETY: state_ptr stays valid until the guard frees it after
            // the helper thread signals `done`.
            unsafe {
                let param = thread_call_allocate();
                if param.is_null() {
                    <KernelAlloc as core::alloc::Allocator>::deallocate(
                        &KernelAlloc,
                        allocation.cast::<u8>(),
                        layout,
                    );
                    return Err(rilu_abi::Status::UNSUPPORTED);
                }
                thread_call_setup(param, rendezvous_thread, state_ptr.cast());
                thread_call_enter(param);
                let mut spins = 0u32;
                while (*state_ptr)
                    .acks
                    .load(core::sync::atomic::Ordering::Acquire)
                    < ncpus
                    && spins < 50_000_000
                {
                    core::hint::spin_loop();
                    spins = spins.wrapping_add(1);
                }
                let acked = (*state_ptr)
                    .acks
                    .load(core::sync::atomic::Ordering::Acquire)
                    >= ncpus;
                if !acked {
                    (*state_ptr)
                        .release
                        .store(true, core::sync::atomic::Ordering::Release);
                    // Wait (bounded) for the helper to exit mp_cpus_call
                    // before freeing the state it still reads.
                    let mut done_spins = 0u32;
                    while !(*state_ptr)
                        .done
                        .load(core::sync::atomic::Ordering::Acquire)
                        && done_spins < 10_000_000
                    {
                        core::hint::spin_loop();
                        done_spins = done_spins.wrapping_add(1);
                    }
                    thread_call_free(param);
                    <KernelAlloc as core::alloc::Allocator>::deallocate(
                        &KernelAlloc,
                        allocation.cast::<u8>(),
                        layout,
                    );
                    return Err(rilu_abi::Status::UNSUPPORTED);
                }
                Ok(alloc::boxed::Box::new(RendezvousGuardImpl {
                    state: state_ptr,
                    thread_param: param,
                })
                    as alloc::boxed::Box<
                        dyn rilu_pristine::journal::RendezvousGuard + '_,
                    >)
            }
        }
    }
}

#[cfg(feature = "host-mock")]
struct HostGuard;

#[cfg(feature = "host-mock")]
impl rilu_pristine::journal::RendezvousGuard for HostGuard {
    fn release(&mut self) {}
}

// ---- ABI boundary helpers (validated raw reads + callback calls) -------------

/// # Errors
/// `INVALID_ARGUMENT` for null or misaligned pointers.
///
/// Copy a `PluginDescriptorV1` by value after null/alignment validation.
/// The copy still contains raw `StrRef`/`SliceRef` views into plugin
/// memory; content validation happens via [`validated_slice`] before use.
///
/// # Safety
/// `ptr` must point to a live, readable, aligned `PluginDescriptorV1`
/// for the duration of the copy (the `register` ABI contract). Returns
/// `INVALID_ARGUMENT` for null or misaligned pointers instead.
#[allow(clippy::not_unsafe_ptr_arg_deref)] // documented contract below; murky is the unsafe boundary
pub fn copy_plugin_descriptor(
    ptr: *const rilu_abi::PluginDescriptorV1,
) -> Result<rilu_abi::PluginDescriptorV1, rilu_abi::Status> {
    if ptr.is_null()
        || !ptr
            .expose_provenance()
            .is_multiple_of(core::mem::align_of::<rilu_abi::PluginDescriptorV1>())
    {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    // SAFETY: per the caller contract above; alignment checked; single
    // by-value read of a Copy struct.
    Ok(unsafe { ptr.read() })
}

/// Validate a raw (pointer, count) pair and borrow it as a slice.
/// Bounds: null-iff-zero, `count <= max_items`, byte size overflow-checked,
/// pointer aligned for `T`.
///
/// # Safety
/// The caller must guarantee `[ptr, ptr+count)` is a live, readable,
/// initialized allocation for the borrow's lifetime (plugin memory during
/// the `register`/sub-table call, per ABI contracts). This function only
/// checks shape metadata — it cannot prove liveness.
/// # Errors
/// `INVALID_ARGUMENT` on shape/alignment/overflow violations.
#[allow(clippy::not_unsafe_ptr_arg_deref)] // documented contract below
#[allow(clippy::integer_division)]
#[allow(clippy::arithmetic_side_effects)]
pub fn validated_slice<'a, T>(
    ptr: *const T,
    count: u64,
    max_items: u64,
) -> Result<&'a [T], rilu_abi::Status> {
    if ptr.is_null() != (count == 0) || count > max_items {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    if count == 0 {
        return Ok(&[]);
    }
    let elem = core::mem::size_of::<T>() as u64;
    if elem != 0 && count > u64::MAX / elem {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    let len = usize::try_from(count).map_err(|_| rilu_abi::Status::INVALID_ARGUMENT)?;
    if !ptr
        .expose_provenance()
        .is_multiple_of(core::mem::align_of::<T>())
    {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    // SAFETY: per the caller contract; shape/alignment/overflow checked.
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// Mutable form of [`validated_slice`] for out-buffers.
///
/// # Safety
/// Same contract as [`validated_slice`], plus the range must be uniquely
/// writable for the borrow (no aliasing reads/writes during the call).
/// # Errors
/// `INVALID_ARGUMENT` on shape/alignment/overflow violations.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[allow(clippy::integer_division)]
#[allow(clippy::arithmetic_side_effects)]
pub fn validated_slice_mut<'a, T>(
    ptr: *mut T,
    count: u64,
    max_items: u64,
) -> Result<&'a mut [T], rilu_abi::Status> {
    if count == 0 {
        return if ptr.is_null() {
            Ok(&mut [])
        } else {
            Err(rilu_abi::Status::INVALID_ARGUMENT)
        };
    }
    let elem = core::mem::size_of::<T>() as u64;
    if ptr.is_null() || count > max_items || (elem != 0 && count > u64::MAX / elem) {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    let len = usize::try_from(count).map_err(|_| rilu_abi::Status::INVALID_ARGUMENT)?;
    if !ptr
        .expose_provenance()
        .is_multiple_of(core::mem::align_of::<T>())
    {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    // SAFETY: per the caller contract; shape/alignment/overflow checked.
    Ok(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
}

/// Generic by-value copy of a small `Copy` ABI struct after null/alignment
/// validation (see [`copy_plugin_descriptor`] for the contract).
/// # Errors
/// `INVALID_ARGUMENT` for null or misaligned pointers.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn copy_pod<T: Copy>(ptr: *const T) -> Result<T, rilu_abi::Status> {
    if ptr.is_null()
        || !ptr
            .expose_provenance()
            .is_multiple_of(core::mem::align_of::<T>())
    {
        return Err(rilu_abi::Status::INVALID_ARGUMENT);
    }
    // SAFETY: per the caller contract (live, aligned T for the copy).
    Ok(unsafe { ptr.read() })
}

/// Callback address extraction (for storing fn pointers as `u64` in safe
/// registry records; murky performs the conversion back at call time).
#[must_use]
pub fn status_fn_addr(f: Option<unsafe extern "C" fn(u32) -> rilu_abi::Status>) -> u64 {
    match f {
        Some(g) => g as usize as u64,
        None => 0,
    }
}

/// See [`status_fn_addr`] for the `on_kext_loaded` signature.
#[must_use]
pub fn kext_loaded_fn_addr(
    f: Option<unsafe extern "C" fn(u32, *const rilu_abi::KextInfoV1) -> rilu_abi::Status>,
) -> u64 {
    match f {
        Some(g) => g as usize as u64,
        None => 0,
    }
}

/// See [`status_fn_addr`] for the `on_kext_unloaded` signature.
#[must_use]
pub fn kext_unloaded_fn_addr(f: Option<unsafe extern "C" fn(u32, u64) -> rilu_abi::Status>) -> u64 {
    match f {
        Some(g) => g as usize as u64,
        None => 0,
    }
}

/// Invoke an `on_patcher_ready`/`on_user_ready`/`on_stop` style callback
/// stored as an address (0 = absent ⇒ `OK` no-op... absent is represented
/// by the caller checking 0 first; here 0 returns `UNSUPPORTED`).
///
/// # Safety
/// `addr` must be 0 or a live ABI callback with signature
/// `unsafe extern "C" fn(u32) -> Status` from a registered plugin whose
/// kext remains loaded for the call.
#[must_use]
pub fn call_status_callback(addr: u64, token: u32) -> rilu_abi::Status {
    if addr == 0 {
        return rilu_abi::Status::UNSUPPORTED;
    }
    let f: unsafe extern "C" fn(u32) -> rilu_abi::Status =
        // SAFETY: caller contract on `addr`.
        unsafe { core::mem::transmute::<u64, unsafe extern "C" fn(u32) -> rilu_abi::Status>(addr) };
    // SAFETY: caller contract on `addr`.
    unsafe { f(token) }
}

/// Invoke `on_kext_loaded`.
///
/// # Safety
/// Same contract as [`call_status_callback`]; `info` must be a live
/// `KextInfoV1` for the call (host-owned copies satisfy this).
#[must_use]
pub fn call_kext_loaded_callback(
    addr: u64,
    token: u32,
    info: &rilu_abi::KextInfoV1,
) -> rilu_abi::Status {
    if addr == 0 {
        return rilu_abi::Status::UNSUPPORTED;
    }
    let f: unsafe extern "C" fn(u32, *const rilu_abi::KextInfoV1) -> rilu_abi::Status =
        // SAFETY: caller contract on `addr`.
        unsafe {
            core::mem::transmute::<
                u64,
                unsafe extern "C" fn(u32, *const rilu_abi::KextInfoV1) -> rilu_abi::Status,
            >(addr)
        };
    // SAFETY: caller contract on `addr`; info is a live reference.
    unsafe { f(token, info) }
}

/// Generated IOKit C++ ABI manifest (direct-call declarations +
/// virtual-method documentation constants). Regenerated by
/// `hosts/rilu-cpp-abi-gen`; drift fails CI (`cargo xtask cpp-check`).
pub mod cpp_manifest;

/// `IOKit` C++ call wrappers over the generated manifest (ADR-0011).
/// No C/C++ source is linked into the kext: these call the kernel's
/// own `IOKit` implementations through Itanium-ABI symbols verified
/// against the golden Lilu import set. Virtual dispatch (vtable
/// slots) is experiment E6 and intentionally not exposed here.
pub mod cpp {
    use core::ffi::c_void;

    /// `OSData::withBytes(data, len)` → retained `OSData*` (null on failure).
    ///
    /// # Safety
    /// `data` must point to `len` readable bytes for the call.
    #[must_use]
    pub unsafe fn osdata_with_bytes(data: *const c_void, len: u32) -> *mut c_void {
        #[cfg(feature = "host-mock")]
        {
            let _ = (data, len);
            core::ptr::null_mut()
        }
        #[cfg(not(feature = "host-mock"))]
        {
            // SAFETY: caller contract on `data`; withBytes copies the bytes.
            unsafe { super::cpp_manifest::osdata_with_bytes(data, len) }
        }
    }

    /// `IORegistryEntry::getRegistryRoot()` → root entry (static).
    #[must_use]
    pub fn registry_root() -> *mut c_void {
        #[cfg(feature = "host-mock")]
        {
            core::ptr::null_mut()
        }
        #[cfg(not(feature = "host-mock"))]
        {
            // SAFETY: static member call, no arguments.
            unsafe { super::cpp_manifest::ioregistry_root() }
        }
    }
}

// ---- platform service backends (kernel IO is E6/VM-gated) -------------------
//
// Policy (capabilities, allowlists, path rules, buffer semantics) lives
// in `rilu-hack::services`. The murky backends below are the kernel-IO
// edge: IORegistry/EFI/NVRAM require vtable dispatch or the validated
// EFI trampoline (experiment E6), and vnode reads require a VM-proven
// `uio` layout. Until a DUT proves them they fail closed with
// `UNSUPPORTED` — the kernel stays up and plugins get a clean status.

/// Device backend placeholder (`IORegistry` vtable = E6).
#[derive(Debug, Clone, Copy)]
pub struct MurkyDeviceBackend;

impl rilu_pristine::services::DeviceBackend for MurkyDeviceBackend {
    fn property(
        &self,
        _device_path: &str,
        _key: &str,
        _out: &mut [u8],
    ) -> Result<rilu_pristine::services::BackendRead, rilu_abi::Status> {
        Err(rilu_abi::Status::UNSUPPORTED)
    }
}

/// EFI backend placeholder (runtime trampoline = VM-gated).
#[derive(Debug, Clone, Copy)]
pub struct MurkyEfiBackend;

impl rilu_pristine::services::EfiBackend for MurkyEfiBackend {
    fn variable(
        &self,
        _name: &str,
        _out: &mut [u8],
    ) -> Result<rilu_pristine::services::BackendRead, rilu_abi::Status> {
        Err(rilu_abi::Status::UNSUPPORTED)
    }
}

/// NVRAM backend placeholder (IODTNVRAM vtable = E6).
#[derive(Debug, Clone, Copy)]
pub struct MurkyNvramBackend;

impl rilu_pristine::services::NvramBackend for MurkyNvramBackend {
    fn get(
        &self,
        _name: &str,
        _out: &mut [u8],
    ) -> Result<rilu_pristine::services::BackendRead, rilu_abi::Status> {
        Err(rilu_abi::Status::UNSUPPORTED)
    }
    fn set(&self, _name: &str, _value: &[u8]) -> Result<(), rilu_abi::Status> {
        Err(rilu_abi::Status::UNSUPPORTED)
    }
}

/// File backend placeholder (vnode/uio = VM-gated).
#[derive(Debug, Clone, Copy)]
pub struct MurkyFileBackend;

impl rilu_pristine::services::FileBackend for MurkyFileBackend {
    fn read(
        &self,
        _path: &str,
        _out: &mut [u8],
    ) -> Result<rilu_pristine::services::BackendRead, rilu_abi::Status> {
        Err(rilu_abi::Status::UNSUPPORTED)
    }
}

/// Invoke `on_kext_unloaded` (signature `(u32, u64) -> Status`).
///
/// # Safety
/// Same station contract as [`call_status_callback`].
#[must_use]
pub fn call_kext_unloaded_callback(addr: u64, token: u32, kext_id: u64) -> rilu_abi::Status {
    if addr == 0 {
        return rilu_abi::Status::UNSUPPORTED;
    }
    let f: unsafe extern "C" fn(u32, u64) -> rilu_abi::Status =
        // SAFETY: caller contract on `addr`.
        unsafe { core::mem::transmute::<u64, unsafe extern "C" fn(u32, u64) -> rilu_abi::Status>(addr) };
    // SAFETY: caller contract on `addr`.
    unsafe { f(token, kext_id) }
}

// ---- COM1 serial marker (VM evidence channel) --------------------------------

/// Write bytes to COM1 (0x3f8) if the UART is present.
/// No-op on host-mock and non-`x86_64` hosts (the kext target is `x86_64`).
pub fn serial_write(bytes: &[u8]) {
    #[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
    {
        // SAFETY: port I/O to the well-known COM1 base; THR-empty polling
        // via LSR guarantees we never write over unread data. Bounded spins.
        unsafe {
            for &b in bytes {
                let mut spins = 0u32;
                loop {
                    let lsr: u32;
                    core::arch::asm!("in al, dx", in("dx") 0x3fd_u16, out("eax") lsr, options(nomem, nostack));
                    if lsr & 0x20 != 0 || spins > 100_000 {
                        break;
                    }
                    core::hint::spin_loop();
                    spins = spins.wrapping_add(1);
                }
                core::arch::asm!("out dx, al", in("dx") 0x3f8_u16, in("eax") u32::from(b), options(nomem, nostack));
            }
        }
    }
    #[cfg(not(all(not(feature = "host-mock"), target_arch = "x86_64")))]
    {
        let _ = bytes;
    }
}

/// Volatile 8-byte read at a raw kernel address (VM diagnostics).
/// Returns 0 on the host-mock / non-x86_64 builds.
///
/// Runtime address of the kernel's `IOLog` (GOT-loaded, slide-applied).
/// Used to locate the kernel header by downward scan (see hack::boot).
#[must_use]
pub fn iolog_runtime_addr() -> u64 {
    #[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
    {
        IOLog as usize as u64
    }
    #[cfg(not(all(not(feature = "host-mock"), target_arch = "x86_64")))]
    {
        0
    }
}

/// Runtime address of the kernel's `IOLog` (GOT-loaded, slide-applied).
/// Used to locate the kernel header by downward scan (see hack::boot).
#[must_use]
pub fn iolong_runtime_addr() -> u64 {
    #[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
    {
        IOLog as usize as u64
    }
    #[cfg(not(all(not(feature = "host-mock"), target_arch = "x86_64")))]
    {
        0
    }
}

/// Caller contract: `addr` must be a mapped, readable kernel address.
/// (Safe wrapper by murky-boundary convention; see `validated_slice`.)
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[must_use]
pub fn read_qword(addr: u64) -> u64 {
    #[cfg(all(not(feature = "host-mock"), target_arch = "x86_64"))]
    {
        // SAFETY: per caller contract.
        unsafe { core::ptr::read_volatile(addr as *const u64) }
    }
    #[cfg(not(all(not(feature = "host-mock"), target_arch = "x86_64")))]
    {
        let _ = addr;
        0
    }
}
