//! Two-phase boot (ADR-0012).
//!
//! - **Phase A** runs in `kmod_start`: logging, boot args (`rilu.*`), the
//!   allocator self-test (in `rilu`), kernel image + symbols, kext
//!   enumeration. Essential failures return `Status` errors; the entry
//!   glue maps them to `KERN_FAILURE`. No heap is needed before the
//!   Phase A table exists (the host API table is a static stub).
//! - **Phase B** is a one-shot `thread_call` guarded by
//!   `PHASE_A_DONE` / `PHASE_B_STARTED` atomics — **no console hook in
//!   v1** (Lilu's `_PE_initialize_console` routing is study material).
//!   Phase B delivers the platform services (M3) and `on_user_ready`;
//!   late-registered plugins (M2 registry) still receive it exactly once.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, Ordering};

use rilu_abi::Status;
use rilu_murky::{KernelAlloc, KernelMemory};

use crate::image;
use crate::kext;
use crate::symbols::{self, SymbolKind};
use crate::{HostState, with_host};

/// Phase A completed (image/symbols/registry foundations ready).
pub static PHASE_A_DONE: AtomicBool = AtomicBool::new(false);
/// Phase B callback entered (exactly-once guard).
pub static PHASE_B_STARTED: AtomicBool = AtomicBool::new(false);
/// Phase B completed (`on_user_ready` deliverable).
pub static USER_READY: AtomicBool = AtomicBool::new(false);

/// `true` once Phase A succeeded.
#[must_use]
pub fn is_phase_a_done() -> bool {
    PHASE_A_DONE.load(Ordering::Acquire)
}

/// `true` once Phase B completed.
#[must_use]
pub fn is_user_ready() -> bool {
    USER_READY.load(Ordering::Acquire)
}

/// Run Phase A against the real kernel memory.
/// # Errors
/// Essential failures (`NOT_FOUND` image/symbols, `DISABLED` via
/// `rilu.off`) propagate; the caller maps them to `KERN_FAILURE` —
/// except `DISABLED`, which loads inert by design.
pub fn phase_a(mem: KernelMemory) -> Result<(), Status> {
    rilu_murky::log_str(1, "rilu: phase A starting");
    // Boot-arg policy: `rilu.off` disables patching entirely (fail-safe
    // inert load, observability retained).
    let mut buf = [0u8; 64];
    if rilu_murky::boot_arg("rilu.off", &mut buf).is_some() {
        rilu_murky::log_str(1, "rilu: disabled by rilu.off boot arg");
        PHASE_A_DONE.store(true, Ordering::Release);
        return Err(Status::DISABLED);
    }
    let base = rilu_murky::kernel_header_addr();
    if base == 0 {
        return Err(Status::NOT_FOUND);
    }
    let img = image::parse_image(&mem, base)?;
    let slide = img.slide;
    let kinds: alloc::vec::Vec<SymbolKind> = {
        let mut v = alloc::vec::Vec::new();
        for name in img.section_names() {
            v.push(if name == b"__text" {
                SymbolKind::Function
            } else {
                SymbolKind::Data
            });
        }
        v
    };
    let table = match img.symtab {
        Some(loc) => symbols::SymbolTable::load(&mem, &img, &loc, &kinds, 1)?,
        None => {
            // Kernel without LC_SYMTAB in memory: symbol resolution is an
            // essential Phase A service — fail closed rather than guess.
            return Err(Status::NOT_FOUND);
        }
    };
    let loaded = kext::enumerate_loaded(&mem, rilu_murky::kmod_list_head_addr())
        .unwrap_or_else(|_| alloc::vec::Vec::new_in(KernelAlloc));
    with_host(|state: &mut HostState| {
        state.image = Some(img);
        state.symbols = Some(table);
        state.slide = slide;
        state.loaded_kexts = loaded;
    });
    rilu_murky::log_str(2, "rilu: phase A done (image, symbols, kexts ready)");
    PHASE_A_DONE.store(true, Ordering::Release);
    Ok(())
}

/// Phase B body (runs on the one-shot `thread_call` worker).
/// M1: marks user-ready. M3 adds device/EFI/NVRAM/FileIO delivery.
pub fn phase_b() {
    if PHASE_B_STARTED.swap(true, Ordering::AcqRel) {
        return; // exactly once
    }
    if !is_phase_a_done() {
        // Phase B without Phase A is a logic error upstream; stay inert
        // rather than deliver half-initialised services.
        rilu_murky::log_str(0, "rilu: phase B skipped (phase A incomplete)");
        return;
    }
    USER_READY.store(true, Ordering::Release);
    rilu_murky::log_str(2, "rilu: phase B done (user-ready)");
}

/// `thread_call` trampoline (safe body; called from murky's one-shot).
pub extern "C" fn phase_b_trampoline(_param: *mut c_void, _arg: *mut c_void) {
    phase_b();
}

/// Schedule Phase B once. Safe to call repeatedly; the atomic guards in
/// [`phase_b`] make delivery exactly-once regardless of scheduling races.
/// # Errors
/// `NO_MEMORY`/`UNSUPPORTED` from the `thread_call` allocation.
pub fn schedule_phase_b() -> Result<(), Status> {
    if !is_phase_a_done() {
        return Err(Status::WRONG_CONTEXT);
    }
    match rilu_murky::schedule_once(phase_b_trampoline, core::ptr::null_mut()) {
        Status::OK => Ok(()),
        other => Err(other),
    }
}
