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
use rilu_pristine::journal::MemoryAccess;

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

/// Debug bisection: `rilu.phasea=N` stops Phase A after stage N
/// (1=image, 2=+symbols, 3=full; default 3). VM-only diagnostic.
#[must_use]
pub fn phasea_limit() -> u8 {
    let mut buf = [0u8; 8];
    match rilu_murky::boot_arg("rilu.phasea", &mut buf) {
        Some(n) if n >= 1 => buf
            .first()
            .copied()
            .unwrap_or(b'3')
            .checked_sub(b'0')
            .unwrap_or(3),
        _ => 3,
    }
}

/// Run Phase A against the real kernel memory.
/// # Errors
/// Essential failures (`NOT_FOUND` image/symbols, `DISABLED` via
/// `rilu.off`) propagate; the caller maps them to `KERN_FAILURE` —
/// except `DISABLED`, which loads inert by design.
#[allow(clippy::too_many_lines)] // single Phase A sequence; markers aid bring-up
#[allow(clippy::integer_division)] // debug decimal dump only
#[allow(clippy::modulo_arithmetic)]
pub fn phase_a(mem: KernelMemory) -> Result<(), Status> {
    rilu_murky::serial_write(b"RILU-PHASEA-ENTRY\n");
    rilu_murky::log_str(1, "rilu: phase A starting");
    // Boot-arg policy: `rilu.off` disables patching entirely (fail-safe
    // inert load, observability retained).
    let mut buf = [0u8; 64];
    if rilu_murky::boot_arg("rilu.off", &mut buf).is_some() {
        rilu_murky::log_str(1, "rilu: disabled by rilu.off boot arg");
        PHASE_A_DONE.store(true, Ordering::Release);
        return Err(Status::DISABLED);
    }
    rilu_murky::serial_write(b"RILU-AFTER-BOOTARG\n");
    rilu_murky::log_str(2, "rilu: phase A boot args ok");
    let mut base = rilu_murky::kernel_header_addr();
    if base == 0 {
        return Err(Status::NOT_FOUND);
    }
    rilu_murky::serial_write(b"RILU-AFTER-KHDR\n");
    // Runtime kernel base: the _mh_execute_header symbol value is not the
    // mapped runtime header in recovery/kernelcollection boots (reading it
    // faults), and the _kmod list contains only loaded kexts (Rilu first).
    // Lilu-style recovery: scan down 2MB-aligned candidates from a known
    // runtime kernel function address (IOLog via GOT, slide-applied) to the
    // Mach-O header. Kernel text is one contiguous mapping, so the scan
    // hits the header before any unmapped candidate.
    let kmod_candidate = {
        let mut out = 0u64;
        let anchor = rilu_murky::kmod_var_addr();
        if anchor != 0 {
            let mut cand = anchor & !0x1f_ffffu64;
            let mut steps = 0u32;
            while steps < 512 {
                steps = steps.saturating_add(1);
                let qword = rilu_murky::read_qword(cand);
                let magic = u32::try_from(qword & 0xffff_ffff).unwrap_or(0);
                let cpu = u32::try_from(qword >> 32).unwrap_or(0);
                if magic == 0xfeed_facf && cpu == 0x0100_0007 {
                    out = cand;
                    break;
                }
                match cand.checked_sub(0x20_0000) {
                    Some(v) => cand = v,
                    None => break,
                }
            }
        }
        out
    };
    if kmod_candidate != 0 {
        base = kmod_candidate;
        let mut hexbuf = *b"RILU-CAND=0x0000000000000000\n";
        let mut v = base;
        for i in (0..16).rev() {
            let digit = u8::try_from(v & 0xf).unwrap_or(0);
            let ch = if digit < 10 {
                b'0'.checked_add(digit).unwrap_or(b'0')
            } else {
                b'a'.checked_add(digit.wrapping_sub(10)).unwrap_or(b'a')
            };
            if let Some(idx) = 11usize.checked_add(i)
                && let Some(slot) = hexbuf.get_mut(idx)
            {
                *slot = ch;
            }
            v >>= 4;
        }
        rilu_murky::serial_write(&hexbuf);
    }
    rilu_murky::serial_write(b"RILU-KMODCAND-OK\n");
    rilu_murky::log_str(2, "rilu: phase A parsing kernel image");
    let mut img = match image::parse_image(&mem, base) {
        Ok(img) => img,
        Err(e) => {
            let digit = u8::try_from(e.raw() & 0xf).unwrap_or(0);
            let ch = if digit < 10 {
                b'0'.checked_add(digit).unwrap_or(b'0')
            } else {
                b'a'.checked_add(digit.wrapping_sub(10)).unwrap_or(b'a')
            };
            rilu_murky::serial_write(b"RILU-PARSE-ERR=");
            rilu_murky::serial_write(&[ch]);
            rilu_murky::serial_write(b"\n");
            return Err(e);
        }
    };
    rilu_murky::log_str(2, "rilu: phase A image parsed");
    rilu_murky::serial_write(b"RILU-IMAGE-OK\n");
    // Kernel collection: outer MH_FILESET header has a stripped symtab;
    // the inner kernel (at __TEXT_EXEC vmaddr) carries the real one.
    if img.symtab.is_none() || img.symtab.is_some_and(|loc| loc.nsyms == 0) {
        if let Some(inner_addr) = img.inner_kernel_addr() {
            rilu_murky::serial_write(b"RILU-KC-INNER\n");
            if let Ok(inner) = image::parse_image(&mem, inner_addr) {
                rilu_murky::serial_write(b"RILU-KC-INNER-OK\n");
                img = inner;
            }
        }
    }
    if phasea_limit() <= 1 {
        rilu_murky::log_str(2, "rilu: phase A limited (image only)");
        PHASE_A_DONE.store(true, Ordering::Release);
        return Ok(());
    }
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
    if let Some(loc) = &img.symtab {
        // Debug: dump LC_SYMTAB fields (symoff/nsyms/stroff/strsize as hex16).
        let fields: [(&[u8], u64); 4] = [
            (b"RILU-SYM-OFF=", loc.symoff),
            (b"RILU-SYM-N=", loc.nsyms),
            (b"RILU-STR-OFF=", loc.stroff),
            (b"RILU-STR-SZ=", loc.strsize),
        ];
        for (label, value) in fields {
            let mut hexbuf = *b"0000000000000000\n";
            let mut v = value;
            for i in (0..16).rev() {
                let digit = u8::try_from(v & 0xf).unwrap_or(0);
                let ch = if digit < 10 {
                    b'0'.checked_add(digit).unwrap_or(b'0')
                } else {
                    b'a'.checked_add(digit.wrapping_sub(10)).unwrap_or(b'a')
                };
                if let Some(slot) = hexbuf.get_mut(i) {
                    *slot = ch;
                }
                v >>= 4;
            }
            rilu_murky::serial_write(label);
            rilu_murky::serial_write(&hexbuf);
        }
    }
    rilu_murky::log_str(2, "rilu: phase A loading symbols");
    let table = match img.symtab {
        Some(loc) => symbols::SymbolTable::load(&mem, &img, &loc, &kinds, 1)?,
        None => {
            // Kernel without LC_SYMTAB in memory: symbol resolution is an
            // essential Phase A service — fail closed rather than guess.
            return Err(Status::NOT_FOUND);
        }
    };
    rilu_murky::log_str(2, "rilu: phase A symbols loaded");
    rilu_murky::serial_write(b"RILU-SYMBOLS-OK\n");
    // Debug: symtab shape (count + first defined names) for resolve failures.
    {
        let mut shown = 0u32;
        for entry in &table.entries {
            if shown >= 3 {
                break;
            }
            if entry.sect != 0 {
                rilu_murky::serial_write(b"RILU-SYMNAME=");
                rilu_murky::serial_write(&entry.name);
                rilu_murky::serial_write(b"\n");
                shown = shown.saturating_add(1);
            }
        }
        let mut count = [0u8; 16];
        let mut v = u64::try_from(table.entries.len()).unwrap_or(0);
        let mut pos = 16usize;
        while pos > 0 {
            pos = pos.saturating_sub(1);
            let digit = u8::try_from(v % 10).unwrap_or(0);
            if let Some(slot) = count.get_mut(pos) {
                *slot = b'0'.checked_add(digit).unwrap_or(b'0');
            }
            v /= 10;
        }
        rilu_murky::serial_write(b"RILU-SYMCOUNT=");
        rilu_murky::serial_write(&count);
        rilu_murky::serial_write(b"\n");
    }
    // Self-check: resolve a known kernel symbol and read its first byte.
    match table.resolve(&img, &["_panic", "_version", "_IOLog"]) {
        Ok(sym) => {
            let mut byte = [0u8; 1];
            match table.read(&mem, &img, &sym, 0, &mut byte) {
                Ok(()) => rilu_murky::serial_write(b"RILU-SYMBOL-OK\n"),
                Err(_) => rilu_murky::serial_write(b"RILU-SYMBOL-READFAIL\n"),
            }
        }
        Err(_) => rilu_murky::serial_write(b"RILU-SYMBOL-FAIL\n"),
    }
    if phasea_limit() <= 2 {
        rilu_murky::log_str(2, "rilu: phase A limited (no kext enumeration)");
        with_host(|state: &mut HostState| {
            state.image = Some(img);
            state.symbols = Some(table);
            state.slide = slide;
        });
        PHASE_A_DONE.store(true, Ordering::Release);
        return Ok(());
    }
    rilu_murky::log_str(2, "rilu: phase A enumerating kexts");
    let loaded = kext::enumerate_loaded(&mem, rilu_murky::kmod_list_head_addr())
        .unwrap_or_else(|_| alloc::vec::Vec::new_in(KernelAlloc));
    rilu_murky::log_str(2, "rilu: phase A kexts enumerated");
    rilu_murky::serial_write(b"RILU-ENUM-OK\n");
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
    crate::registry::deliver_user_ready();
}

/// `thread_call` trampoline (safe body; called from murky's one-shot).
pub extern "C" fn phase_b_trampoline(_param: *mut c_void, _arg: *mut c_void) {
    phase_b();
}

/// Current Darwin major version parsed from the kernel `version` string
/// (`"Darwin Kernel Version X.Y..."`), when Phase A loaded symbols.
#[must_use]
pub fn current_darwin_major() -> Option<u16> {
    let addr = with_host(|state: &mut HostState| -> Option<u64> {
        let table = state.symbols.as_ref()?;
        let img = state.image.as_ref()?;
        let entry = table
            .entries
            .iter()
            .find(|e| e.name.as_slice() == b"_version" || e.name.as_slice() == b"version")?;
        if entry.value == 0 {
            return None;
        }
        Some(img.slide_addr(entry.value))
    })?;
    let mut buf = [0u8; 256];
    KernelMemory.read_bytes(addr, &mut buf).ok()?;
    let text = core::str::from_utf8(&buf).ok()?;
    let marker = "Darwin Kernel Version ";
    let start = text.find(marker)?.checked_add(marker.len())?;
    let digits: alloc::string::String = text[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse::<u16>().ok()
}

/// Marketing version packed for a Darwin major (21→12 … 24→15, 25→26).
#[must_use]
pub fn marketing_packed(darwin_major: u16) -> u32 {
    let marketing = match darwin_major {
        21 => 12,
        22 => 13,
        23 => 14,
        24 => 15,
        25 => 26,
        other if other > 25 => u32::from(other) + 1,
        other => u32::from(other).saturating_sub(9),
    };
    marketing << 16
}

/// Active run mode from boot args (`-x` ⇒ safe mode; recovery detection
/// via ramdisk properties lands with M3 services).
#[must_use]
pub fn current_run_mode() -> u32 {
    let mut probe = [0u8; 8];
    if rilu_murky::boot_arg("-x", &mut probe).is_some() {
        rilu_abi::RUN_MODE_SAFE
    } else {
        rilu_abi::RUN_MODE_NORMAL
    }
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
