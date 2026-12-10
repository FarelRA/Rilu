# ADR-0012 — Two-phase boot, fail closed, refuse unload with live patches


**Status:** Accepted — pending experiment E4 (one-shot `thread_call` Phase B timing).

**Context.** Kext start runs before console/devices are ready; patching too early can
deadlock, too late can miss a kext. Unloading a patcher with live hooks is worse than
keeping it loaded.

**Decision.** Phase A in `kmod_start`: logging, boot args, allocator, kernel image,
symbols, patch engine, kext listener, plugin registry. Phase B (one-shot `thread_call`,
guarded by `PHASE_A_DONE`/`PHASE_B_STARTED` atomics — **no console hook in v1**):
device/EFI/NVRAM/FileIO. User patching is reserved for ABI 1.1 (Lilu disables it on
Big Sur+). Essential Phase A failures return `KERN_FAILURE`; Phase B failures disable
capabilities and quarantine affected plugins. `kmod_stop` refuses unload while
patches/plugins are live. Late-registered plugins still receive `on_user_ready` exactly
once.

**Consequences.** Deterministic boot ordering and a safer failure mode. Some plugins need a
deferred `on_user_ready` callback. The `thread_call` timing must be tested on every macOS
version (E4).

**Alternatives.** Do everything in `kmod_start` (rejected: races/deadlocks); do everything
lazily on first use (rejected: too late for kext patches); allow unload (rejected: dangling
hooks).

---
