# ADR-0001 — Three layers: pristine, murky, hack


**Status:** Accepted.

**Context.** Lilu mixes policy, kernel technique, and raw pointers in one C++ codebase.
A Rust rewrite can do better by separating what must be unsafe from what is merely
kernel-specific.

**Decision.** Use three layers with a strict dependency direction:

- `rilu-pristine`: pure, deterministic, safe, host-testable.
- `rilu-murky`: the only crate with `unsafe`; wraps XNU/CPU/EFI/C++ in safe APIs.
- `rilu-hack`: safe Rust that uses `murky` to implement XNU-specific technique.

`rilu` is thin entry glue; `rilu-abi` is the shared C-layout leaf.

**Consequences.** The unsafe surface is small and reviewable. `hack` can be semantically
dangerous but cannot break Rust's memory model. The split adds traits/mocks and some
indirection at layer boundaries. It also makes host testing possible for most logic.

**Alternatives.** One crate with `unsafe` everywhere (rejected: unauditable); a C++ core
with Rust plugins (rejected: violates “all Rust”); `#![forbid(unsafe_code)]` everywhere
(impossible: FFI/asm/allocator).

---
