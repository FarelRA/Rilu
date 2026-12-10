# ADR-0002 — A versioned C ABI, not a Rust ABI


**Status:** Accepted.

**Context.** Rust has no stable ABI. `abi_stable` exists but is heavy, Rust-specific, and
still requires discipline. (A C plugin source was considered for tooling/migration and
dropped for v1; a C fixture remains as a host-side layout oracle only.)

**Decision.** The plugin boundary is a set of `#[repr(C)]`, size-prefixed tables with
transparent newtypes, optional function pointers, and raw pointers + lengths. No Rust
`enum`, `bool`, `String`, `Vec`, `Box`, `Result`, trait object, or closure crosses it.

**Consequences.** Layout is explicit and snapshot-tested. (C plugin source is not a v1
surface; the C oracle proves layout from an independent compiler.) Rust
ergonomics are recovered with a safe SDK. Every new field needs a size check and a version
rule. Some duplication between the SDK and the C header is unavoidable; the snapshot and C
oracle keep them in sync.

**Alternatives.** `abi_stable` (rejected: Rust-only, complex, still needs versioning);
`extern "Rust"` (rejected: unstable); JSON/protobuf over a call (rejected: allocation and
latency in kernel).

---
