# ADR-0003 — Pin nightly and build the standard library


**Status:** Accepted.

**Context.** The kext needs a custom JSON target, `no_std`, kernel code model, no red zone,
frame pointers, and target-specific `core`/`alloc`/`compiler_builtins`. Stable Rust cannot
consume a JSON target or `-Z build-std`; building std for the host would smuggle in
unsupported features.

**Decision.** Root `rust-toolchain.toml` pins stable `1.100.1` (host default). Every kext
command explicitly selects `nightly-2026-12-06` (rustc 1.102.0-nightly, commit
`522d96a57`, 2026-12-05) — never floating `nightly` — and uses
`-Z build-std=core,alloc,compiler_builtins -Z build-std-features=compiler-builtins-mem`.
Host crates stay at MSRV 1.100.1 with a separate stable CI job.

**Consequences.** The build is reproducible only if the nightly is available; upgrades are
deliberate. The stable job proves the host crates do not depend on nightly features.

**Alternatives.** Stable + precompiled std (rejected: wrong target features, no JSON
target); a fork of the compiler (rejected: maintenance); `cargo xbuild` (obsolete).

---
