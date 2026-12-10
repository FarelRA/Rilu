# Rilu

**Rilu is a from-scratch, x86_64-only Rust reimplementation of the Lilu kernel-extension
framework for macOS.** It keeps the useful idea — a small, trusted kernel framework that
lets independently built plugins fix macOS drivers without shipping a fork of every driver —
and rebuilds it around three hard rules:

1. **Only Rilu is allowed to be hacky.** Kernel-image discovery, symbol solving, text
   patching, kext watching, the C++ ABI bridge, and boot timing live in Rilu.
2. **Every plugin is pristine.** A plugin is `#![forbid(unsafe_code)]`, links only the
   safe Rilu plugin SDK, describes *what* it wants, and never manipulates a raw pointer.
3. **The ABI is C, the policy is Rust.** Rust types do not cross the plugin boundary.
   Versioned, size-prefixed C tables do. Rust `Result`, `enum`, `String`, `Vec`, `Box`,
   and trait objects never do.

Rilu is split into three layers:

| Layer | Responsibility | Unsafe? |
|---|---|---|
| `rilu-hack` | XNU-specific technique and policy: kernel collections, KASLR, `OSKext`, `kmod_info`, IOKit/EFI/NVRAM/FileIO | **No** — safe Rust on audited primitives |
| `rilu-murky` | The only bridge to XNU and the CPU: FFI, allocator, locks, memory access, C++ ABI, EFI trampoline, instruction policy | **Yes, and only here** |
| `rilu-pristine` | Pure, deterministic logic: ABI validation, patch journal, HDE64, SHA-256, LZVN, policy, versions | **No, ever** |

The result is a kernel framework whose *dangerous* code is small, isolated, documented, and
fuzzed; whose *plugin* code is ordinary safe Rust; and whose *release* is built and audited
by GitHub Actions on `macos-26-intel` with Apple's own `ld64`, not a lookalike linker.

> **Status: plan.** The hard assumptions (custom target, `build-std`, allocator API,
> ABI layouts, trampoline relocation, instruction policy, `kxld` artifact shape) were
> validated by a feasibility spike during planning; the evidence is summarized in
> [ADR-0004](docs/src/internals/adr/0004-final-link-uses-apple-ld64-on-macos-only.md) and
> [ADR-0008](docs/src/internals/adr/0008-sse2-baseline-ban-sse3-avx-audit-the-final-binary.md).
> The project docs are in [`docs/`](docs/).

## Read this first

- [`docs/src/reference/abi.md`](docs/src/reference/abi.md) — the versioned C ABI and its invariants.
- [`docs/src/guide/plugin-handbook.md`](docs/src/guide/plugin-handbook.md) — how to write a pristine plugin.
- [`docs/src/guide/testing-and-ci.md`](docs/src/guide/testing-and-ci.md) — oracles, fuzzing, CI/CD, release gates.
- [`docs/src/internals/roadmap.md`](docs/src/internals/roadmap.md) — milestones, exit criteria, and risk register.

Project files: [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md),
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), [`NOTICE`](NOTICE), and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Non-negotiables

- x86_64 only (Intel Macs, through macOS 26 Tahoe, Darwin 25).
- Latest compatible Rust (stable 1.100.1 baseline, pinned nightly for `build-std`).
- Full releases built by GitHub Actions on `macos-26-intel`; local machines are for fast checks.
- No C or C++ source in Rilu. C++ kernel interfaces are called from Rust through a
  generated, audited Itanium-ABI manifest.
- No infallible allocation, no unwinding, no TLS, no `std`, no hidden `unsafe` in plugins.
- Fail closed. A missing symbol, a bad ABI, a wrong UUID, or a failed patch rollback means
  “do not continue”, not “try harder”.

## License

Rilu is licensed under either of MIT or Apache-2.0, at your option. The planned HDE64 decoder port carries its own notice; see `NOTICE` and
`THIRD_PARTY_NOTICES.md` when those components land.
