# ADR-0011 — C++ interop through a generated ABI manifest, not a C++ shim


**Status:** Accepted — pending experiment E6 (vtable stability across 12–26).

**Context.** IOKit is a C++ API. Rust cannot call C++ virtual methods directly. A C++ shim
would violate “all native logic in Rust” and add a C++ runtime to the kext.

**Decision.** Generate a manifest of the curated IOKit classes from MacKernelSDK headers
with libclang (host tool). The manifest lists mangled names, vtable slot indices, and public
layout. `murky::cpp` calls non-virtual methods via `#[link_name]` and virtual methods via
vtable slots, all in Rust. A runtime class/version allowlist and the VM matrix catch drift.

**Consequences.** No C++ source in the kext. The manifest must be regenerated and reviewed
when the SDK or macOS changes. The approach is limited to single-inheritance classes and a
curated method set; it is not a general C++ binding.

**Alternatives.** A C++ shim (rejected: not all Rust, C++ runtime); no IOKit (rejected:
cannot implement device info); `cxx` crate (rejected: generates C++ and requires std).

---
