# ADR-0005 — Plugins describe patches; Rilu performs them


**Status:** Accepted.

**Context.** Lilu plugins receive `KernelPatcher &` and raw addresses. That is flexible but
gives every plugin the ability to corrupt the kernel, and it makes plugins hard to review.

**Decision.** The SDK exposes declarative `PatchRequest`s (bytes, pointer-to-symbol,
jump-to-symbol, nop/fill), bounded symbol reads, and typed lifecycle callbacks. It does not
expose raw addresses, arbitrary kernel calls, or plugin-authored hot-path code in v1.

**Consequences.** Plugins are smaller and safer. Some complex plugins cannot be migrated
until typed hooks exist. The host owns validation, UUID checks, locking, and rollback.
The capability model and the patch journal become central.

**Alternatives.** Raw `KernelPatcher` in the SDK (rejected: defeats the safety goal);
`unsafe` escape hatch in plugins (rejected: “plugins pristine”); FFI to C++ (rejected: not
all Rust).

---
