# ADR-0007 — No infallible allocation in kernel paths


**Status:** Accepted.

**Context.** `Vec::push`, `Box::new`, and `String` can abort on OOM. In a kernel, that is a
panic. Lilu checks allocations manually; Rust can do better with the stable `Allocator` API.

**Decision.** Use `Vec::new_in(KernelAlloc)` + `try_reserve`, a `FallibleVec` wrapper, and
`Allocator::allocate`. OOM returns `Status::NO_MEMORY`. `pristine` is allocator-generic and
has no global allocator. No `Vec::new` + `push` in kernel code.

**Consequences.** Slightly more verbose code and explicit capacity planning. No OOM panic.
Host tests can inject allocation failures.

**Alternatives.** `heapless` everywhere (rejected: fixed capacities are too limiting for
kext lists); a custom global allocator that aborts (rejected: same panic); `alloc` with
`handle_alloc_error` (rejected: aborts).

---
