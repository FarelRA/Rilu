# ADR-0006 — One unsafe crate; plugins forbid unsafe


**Status:** Accepted.

**Context.** `unsafe` is necessary for FFI, asm, the allocator, and raw memory. Spreading
it across the codebase makes review impossible.

**Decision.** `rilu-murky` is the only *library* kernel crate allowed to use `unsafe`, with
`unsafe_op_in_unsafe_fn` and documented blocks. `pristine`, `hack`, `abi`, the SDK, and
every *author* plugin crate are `#![forbid(unsafe_code)]`. The mechanical exceptions are
the generated glue crates — `rilu` (host entry) and `rilu-plugin-sys` / per-plugin glue —
which own `#[unsafe(no_mangle)]`, `link_section`, the panic handler, the global allocator,
and `Sync` wrappers. `forbid` rejects all of those at compile time, which is why the
two-crate plugin package exists. Glue contains no logic and is reviewed as part of
`murky`'s surface.

**Consequences.** Every `unsafe` block has a reviewer and a test. Some operations need a
safe wrapper design before they can be used; that is the point. The final `rilu` crate may
need a tiny amount of glue for `kmod_info`/panic; it contains no logic and is reviewed as
part of `murky`'s surface.

**Alternatives.** Allow `unsafe` in `hack` (rejected: expands the audit surface); use a
separate `unsafe` crate per module (rejected: too many boundaries).

---
