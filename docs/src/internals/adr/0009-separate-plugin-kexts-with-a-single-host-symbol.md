# ADR-0009 — Separate plugin kexts with a single host symbol


**Status:** Accepted.

**Context.** Lilu plugins are separate kexts that link against Lilu's C++ symbols. Rilu
needs a stable, small linkage surface.

**Decision.** Rilu exports one data symbol, `RILU_HOST_API_V1`, containing versioned
sub-tables. A plugin exports `_kmod_info` and `RILU_PLUGIN_V1`, depends on `dev.rilu.Rilu`
in `Info.plist`, and registers at `kmod_start` with a descriptor. No per-function symbols
are exported for plugins. Every plist carries `CFBundleExecutable` and an
`IOResources`/`IOBSD` personality for a minimal generated `IOService` subclass, and never
`OSKernelResource=true` (which suppresses `kmod_start` entirely).

**Consequences.** The kernel collection builder enforces load order. Adding a function is
an append-only table change, not a new symbol. Plugins can be built independently and
audited statically. A plugin cannot load without Rilu.

**Alternatives.** A single combined kext with feature-gated plugins (rejected: no
independent releases); one symbol per API function (rejected: symbol explosion, ABI
fragility); a C++ vtable (rejected: not C ABI).

---
