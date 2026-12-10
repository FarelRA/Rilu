//! Plugin entry glue (`export_kext!`, statics, callback shims, `PluginCell`).
//!
//! This crate is **not** public SDK surface. It contains the mechanical
//! unsafe the two-crate plugin model forces into the generated glue crate:
//! exported symbols (`_kmod_info`, `_RILU_PLUGIN_V1`), the panic handler,
//! the global allocator, and `Sync` wrappers (ADR-0006). Author crates stay
//! `#![forbid(unsafe_code)]` and depend only on `rilu-plugin`.
//!
//! M0 is the crate skeleton; the macro and shims land at M2 with the SDK.

#![no_std]
#![deny(missing_docs)]
