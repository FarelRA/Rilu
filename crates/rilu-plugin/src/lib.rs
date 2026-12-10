//! Safe plugin SDK for Rilu (`Plugin` trait, `Context`, patch descriptors).
//!
//! Author crates depend only on this crate (and `rilu-abi` for types) and
//! stay `#![forbid(unsafe_code)]`. Entry/allocator/panic glue lives in the
//! generated `-kext` crate via `rilu-plugin-sys` — never in an author crate
//! (ADR-0006). The full SDK lands at M2; see
//! `docs/src/guide/plugin-handbook.md` for the author model.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Placeholder token type so downstream skeleton crates can reference the
/// SDK shape before M2: replaced by the real `Plugin`/`Context` surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginToken(pub u32);
