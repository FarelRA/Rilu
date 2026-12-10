//! Safe XNU technique layer (ADR-0001): kernel image/KASLR discovery,
//! symbol resolution, the patch engine, the kext listener, and the
//! two-phase boot (ADR-0012).
//!
//! This crate is entirely safe Rust (`#![forbid(unsafe_code)]`): every
//! kernel effect goes through a `rilu-murky` primitive. M0 is the crate
//! skeleton; M1 lands `image`, `symbols`, `patch`, `kext`, and `boot`
//! behind the exit criteria in `docs/src/internals/roadmap.md`.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
