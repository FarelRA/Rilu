//! Host-only Rilu tools library: `macho audit`, ABI snapshot/check, and the
//! (M2) plugin simulator backing store. Never linked into a kext.
//!
//! Host tools run on the developer machine with `std`; the kernel lint set
//! does not apply (PLAN §18.1), but parsing code still returns clean errors
//! on malformed input — the `macho_parse` fuzz target owns that invariant.

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(clippy::panic)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::print_stdout)]
#![allow(clippy::print_stderr)]
#![allow(clippy::pedantic)]

/// ABI layout snapshot/print used by `cargo xtask abi-check`.
pub mod abi;
/// CFG-aware instruction audit.
pub mod instr;
/// Mach-O parser + structural kext audit.
pub mod macho;
/// Lilu → Rilu migration report.
pub mod migrate;
/// Host plugin simulator (mock memory + real journal semantics).
pub mod sim;
