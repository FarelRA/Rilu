//! Exactly-once phase gate (used for Phase B delivery discipline).
//!
//! Over `core` atomics normally; over `loom` atomics under
//! `--features loom` so `cargo test --features loom` model-checks the
//! claim protocol (exactly one winner under arbitrary interleavings).

#[cfg(not(feature = "loom"))]
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "loom")]
use loom::sync::atomic::{AtomicBool, Ordering};

/// One-shot claim gate.
#[derive(Debug)]
pub struct PhaseGate {
    claimed: AtomicBool,
}

impl PhaseGate {
    /// Construct a fresh gate. Const under core atomics; loom's atomic
    /// constructor is not const, so the loom build is a plain fn.
    #[must_use]
    #[cfg(not(feature = "loom"))]
    pub const fn new() -> Self {
        Self {
            claimed: AtomicBool::new(false),
        }
    }

    /// Construct a fresh gate (loom build).
    #[must_use]
    #[cfg(feature = "loom")]
    pub fn new() -> Self {
        Self {
            claimed: AtomicBool::new(false),
        }
    }

    /// Claim the gate; `true` exactly once across all callers/threads.
    #[must_use]
    pub fn claim(&self) -> bool {
        !self.claimed.swap(true, Ordering::AcqRel)
    }

    /// Whether the gate has been claimed.
    #[must_use]
    pub fn is_claimed(&self) -> bool {
        self.claimed.load(Ordering::Acquire)
    }
}

impl Default for PhaseGate {
    fn default() -> Self {
        Self::new()
    }
}
