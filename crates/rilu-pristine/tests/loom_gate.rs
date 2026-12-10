//! Loom model check: exactly one `PhaseGate::claim` wins under racing threads.
//! Run: `cargo test -p rilu-pristine --features loom --test loom_gate`
#![cfg(feature = "loom")]
#![allow(clippy::expect_used)]

use std::sync::Arc;

use loom::sync::atomic::{AtomicUsize, Ordering};
use rilu_pristine::gate::PhaseGate;

#[test]
fn exactly_one_claim_wins() {
    loom::model(|| {
        let gate = Arc::new(PhaseGate::new());
        let wins = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();
        for _ in 0..4 {
            let gate = Arc::clone(&gate);
            let wins = Arc::clone(&wins);
            threads.push(loom::thread::spawn(move || {
                if gate.claim() {
                    wins.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        for t in threads {
            t.join().expect("join");
        }
        assert_eq!(wins.load(Ordering::SeqCst), 1);
        assert!(gate.is_claimed());
    });
}
