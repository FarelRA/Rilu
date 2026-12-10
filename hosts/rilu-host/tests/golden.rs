//! Golden-fixture hard gate (testing-and-ci §7.2): the committed real Lilu
//! `1.7.2 x86_64` slice must PASS the structural audit, and the committed `LLD`
//! preview must FAIL with filetype/external-relocation errors. There is no
//! skip path: a missing fixture is a test failure, not a skip.

// Test crate: panic/expect are the assertion mechanism here.
#![allow(clippy::panic)]
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use rilu_host::macho::{AuditOptions, audit};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/golden")
        .join(name)
}

#[test]
fn golden_lilu_passes_structural_audit() {
    let path = fixture("Lilu-1.7.2-x86_64");
    let data = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "golden fixture {} must exist (hard gate): {e}",
            path.display()
        )
    });
    let opts = AuditOptions {
        require_kmod_info: true,
        ..AuditOptions::default()
    };
    let report = audit(&data, &opts).expect("parse golden Lilu");
    assert!(
        report.is_ok(),
        "real Lilu 1.7.2 must pass the structural audit: {:#?}",
        report.errors
    );
    assert_eq!(
        report.undefined.len(),
        392,
        "Lilu 1.7.2 x86_64 slice has 392 undefined symbols (spike-calibrated)"
    );
}

#[test]
fn golden_lld_preview_fails_audit() {
    let path = fixture("lld-preview-x86_64");
    let data = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "golden fixture {} must exist (hard gate): {e}",
            path.display()
        )
    });
    let report = audit(&data, &AuditOptions::default()).expect("parse LLD preview");
    assert!(
        !report.is_ok(),
        "LLD preview must NOT pass: it emits MH_BUNDLE with no external relocations"
    );
    assert!(
        report.errors.iter().any(|e| e.contains("filetype is 0x8")),
        "expected filetype error, got {:#?}",
        report.errors
    );
    assert!(
        report.errors.iter().any(|e| e.contains("nextrel is 0")),
        "expected nextrel error, got {:#?}",
        report.errors
    );
}

#[test]
fn golden_lilu_undefined_symbols_are_stable_set() {
    // Spot-check calibration anchors instead of pinning all 392 names here;
    // the host allowlist gate runs on Rilu's own artifact in CI.
    let data = std::fs::read(fixture("Lilu-1.7.2-x86_64")).expect("read golden Lilu");
    let report = audit(&data, &AuditOptions::default()).expect("parse golden Lilu");
    let set: BTreeSet<&str> = report.undefined.iter().map(String::as_str).collect();
    for anchor in [
        "_IOLog",
        "_kern_os_malloc",
        "_kern_os_free",
        "___stack_chk_guard",
    ] {
        assert!(set.contains(anchor), "Lilu should import {anchor}");
    }
    assert!(
        !set.contains("_kern_os_calloc"),
        "real Lilu does not import _kern_os_calloc (allocator contract)"
    );
}
