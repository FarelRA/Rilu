//! Fuzz target: arbitrary bytes through the LZVN decoder with a capped
//! output buffer. Invariant: never panics; success length <= capacity.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut dst = vec![0u8; 8192];
    if let Ok(n) = rilu_pristine::lzvn::decompress(data, &mut dst) {
        assert!(n <= dst.len());
    }
    let _ = rilu_pristine::sha256::digest(data);
});
