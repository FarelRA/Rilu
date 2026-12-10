//! Fuzz target: arbitrary bytes through the HDE64 length decoder.
//! Invariant: never panics; a successful decode is 1..=15 bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(dec) = rilu_pristine::hde64::decode(data) {
        assert!((1..=15).contains(&dec.len));
    }
    let _ = rilu_pristine::hde64::covers_whole_instructions(data);
});
