//! Fuzz target: arbitrary strings as boot args must never panic and must
//! stay bounded (testing-and-ci §4).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(args) = rilu_pristine::boot_args::parse(&text) {
        let _ = rilu_pristine::boot_args::is_disabled(&args);
        let _ = rilu_pristine::boot_args::find(&args, "rilu.nvram");
    }
    let _ = rilu_pristine::version::parse(&text);
});
