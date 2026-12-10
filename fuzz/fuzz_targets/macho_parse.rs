//! Fuzz target: arbitrary bytes as a Mach-O must never panic or
//! over-allocate (testing-and-ci §4). Parse errors are fine; panics are not.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(macho) = rilu_host::macho::MachO::parse(data) else {
        return;
    };
    let _ = macho.symbols();
    let _ = rilu_host::macho::audit(data, &rilu_host::macho::AuditOptions::default());
    let _ = rilu_host::instr::scan_macho(&macho);
});
