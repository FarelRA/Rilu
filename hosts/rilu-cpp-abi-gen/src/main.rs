//! Host-only generator for the IOKit C++ ABI manifest (ADR-0011, M3).
//!
//! The kext contains no C/C++ source: `rilu-murky::cpp` calls IOKit through
//! a generated manifest of Itanium-ABI mangled names and vtable slots
//! produced by this tool (libclang scan of MacKernelSDK headers, diffed in
//! CI). M0 is the skeleton; the generator lands with experiment E6 (vtable
//! stability across macOS 12–26).

// Host tool.
#![allow(clippy::print_stdout)]
#![allow(clippy::pedantic)]
#![allow(clippy::print_stderr)]

fn main() {
    eprintln!(
        "rilu-cpp-abi-gen: not implemented yet (M3, experiment E6); \
         the manifest is generated from curated IOKit classes"
    );
    std::process::exit(2);
}
