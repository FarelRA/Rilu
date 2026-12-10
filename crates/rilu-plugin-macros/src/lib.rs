//! `#[rilu_plugin]` proc-macro (M2).
//!
//! The macro expands to a safe `PluginMeta` value only — strings, versions,
//! capabilities, dependency descriptors, disable args. It never generates
//! exported symbols, a panic handler, an allocator, or callback shims;
//! those live in `rilu-plugin-sys` and the generated glue crate
//! (ADR-0006). M0 is the crate skeleton.

// Host tooling crate: proc-macro code is host-side compilation machinery,
// not kernel code, so the kernel lint set does not apply verbatim.
#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(clippy::print_stdout)]
#![allow(clippy::print_stderr)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::panic)]

/// Attribute placeholder. The real expansion lands at M2 with the SDK;
/// invoking it before then is a compile-time error by design.
#[proc_macro_attribute]
pub fn rilu_plugin(
    _attr: proc_macro::TokenStream,
    item: proc_macro::TokenStream,
) -> proc_macro::TokenStream {
    let err: proc_macro::TokenStream =
        match "compile_error!(\"#[rilu_plugin] lands at M2 with the rilu-plugin SDK\");".parse() {
            Ok(ts) => ts,
            Err(_) => proc_macro::TokenStream::new(),
        };
    let mut out = err;
    out.extend(item);
    out
}
