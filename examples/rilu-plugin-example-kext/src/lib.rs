//! Generated glue crate — DO NOT EDIT. Regenerate with
//! `cargo xtask new-plugin`.
//!
//! The whole file is one macro invocation: entry symbols, allocator,
//! panic handler, and callback shims all come from `rilu-plugin-sys`.

#![no_std]

rilu_plugin_sys::export_kext! {
    plugin = rilu_plugin_example::Example,
    meta = rilu_plugin_example::PLUGIN_META,
    kmod_name = "dev.rilu.plugin.example"
}
