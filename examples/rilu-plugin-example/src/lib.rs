//! Reference Rilu plugin (author crate).
//!
//! Pristine safe Rust: `#![forbid(unsafe_code)]`, depends only on
//! `rilu-plugin`. Entry code lives in the generated
//! `rilu-plugin-example-kext` glue crate; never add it here.
//!
//! Behavior: on `on_patcher_ready`, resolve `_mh_execute_header`, read
//! its first byte (the Mach-O magic `0xcf`), then NOP the first byte of
//! `_test_target` if present — a benign, reversible demonstration. All
//! failures are `Status` errors; the host reverts and quarantines.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use rilu_plugin::prelude::*;

/// Example plugin state (stateless demo).
#[derive(Debug, Default)]
pub struct Example;

#[rilu_plugin(
    id = "dev.rilu.plugin.example",
    name = "Example",
    capabilities = "kernel_patch, symbol_read, boot_args",
    deps = [
        ("com.apple.driver.AppleIntelKBLGraphics", "20.0.0", ""),
    ],
    min_host = "1.0.0",
    max_host = "0",
    min_macos = "12.0.0",
    max_macos = "0",
    run_modes = "normal,recovery",
    disable_args = ["rilu.exampleoff"],
)]
impl Plugin for Example {
    fn init(_ctx: &Context<'_>) -> Result<Self> {
        Ok(Self)
    }

    fn on_patcher_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        // Optional probe: _mh_execute_header may be absent from the
        // stripped inner-kernel symtab; never fail the callback for it.
        if let Ok(header) = ctx.symbol(&["_mh_execute_header"]) {
            if let Ok(magic) = ctx.read_u8(header, 0) {
                let _ = magic;
                ctx.log_info("example: kernel header magic byte present");
            }
        }
        if let Ok(target) = ctx.symbol(&["_test_target"]) {
            let mut expected = [0u8; 1];
            ctx.read(target, 0, &mut expected)?;
            ctx.patch(
                Patch::nop(target, 0, &expected)
                    .description("example: nop first byte of _test_target"),
            )?;
        }
        Ok(())
    }

    fn on_stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        ctx.revert_all()
    }
}
