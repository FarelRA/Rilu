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

/// Example plugin state.
#[derive(Debug, Default)]
pub struct Example {
    patched: bool,
}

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
        Ok(Self::default())
    }

    fn on_patcher_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        ctx.log_info("PLUGIN-STEP-VERSION");
        let version_sym = ctx.symbol(&["_version"])?;
        ctx.log_info("PLUGIN-STEP-RESOLVED");
        let mut expected = [0u8; 1];
        ctx.read(version_sym, 0, &mut expected)?;
        ctx.log_info("PLUGIN-STEP-READ");
        let replacement = [expected.first().copied().unwrap_or(0).wrapping_add(1)];
        ctx.log_info("PLUGIN-STEP-PATCH");
        ctx.patch(
            Patch::bytes(version_sym, 0, &expected, &replacement)
                .description("example: guest patch proof on _version[0]"),
        )?;
        self.patched = true;
        ctx.log_info("PLUGIN-PATCHED");
        Ok(())
    }

    fn on_user_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        if self.patched {
            ctx.revert_all()?;
            self.patched = false;
            ctx.log_info("PLUGIN-REVERTED");
        }
        Ok(())
    }

    fn on_stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        ctx.revert_all()
    }
}
