//! Reference Rilu plugin (author crate).
//!
//! Pristine safe Rust: `#![forbid(unsafe_code)]`, depends only on
//! `rilu-plugin`. Entry code lives in the generated
//! `rilu-plugin-example-kext` glue crate; never add it here.
//!
//! Behavior: on `on_patcher_ready`, resolve `_version`, flip its first
//! byte via a declarative bytes patch (`PLUGIN-PATCHED`), and revert it
//! in `on_user_ready` (`PLUGIN-REVERTED`) — a benign, reversible guest
//! proof. All failures are `Status` errors; the host reverts and
//! quarantines.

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
    capabilities = "kernel_patch, symbol_read, boot_args, file_read",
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
        let version_sym = ctx.symbol(&["_version"])?;
        let mut expected = [0u8; 1];
        ctx.read(version_sym, 0, &mut expected)?;
        let replacement = [expected.first().copied().unwrap_or(0).wrapping_add(1)];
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
        // File-backend guest proof (M3): a missing path must fail closed
        // with NOT_FOUND; an existing path must read successfully.
        let mut buf = [0u8; 64];
        match ctx.file_read("rilu-definitely-missing-9f3a", &mut buf) {
            Err(Status::NOT_FOUND) => ctx.log_info("PLUGIN-FILEREAD-MISSING"),
            Err(_) => ctx.log_info("PLUGIN-FILEREAD-MISSING-WRONGSTATUS"),
            Ok(_) => ctx.log_info("PLUGIN-FILEREAD-MISSING-UNEXPECTED-OK"),
        }
        // Positive probe: several paths that may exist on the recovery
        // rootfs. Any hit (Ok, or INVALID_ARGUMENT = file larger than the
        // 64-byte buffer) proves lookup+open+read plumbing. Per-candidate
        // markers identify which path hit in the guest.
        const CANDIDATES: [(&str, &str, &str); 8] = [
            ("dev/null", "PLUGIN-FILEREAD-C0OK", "PLUGIN-FILEREAD-C0BIG"),
            (
                "private/etc/hosts",
                "PLUGIN-FILEREAD-C1OK",
                "PLUGIN-FILEREAD-C1BIG",
            ),
            ("bin/sh", "PLUGIN-FILEREAD-C2OK", "PLUGIN-FILEREAD-C2BIG"),
            (
                "usr/bin/env",
                "PLUGIN-FILEREAD-C3OK",
                "PLUGIN-FILEREAD-C3BIG",
            ),
            (
                "private/etc/master.passwd",
                "PLUGIN-FILEREAD-C4OK",
                "PLUGIN-FILEREAD-C4BIG",
            ),
            (
                "System/Library/CoreServices/SystemVersion.plist",
                "PLUGIN-FILEREAD-C5OK",
                "PLUGIN-FILEREAD-C5BIG",
            ),
            (
                "usr/lib/libSystem.B.dylib",
                "PLUGIN-FILEREAD-C6OK",
                "PLUGIN-FILEREAD-C6BIG",
            ),
            ("bin/ls", "PLUGIN-FILEREAD-C7OK", "PLUGIN-FILEREAD-C7BIG"),
        ];
        let mut found = false;
        for (candidate, ok_marker, big_marker) in CANDIDATES {
            match ctx.file_read(candidate, &mut buf) {
                Ok(_) => {
                    ctx.log_info(ok_marker);
                    found = true;
                }
                Err(Status::INVALID_ARGUMENT) => {
                    ctx.log_info(big_marker);
                    found = true;
                }
                Err(Status::NOT_FOUND) => {}
                Err(_) => {}
            }
        }
        if found {
            ctx.log_info("PLUGIN-FILEREAD-OK");
        } else {
            ctx.log_info("PLUGIN-FILEREAD-NOTFOUND-ALL");
        }
        Ok(())
    }

    fn on_stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        ctx.revert_all()
    }
}
