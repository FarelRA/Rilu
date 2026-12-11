//! `CryptexFixup` — a Rilu plugin (author crate).
//!
//! M5 first migration: a port of acidanthera/CryptexFixup's
//! kernel-space half to the Rilu SDK. The original forces APFS's
//! `_authenticate_root_hash` to return 0 via Lilu `routeMultiple`.
//! The replacement ignores the original entirely, so the v1
//! equivalent is a declarative bytes patch at the function entry:
//! `xor eax,eax; ret` + NOP pad, with the current entry bytes read
//! first and passed as expected-bytes (host TOCTOU-checks them and
//! rendezvouses text writes). Typed hooks (ADR-0014, ABI 1.2) would
//! express this as a proper hook later.
//!
//! Documented deltas from the Lilu original:
//! - The userspace half (`_cs_validate_page` routing for `ramrod`)
//!   needs the user patcher (M3b / ABI 1.1) and is not ported.
//! - The AVX2 early-out (`cpuHasAvx2` unless `-crypt_force_avx`)
//!   has no SDK v1 equivalent (no CPU-feature API); the patch is
//!   applied unconditionally on Ventura+.
//! - Failure handling mirrors Lilu (`SYSLOG` + continue): a missing
//!   symbol or failed patch logs and returns `Ok`, leaving other
//!   patches intact. The guest harness distinguishes via the
//!   `CRYPT-PATCHED` / `CRYPT-SKIP` / `CRYPT-FAIL` markers.
//!
//! This crate is pristine safe Rust: `#![forbid(unsafe_code)]`, depends
//! only on `rilu-plugin`. Entry code lives in the generated
//! `rilu-plugin-cryptexfixup-kext` glue crate; never add it here.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use rilu_plugin::prelude::*;

/// `CryptexFixup` plugin state.
#[derive(Debug, Default)]
pub struct CryptexFixup {
    patched: bool,
}

#[rilu_plugin(
    id = "dev.rilu.plugin.cryptexfixup",
    name = "CryptexFixup",
    capabilities = "kext_patch, symbol_read",
    deps = [
        ("com.apple.filesystems.apfs", "", ""),
    ],
    min_host = "1.0.0",
    max_host = "0",
    min_macos = "13.0.0",
    max_macos = "0",
    run_modes = "normal,recovery",
    disable_args = ["-cryptoff"],
)]
impl Plugin for CryptexFixup {
    fn init(_ctx: &Context<'_>) -> Result<Self> {
        Ok(Self::default())
    }

    fn on_kext_loaded(&mut self, ctx: &mut Context<'_>, kext: &KextInfo<'_>) -> Result<()> {
        if kext.identifier() != "com.apple.filesystems.apfs" || self.patched {
            return Ok(());
        }
        let Ok(sym) = ctx.symbol_in_kext(kext.id(), &["_authenticate_root_hash"]) else {
            ctx.log_info("CRYPT-SKIP");
            return Ok(());
        };
        let mut expected = [0u8; 5];
        if ctx.read(sym, 0, &mut expected).is_err() {
            ctx.log_info("CRYPT-FAIL-READ");
            return Ok(());
        }
        // xor eax,eax; ret; nop; nop — _authenticate_root_hash := 0.
        let replacement = [0x31u8, 0xC0, 0xC3, 0x90, 0x90];
        let patched = ctx.patch(
            Patch::bytes(sym, 0, &expected, &replacement)
                .in_kext(kext.id())
                .description("cryptexfixup: _authenticate_root_hash returns 0"),
        );
        match patched {
            Ok(_) => {
                self.patched = true;
                ctx.log_info("CRYPT-PATCHED");
            }
            Err(Status::MISMATCH) => ctx.log_info("CRYPT-FAIL-MISMATCH"),
            Err(Status::UNSUPPORTED) => ctx.log_info("CRYPT-FAIL-UNSUPPORTED"),
            Err(Status::INVALID_ARGUMENT) => ctx.log_info("CRYPT-FAIL-INVALID"),
            Err(Status::NOT_FOUND) => ctx.log_info("CRYPT-FAIL-NOTFOUND"),
            Err(_) => ctx.log_info("CRYPT-FAIL-OTHER"),
        }
        Ok(())
    }

    fn on_stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        ctx.revert_all()
    }
}
