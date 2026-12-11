# CryptexFixup (Rilu port)

First M5 migration: a port of [acidanthera/CryptexFixup](https://github.com/acidanthera/CryptexFixup)
(kernel-space half) to the Rilu plugin SDK.

## What it does

When `com.apple.filesystems.apfs` loads, resolves
`_authenticate_root_hash` inside APFS and patches its entry to
`return 0` (`xor eax,eax; ret`), mirroring the Lilu original's
`routeMultiple` replacement that never calls the original.

Lilu route (for reference):

```cpp
KernelPatcher::RouteRequest request(
    "_authenticate_root_hash", patched_authenticate_root_hash, orig);
patcher.routeMultiple(index, &request, 1, address, size);
```

Rilu equivalent (author code, safe Rust only):

```rust
let sym = ctx.symbol_in_kext(kext.id(), &["_authenticate_root_hash"])?;
let mut expected = [0u8; 5];
ctx.read(sym, 0, &mut expected)?;
ctx.patch(Patch::bytes(sym, 0, &expected, &[0x31, 0xC0, 0xC3, 0x90, 0x90])
    .in_kext(kext.id())
    .description("cryptexfixup: _authenticate_root_hash returns 0"))?;
```

## Migration deltas (documented, deliberate)

- **Userspace half not ported.** The original also routes
  `_cs_validate_page` to rewrite the cryptex string in `ramrod`
  pages. That needs the user patcher (M3b / ABI 1.1+, ADR-0014
  sequencing) and stays out until then.
- **No AVX2 early-out.** Lilu skips patching on AVX2-capable CPUs
  unless `-crypt_force_avx` is present. SDK v1 has no CPU-feature
  query, so the patch applies unconditionally (Ventura+).
- **Failure handling mirrors Lilu**: log and continue
  (`CRYPT-SKIP` / `CRYPT-FAIL` markers; `CRYPT-PATCHED` on success).
- Entry patch uses expected-bytes read at runtime (no hardcoded
  pattern), so it tracks per-OS APFS builds; the host TOCTOU-checks
  and rendezvouses the text write.

## Build

```bash
cargo xtask plugin build --path examples/rilu-plugin-cryptexfixup-kext --name CryptexFixup
```

(macOS host / `macos-26-intel` CI only — Apple `ld64 -kext` link.)

## Disable

Boot-arg `-cryptoff` (same as upstream), or unload keeps the
journal-revert path (`on_stop` → `revert_all`).
