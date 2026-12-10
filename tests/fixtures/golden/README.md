# golden/

Calibrated Mach-O fixtures (see `../README.md`). Hard gate: no skip path in
CI (`hosts/rilu-host/tests/golden.rs` fails if a fixture is missing).

| File | Contents | SHA-256 |
|---|---|---|
| `Lilu-1.7.2-x86_64` | Real Lilu 1.7.2 x86_64 slice (must pass the structural audit; 392 undefined symbols). Source: official Lilu 1.7.2 release bundle. Lilu is BSD-3-Clause (see `THIRD_PARTY_NOTICES.md`). | `ff98508b40a1eb5fb477029db8886412520f8e39965279ea331c99e3d2e3b274` |
| `lld-preview-x86_64` | LLD `-bundle` preview of the `rilu` crate built on Linux (must FAIL: `MH_BUNDLE` filetype, `LC_DYSYMTAB.nextrel = 0`). Regenerate: `cargo xtask build-kext --preview`, then copy `dist/preview/Rilu` here. | `624eb80f65a02b581e3f317ffba56f95e29c0c2e4b612b3c9785f41ca91fc31b` |

Regeneration note: the preview hash changes with toolchain/code; update the
hash above in the same commit whenever it is regenerated.
