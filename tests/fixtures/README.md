# tests/fixtures/

Committed test inputs. Every file/dir here needs provenance: source, SHA-256, regeneration command.

| Path | Contents | Status |
|---|---|---|
| `undefined.host.allow` | host-kext import allowlist (spike baseline) | present |
| `undefined.plugin.allow` | plugin import allowlist (SDK-only baseline) | present, calibrated at M2 |
| `abi.json` | committed ABI layout snapshot | present (M0, `rilu-host abi snapshot`) |
| `golden/` | Lilu 1.7.2 slice (must pass) + LLD preview (must fail) | populated at M0 with SHA-256 provenance |
| `corpus/` | small curated fuzz corpus | grown with fuzzing (M4) |

See `docs/src/guide/testing-and-ci.md` §7.
