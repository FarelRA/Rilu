# workflows/

| File | Trigger | Purpose |
|---|---|---|
| `ci.yml` | PR, push to main | host checks + macOS kext build/audit |
| `nightly.yml` | cron | long fuzz, Kani, mutants, VM matrix, perf |
| `release.yml` | `v*` tags | double-build, audit, VM gate (`needs: vm`), draft release |
| `audit.yml` | daily | `cargo audit`/`deny`, `zizmor`, `actionlint` |
| `plugin-ci.yml` | reusable (`workflow_call`) | plugin template CI (see handbook §9) |

All actions pinned to full SHAs; `persist-credentials: false`. Workflow YAML lands at M0.
