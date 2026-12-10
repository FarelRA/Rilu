# ADR-0010 — Append-only ABI with a layout snapshot


**Status:** Accepted.

**Context.** Kernel plugins are built independently and may be older than the host. A
silent layout change is a kernel panic.

**Decision.** ABI 1.x is append-only. Every struct has a `size`, every sub-table has a
`size`, and `abi.json` is the committed layout snapshot. A change bumps the minor or major,
updates the snapshot/docs/C oracle, and adds compatibility tests. New major versions add a
new symbol table; old tables stay for at least two Rilu majors.

**Consequences.** ABI evolution is disciplined and slower. The snapshot can be diffed in
review. Plugins built for 1.0 keep working on 1.x.

**Alternatives.** No versioning (rejected: fragile); Rust semver only (rejected: does not
cover C layout); dynamic reflection (rejected: too complex in kernel).

---
