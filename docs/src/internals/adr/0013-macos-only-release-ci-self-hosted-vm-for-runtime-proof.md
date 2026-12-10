# ADR-0013 — macOS-only release CI, self-hosted VM for runtime proof


**Status:** Accepted.

**Context.** `ld64` and `kxld` are macOS tools. GitHub-hosted runners cannot load a
third-party kext, and the release must be reproducible.

**Decision.** Structural build/link/audit runs on `macos-26-intel` in GitHub Actions.
Runtime proofs run on a self-hosted Intel Mac or QEMU/OpenCore VM with snapshots, nightly
and on release candidates. The release artifact is built twice and compared.

**Consequences.** CI cost and a hardware dependency. Runtime bugs are found before release,
not by users. Linux developers can still run the host test suite and build the staticlib.

**Alternatives.** GitHub-hosted runtime tests (rejected: SIP/AMFI/ephemeral); Linux-only
build (rejected: cannot link a kext); no VM (rejected: structural tests cannot prove kernel
behaviour).
