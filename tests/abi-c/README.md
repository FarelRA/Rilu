# tests/abi-c/

Independent C layout oracle for the normative ABI in
`docs/src/reference/abi.md` (ADR-0002, ADR-0010). `layout.c` is host-only:
it is compiled with the host C compiler and never linked into a kext.

Regeneration/comparison: `cargo xtask abi-check` compiles this file and
diffs its output against `rilu-host abi print` (Rust `core::mem` sizes and
offsets). A difference is a release blocker until the ABI version, the
snapshot (`tests/fixtures/abi.json`), the docs, and this oracle are updated
together.
