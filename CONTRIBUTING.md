# Contributing to Rilu

Rilu is a kernel framework. A change that looks small can panic a machine. Read this before
opening a PR.

## Before you start

- Read `docs/src/internals/roadmap.md` and the relevant deep dive in `docs/`.
- For a kernel/ABI change, open an issue or draft PR first. The design is reviewed before
  code.
- For a plugin, use `cargo xtask new-plugin` and the plugin handbook. Plugins do not belong
  in the Rilu repository unless they are the reference example.

## Development setup

Host checks (Linux or macOS):

```bash
cargo +1.100.1 fmt --all --check
cargo +1.100.1 clippy --workspace --all-targets --all-features -- -D warnings
cargo +1.100.1 nextest run --workspace --exclude rilu --exclude 'rilu-plugin-*'
cargo +1.100.1 test --workspace --doc
cargo +1.100.1 deny check
```

Kext build (macOS `macos-26-intel`) — the nightly is always explicit, never floating:

```bash
export RUST_TARGET_PATH="$PWD/targets"
export RUSTFLAGS="-Zunstable-options -Zstack-protector=strong"
cargo +nightly-2026-12-06 build -p rilu --target x86_64-apple-kext --release \
  -Z build-std=core,alloc,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem
cargo xtask build-kext --release   # ld64 -kext link + plist + audit (macOS only)
cargo xtask audit-kext --release
```

The Linux dev loop builds the staticlib and runs the host oracles. It cannot link a
releasable kext: XNU `kxld` requires Apple `ld64` external relocations. See
`docs/src/guide/testing-and-ci.md`.

## Rules

1. **No `unsafe` outside `rilu-murky`, `rilu-plugin-sys`, and the generated glue crates
   (`rilu`, per-plugin `-kext`).** CI checks this. If you think you need it, explain why in
   the PR; the answer is usually a safe wrapper in `murky`. Author plugin crates stay
   `#![forbid(unsafe_code)]` — the two-crate split is the mechanism, not a suggestion.
2. **No infallible allocation in kernel paths.** Use `FallibleVec`/`try_reserve`.
3. **No panics in kernel paths.** Return `Result`/`Status`. `unwrap`, `expect`, `panic`,
   indexing, and `as` casts are denied by Clippy in kernel crates.
4. **No ABI change without a version bump.** Update `abi.json`, `docs/src/reference/abi.md`, the C
   oracle, and the compatibility test.
5. **Every `unsafe` block has a `// SAFETY:` comment** naming the invariant and the test.
6. **Every patch has an expected-bytes check and a rollback path.**
7. **No third-party runtime dependencies in the kext.** Propose one in an ADR first.
8. **No secrets in CI.** Signing credentials live in a protected environment; PRs never
   receive them.

## Commit style

Conventional Commits:

```
feat(patcher): add pointer patch rollback
fix(kext): reject a kext UUID mismatch
docs(abi): document ProcessEventV1
chore(ci): pin zizmor
```

Keep commits focused. A kernel change and its tests belong in the same commit. A version
bump and its changelog belong together.

## PR checklist

- [ ] The change is described, with the macOS/kext versions it affects.
- [ ] Tests: unit/property/fuzz/differential as appropriate.
- [ ] ABI impact: none, or version + snapshot + docs + C oracle.
- [ ] Safety: every new `unsafe` block documented; no new infallible allocation.
- [ ] Rollback: patches can be reverted; unload policy respected.
- [ ] Logs: stable tag, no address leak in release.
- [ ] Docs: README/book/changelog updated.
- [ ] CI green (host + macOS kext audit).
- [ ] For a kernel-facing change, a VM test plan or result.

## Review

`CODEOWNERS` (repo root) requires:

- a kernel reviewer for `crates/rilu-murky`, `crates/rilu-hack`, `crates/rilu`;
- an ABI reviewer for `crates/rilu-abi`, `crates/rilu-plugin*`, `docs/src/reference/abi.md`;
- a release reviewer for `.github/`, `hosts/xtask`, signing.

Until the GitHub org assigns real handles, `CODEOWNERS` lists `@rilu/kernel`,
`@rilu/abi`, and `@rilu/release` team placeholders — replace them with real teams before
the first public release; merges must not be rubber-stamped by the author for
kernel/ABI paths.

Do not merge your own kernel/ABI change. Use the merge queue.

## License

By contributing, you agree to license your contribution under MIT OR Apache-2.0 and to the
Developer Certificate of Origin (sign off your commits with `git commit -s`).
