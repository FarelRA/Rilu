# xtask

Build/release entry point (`cargo xtask <verb>`): target env, kext build/link, plist generation, audit, packaging.

- **Layer:** host tool
- **Publish:** no (`publish = false`); must never be a dependency of any crate under `crates/`.
- **Status:** skeleton — `Cargo.toml` manifest lands at M0.

See `docs/src/internals/roadmap.md` for placement and milestones.
