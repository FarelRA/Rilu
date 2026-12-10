# rilu-cpp-abi-gen

libclang generator for the curated IOKit C++ ABI manifest (mangled names + vtable slots) consumed by `rilu-murky::cpp`. Run manually per SDK/macOS change.

- **Layer:** host tool
- **Publish:** no (`publish = false`); must never be a dependency of any crate under `crates/`.
- **Status:** skeleton — `Cargo.toml` manifest lands at M0.

See `docs/src/internals/roadmap.md` for placement and milestones.
