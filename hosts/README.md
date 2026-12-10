# hosts/

Host-only tools. `publish = false`; nothing here may be a dependency of any crate under `crates/`.

| Tool | Purpose |
|---|---|
| [xtask](xtask/) | `cargo xtask <verb>` build/release entry point |
| [rilu-host](rilu-host/) | Mach-O/ABI audit, simulator, VM harness CLI |
| [rilu-build](rilu-build/) | plugin `build.rs` helpers (plist generation) |
| [rilu-cpp-abi-gen](rilu-cpp-abi-gen/) | IOKit C++ ABI manifest generator |
