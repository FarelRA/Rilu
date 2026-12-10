# rilu-murky

The only library crate allowed `unsafe`: XNU FFI, allocator, locks, memory, C++ ABI, EFI trampoline, ports/MSR. Exposes safe wrappers; makes no policy decisions.

- **Layer:** kernel (unsafe bridge)
- **Publish:** no (`publish = false`)
- **Status:** skeleton — `Cargo.toml` manifest lands at M0. Directory name always equals package name.

See `docs/src/internals/roadmap.md` for placement and milestones.
