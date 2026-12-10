# fuzz/

Separate cargo-fuzz workspace, **excluded** from the main workspace. Targets in `fuzz_targets/` (snake_case): `abi_descriptor`, `abi_patch`, `macho_parse`, `hde64_decode`, `boot_args`, `lzvn`. See `../docs/src/guide/testing-and-ci.md` §4.
