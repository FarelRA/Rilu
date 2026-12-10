# targets/

`x86_64-apple-kext.json` — custom Rust target (kernel code model, no red zone, frame pointers, SSE2 baseline, `max-atomic-width = 64`, `panic = abort`). Consumed via `RUST_TARGET_PATH` set by `cargo xtask` only — never globally in `.cargo/config.toml`.
