# Third-party notices

Rilu's kernel runtime is first-party only. This file records components that are planned,
ported, or used as host-side development oracles. It is updated when a component lands.

## Lilu (reference only)

- Project: https://github.com/acidanthera/Lilu
- License: BSD 3-Clause
- Use: behavioural reference and feasibility comparison. No source code is copied into
  Rilu. A local reference clone is kept outside the repository and is not part of the build.

## HDE64 (ported at M1)

- Origin: Hacker Disassembler Engine 64, Copyright (c) 2008-2009 Vyacheslav Patkov,
  as bundled by Lilu (`hde/hde64.c`, `hde/hde64.h`, `hde/table64.h` in the Lilu tree).
- License: BSD-2-Clause (verified against `hde/LICENSE.txt` in the reference tree at
  port time; full notice reproduced in `crates/rilu-pristine/src/hde64.rs`). Table
  bytes are unchanged upstream data; the decoder logic is a line-by-line Rust port.
- Use: instruction length/boundary decoding in `rilu-pristine::hde64`. iced-x86 is
  the host-side differential oracle and is not linked into the kext.

## iced-x86 (host oracle)

- Project: https://github.com/icedland/iced
- License: MIT
- Use: host-only differential testing and instruction audit. Not a kext dependency.

## object (host tool)

- Project: https://github.com/gimli-rs/object
- License: Apache-2.0 OR MIT
- Use: host-side Mach-O parsing/audit cross-checks. Not a kext dependency.

## Apple MacKernelSDK

- Project: https://github.com/acidanthera/MacKernelSDK
- License: Apple SDK headers, used under their applicable terms.
- Use: headers for layout/oracle generation and C plugin fixtures. Not linked into the
  kext as a library.

## Rust toolchain and compiler-builtins

- Rust is dual-licensed MIT/Apache-2.0. `compiler_builtins` is built by `-Z build-std` for
  the custom target and is part of the Rust distribution.
