# Third-party notices

Rilu's kernel runtime is first-party only. This file records components that are planned,
ported, or used as host-side development oracles. It is updated when a component lands.

## Lilu (reference only)

- Project: https://github.com/acidanthera/Lilu
- License: BSD 3-Clause
- Use: behavioural reference and feasibility comparison. No source code is copied into
  Rilu. A local reference clone is kept outside the repository and is not part of the build.

## HDE64 (planned port)

- Origin: Hacker Disassembler Engine, as bundled by Lilu (`hde/hde64.c`, `hde/hde64.h`
  in the Lilu tree).
- License: to be verified before the port lands. The upstream HDE64 is distributed under a
  permissive license; the exact notice will be copied into `rilu-pristine` and this file
  when the port is written. If the license cannot be confirmed, Rilu will use a different
  audited decoder or a clean-room subset.
- Use: instruction length/boundary decoding in `rilu-pristine::x86::hde64`. iced-x86 is the
  host-side differential oracle and is not linked into the kext.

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
