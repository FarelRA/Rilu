# Rilu

This book explains the exported ABI, how to write a plugin, how the project is
tested, and the order in which it will be built.

The top-level [`README.md`](../../README.md) is the one-page pitch. The linker and
instruction-policy evidence behind this design is summarized in
[ADR-0004](internals/adr/0004-final-link-uses-apple-ld64-on-macos-only.md) and
[ADR-0008](internals/adr/0008-sse2-baseline-ban-sse3-avx-audit-the-final-binary.md).

Start with the [roadmap](internals/roadmap.md), then read the chapter that matches your task.

## Contents

- [Guide](guide/README.md)
  - [Plugin handbook](guide/plugin-handbook.md)
  - [Testing and CI](guide/testing-and-ci.md)
- [Reference](reference/README.md)
  - [ABI v1](reference/abi.md)
- [Internals](internals/README.md)
  - [Roadmap](internals/roadmap.md)
  - [Architecture decisions](internals/adr/README.md)
