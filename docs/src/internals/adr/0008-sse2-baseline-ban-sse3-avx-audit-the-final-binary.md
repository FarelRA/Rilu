# ADR-0008 — SSE2 baseline, ban SSE3+/AVX, audit the final binary


**Status:** Accepted.

**Context.** x86_64 Rust requires SSE2. Lilu is built with SSE2/SSSE3 and vectorization.
AVX/AVX-512 in a kext can fault or corrupt FPU state; a dependency can smuggle them in.

**Decision.** Accept SSE2; disable SSE3/SSSE3/SSE4/AVX/AVX-512/FMA in the target; ban x87
and `syscall` in kext code; decode the final `__text` with iced-x86 and reject banned
instructions. The audit runs on every build.

**Consequences.** Some compiler optimizations are unavailable. The final binary is
compatible with all target CPUs and does not depend on XSAVE state. The audit adds a build
step and a host dependency (iced-x86), but only on the host.

**Alternatives.** Disable SSE2 (impossible: ABI); allow AVX (rejected: #UD on older CPUs,
state issues); trust the target features (rejected: dependencies/proc macros can emit
unexpected code).

---
