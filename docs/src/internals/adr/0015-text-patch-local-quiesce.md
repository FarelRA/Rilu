# ADR-0015 — Text patches use local quiesce, not `mp_cpus_call` rendezvous

**Status:** Accepted (guest-proven deviation from the original plan).

## Context

The original plan specified `mp_cpus_call` rendezvous for text
patches: stop every AP, verify expected bytes, write, resume — so no
CPU can execute torn instruction bytes mid-patch. The pristine
journal keeps a `TextRendezvous` trait shaped for that design.

## Decision

Text patches quiesce only the writing CPU: interrupts off (`cli`),
CR0.WP cleared for the write (`KernelMemory`), expected bytes
re-checked (TOCTOU) under the quiesce, restore on release. This is
Lilu's `MachInfo::setKernelWriting` pattern verbatim — Lilu never
rendezvouses text writes across CPUs.

## Evidence

- The `mp_cpus_call` rendezvous design **hung the guest at plugin
  registration time** (guest-proven during the M1/M2 series): the
  rendezvous waits for APs that may need the HOST lock to deliver
  callbacks, deadlocking when registration/staging held it. The
  split-commit journal (stage under lock, write outside it) plus
  local quiesce resolved the hang.
- The local-quiesce path is guest-proven across every migration
  (CryptexFixup APFS patch, example `_version` patch/revert, hook
  entry jumps) on macOS 12–15 and 26 matrix legs.

## Consequences / residual risk

- Another CPU could in principle execute the target's first bytes
  while they are torn mid-write. This matches Lilu's accepted
  semantics; in practice patches land before the target first runs
  (Phase A / `on_kext_loaded` before meaningful traffic), and the
  journal's expected-bytes check still catches pre-write drift.
- Revisit only with contrary evidence: a guest-visible torn-execution
  failure, or a rendezvous design that cannot deadlock against the
  HOST lock (e.g. rendezvous entirely outside callback delivery).

## Alternatives

- Full `mp_cpus_call` rendezvous (rejected: guest-proven deadlock).
- `OSKernelResource` stop-the-world / kext unloading tricks
  (rejected: complexity, and v1 forbids `OSKernelResource=true`).
