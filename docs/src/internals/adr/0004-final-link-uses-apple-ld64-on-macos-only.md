# ADR-0004 — Final link uses Apple `ld64`, on macOS only


**Status:** Accepted.

**Context.** XNU `kxld` requires `MH_KEXT_BUNDLE` plus external relocations. LLD's `-kext`
is an undocumented stub that emits `MH_EXECUTE`; `-bundle` emits `MH_BUNDLE`; neither emits
the `LC_DYSYMTAB` external relocations `kxld` consumes. Real Lilu 1.7.2 proves the required
shape.

**Decision.** The release kext is linked with `xcrun ld -kext` on `macos-26-intel`. Local
Linux builds produce the staticlib and may use LLD only for a preview that the audit
rejects. The audit is the gate; a preview can never be released.

**Consequences.** The release pipeline is macOS-only. Local iteration on Linux is
build+audit, not final link. A future cctools/ld64 Linux build is allowed as a developer
convenience, but CI remains the authority.

**Alternatives.** Patch LLD output (rejected: no external relocations, fragile); build a
custom linker (rejected: huge); ship an `MH_OBJECT` and let `kmutil` link (rejected:
OpenCore injects kexts, not objects).

---
