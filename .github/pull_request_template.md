## Summary

<!-- What changes, and which macOS/kext versions it affects. -->

## Checklist

- [ ] Tests: unit / property / fuzz / differential as appropriate
- [ ] ABI impact: none, or version bump + snapshot + docs + C oracle
- [ ] Safety: every new `unsafe` block has a `// SAFETY:` comment; no new infallible allocation in kernel paths
- [ ] Rollback: patches revert; unload policy respected
- [ ] Logs: stable tag, no addresses in release logs
- [ ] Docs/changelog updated
- [ ] CI green (host + macOS kext audit); VM test plan/result for kernel-facing changes
