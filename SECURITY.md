# Security policy

Rilu runs in the macOS kernel. A bug can panic or corrupt the machine. We take reports
seriously and prefer coordinated disclosure.

## Supported versions

| Version | Supported |
|---|---|
| latest minor | yes |
| previous minor | security fixes |
| older | no |

## Reporting a vulnerability

Do **not** open a public issue. Use GitHub's private vulnerability reporting for the
repository (Security → Report a vulnerability), or email the maintainers listed in
`CODEOWNERS`. Include:

- affected Rilu version/build ID (`sysctl kern.rilu` or the release tag);
- macOS version and Darwin version;
- kext list / OpenCore configuration if relevant;
- a minimal reproduction (boot args, plugin, panic log, `IOLog` excerpt);
- impact assessment (panic, memory corruption, privilege escalation, info leak).

We aim to acknowledge within 72 hours, provide a triage within 7 days, and coordinate a
fix and disclosure date. Please do not publish details before the fix is available.

## Scope

In scope:

- Rilu's kernel code, plugin ABI/SDK, build/release pipeline, and signing.
- A defect in Rilu's host-side validation that lets a *well-behaved* plugin (using only
  the SDK) write the wrong region, skip a UUID check, or corrupt the patch journal.
  Note the boundary: capabilities are an API-surface/review tool, not a sandbox. A kext
  that ignores the SDK and forges handles or calls kernel APIs directly is trusted code
  already running in ring 0 — that is out of scope below, not a capability escape.
- A Mach-O audit bypass that lets a non-kext artifact ship.

Out of scope:

- A malicious kext that ignores the SDK and calls kernel APIs directly. Kexts are trusted
  code; code signing and review are the boundary, not Rilu.
- Bugs in Lilu, OpenCore, macOS, or third-party plugins.
- Issues that require physical access or an already-compromised kernel.

## Safe harbour

We will not pursue legal action for good-faith research that follows this policy, avoids
privacy violations and service disruption, and gives us reasonable time to fix the issue.

## Release integrity

Releases are built on GitHub Actions (release publish gated on a green VM job),
attested, checksummed, and (when credentials are available) signed. Verify the SHA-256
and the GitHub attestation before installing a release. A build ID that does not match
the release tag is not a Rilu release.
