# tests/vm/

Manual macOS VM boot test for `Rilu.kext` under QEMU/KVM — the fastest
honest kernel-behavior proof available without a self-hosted Intel Mac.

## What it proves

Boots a real macOS Intel guest from an OpenCore disk image with the
CI-built `Rilu.kext` injected into `Kernel->Add`, then asserts from the
serial console: no panic, `rilu: loaded`, Phase A outcome. With guest
SSH configured it can run further scenarios (`log show`, `kmutil`).

## Supplying the disk image (you must provide this)

Rilu cannot download a macOS image in CI (licensing + size). Provide a
qcow2 of a legally obtained OpenCore + macOS Intel disk (e.g. built
locally with OSX-KVM from your own installer media), hosted anywhere
the runner can fetch it (private storage URL), then set the repo
variable `MACOS_IMAGE_URL` (and optionally `MACOS_IMAGE_SHA256`).
The workflow caches it by URL hash, so repeat manual runs are fast:
the download is the only slow step, once.

## Running

Locally:

```bash
MACOS_DISK=/path/to/opencore-macos.qcow2 \
RILU_KEXT=/path/to/Rilu.kext \
tests/vm/manual-test.sh
DRY_RUN=1 MACOS_DISK=... RILU_KEXT=... tests/vm/manual-test.sh  # print plan only
```

In GitHub Actions: **Actions → VM manual test → Run workflow** (choose
scenario inputs). Pipeline: build on `macos-26-intel` (Apple ld64) →
download artifact → KVM check (fails fast if `/dev/kvm` absent) →
image cache/download → overlay boot → serial assertions → upload
`serial.log` artifact.

## Speed notes

- Copy-on-write overlay per run: reset is `rm overlay.qcow2` (seconds).
- KVM required (`ALLOW_TCG=1` is a slow escape hatch only).
- Boot-to-assert is dominated by OpenCore+macOS boot (~1–3 min at
  4 vCPU/8 GiB on runner-grade KVM); everything else is seconds.
- No snapshot restore needed: overlays are disposable by design.

## Env knobs

| Var | Default | Meaning |
|---|---|---|
| `MACOS_DISK` | — (required) | OpenCore+macOS qcow2 path |
| `RILU_KEXT` | — (required) | CI-built `Rilu.kext` bundle |
| `VM_MEMORY_MB` / `VM_CPUS` | `8192` / `4` | guest resources |
| `VM_TIMEOUT` | `600` | boot timeout seconds |
| `APPLESMC_OSK` | public OSX-KVM value | AppleSMC key (override with your own) |
| `ALLOW_TCG` | unset | `1` allows slow TCG when `/dev/kvm` is absent |
| `WORKDIR` | `/tmp/rilu-vm-manual` | overlay + serial log dir |
