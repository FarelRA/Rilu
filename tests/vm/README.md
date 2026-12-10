# tests/vm/

Manual macOS VM boot test for `Rilu.kext`, replicating the proven
**LongQT-sea/OpenCore-ISO + macos-iso-builder** pipeline entirely from
pinned public sources — no user-supplied disk image needed.

## Pipeline (all fetched at run time, pinned)

1. **Recovery ISO** — `build-recovery-iso.sh` (macOS host/CI):
   `macrecovery.py` from OpenCorePkg `1.0.8` downloads the Tahoe
   recovery `BaseSystem.dmg` from Apple's CDN (board `Mac-CFF7D910A743CAAF`,
   `-os latest`), then `hdiutil makehybrid` builds `Tahoe_Recovery.iso`.
   Cached weekly in CI.
2. **OpenCore bootloader** — LongQT `LongQT-OpenCore-v0.7.iso`
   (SHA-256 `287328995d4198f1b05166f087d85bf7ef66bedafe150d17ad112ac8de60051d`),
   cached by hash in CI.
3. **Injection** — `inject.sh`: extracts `BOOT.img` (FAT ESP) from the
   ISO, copies `Rilu.kext` into `EFI/OC/Kexts` with mtools (no mount),
   edits `config.plist` (disables stock `Lilu.kext` for a clean
   single-framework proof, appends Rilu with `MinKernel 25.0.0`,
   boot-args `-v keepsyms=1 debug=0x144`).
4. **Boot** — `manual-test.sh`: QEMU/KVM q35, `Skylake-Client-v4,vendor=GenuineIntel`
   (LongQT-recommended CPU, never `host` passthrough), OVMF pflash,
   BOOT.img as virtio disk, recovery ISO as CD, scratch virtio disk,
   AppleSMC device, serial-to-file + QEMU monitor socket.
5. **Assertions** — serial log for `rilu: loaded` (primary), framebuffer
   screendump + OCR every ~10 s (secondary; `-v` prints IOLog to the
   display), panic detection, timeout with serial/OCR dump. Logs are
   uploaded as CI artifacts on every manual run.

## Running

GitHub Actions: **Actions → VM manual test → Run workflow**.
Locally (needs QEMU/KVM + mtools + p7zip):

```bash
OUT=./Tahoe_Recovery.iso tests/vm/build-recovery-iso.sh   # macOS only
curl -fLO https://github.com/LongQT-sea/OpenCore-ISO/releases/download/v0.7/LongQT-OpenCore-v0.7.iso
tests/vm/inject.sh LongQT-OpenCore-v0.7.iso /path/to/Rilu.kext /tmp/BOOT.img
BOOT_IMG=/tmp/BOOT.img RECOVERY_ISO=./Tahoe_Recovery.iso tests/vm/manual-test.sh
DRY_RUN=1 BOOT_IMG=... RECOVERY_ISO=... tests/vm/manual-test.sh   # print QEMU plan only
```

## Speed

- Recovery ISO: cached weekly in CI (Apple CDN download ~1 GB once).
- LongQT ISO: 16 MB, cached by SHA-256.
- Per-run state: fresh scratch disk + OVMF vars copy (seconds).
- Boot-to-assert: Tahoe recovery under KVM, ~1–3 min typical.

## Env knobs

| Var | Default | Meaning |
|---|---|---|
| `BOOT_IMG` | required | injected OpenCore ESP image |
| `RECOVERY_ISO` | required | Tahoe recovery ISO |
| `VM_MEMORY_MB` / `VM_CPUS` | `8192` / `4` | guest resources |
| `VM_TIMEOUT` | `600` | assertion timeout (seconds) |
| `OVMF_CODE` | autodetect | OVMF firmware (apt: `qemu-efi-x86`) |
| `APPLESMC_OSK` | public OSX-KVM value | AppleSMC key (override with your own) |
| `ALLOW_TCG` | unset | `1` allows slow TCG when `/dev/kvm` absent |
| `DRY_RUN` | unset | `1` prints the QEMU plan and exits |

## Attribution

OpenCore ISO: LongQT-sea/OpenCore-ISO (v0.7, see its license/attribution).
Recovery download technique: LongQT-sea/macos-iso-builder +
acidanthera/OpenCorePkg `macrecovery.py`. Rilu scripts in this
directory are our own implementations of those proven steps.
