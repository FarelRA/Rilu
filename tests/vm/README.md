# tests/vm/ — manual macOS boot test (LongQT pipeline)

Direct happy path, replicating the proven LongQT-sea setup:

1. **Recovery ISO** (`build-recovery-iso.sh`, macOS): pinned
   `macrecovery.py` (OpenCorePkg 1.0.8) downloads Tahoe recovery from
   Apple (`Mac-CFF7D910A743CAAF`, `-os latest`); `hdiutil makehybrid`
   builds the ISO.
2. **OpenCore** — LongQT `LongQT-OpenCore-v0.7.iso`, pinned by SHA-256
   (`287328995d4198f1b05166f087d85bf7ef66bedafe150d17ad112ac8de60051d`).
3. **Inject** (`inject.sh`): extract `BOOT.img`, copy `Rilu.kext` into
   `EFI/OC/Kexts` (mtools), edit `config.plist` (disable stock
   `Lilu.kext`; add Rilu `MinKernel 25.0.0`; boot-args
   `-v keepsyms=1 debug=0x144`).
4. **Boot** (`manual-test.sh`): QEMU/KVM q35 +
   `Skylake-Client-v4,vendor=GenuineIntel` (LongQT guidance), OVMF,
   BOOT.img virtio disk + recovery CD + scratch disk, AppleSMC,
   headless serial-to-file.
5. **Assert**: `rilu: loaded` in serial log or Rilu activity in the
   framebuffer screendump (OCR); panic or timeout fails with logs.

## Run

GitHub: **Actions → VM manual test → Run workflow** (builds kext +
recovery ISO on `macos-26-intel`, boots on Ubuntu/KVM, uploads logs).

Locally:

```bash
tests/vm/build-recovery-iso.sh              # macOS host, -> ./Tahoe_Recovery.iso
curl -fLO https://github.com/LongQT-sea/OpenCore-ISO/releases/download/v0.7/LongQT-OpenCore-v0.7.iso
tests/vm/inject.sh LongQT-OpenCore-v0.7.iso /path/to/Rilu.kext /tmp/BOOT.img
BOOT_IMG=/tmp/BOOT.img RECOVERY_ISO=./Tahoe_Recovery.iso tests/vm/manual-test.sh
```

Env: `VM_TIMEOUT` (600), `VM_MEMORY_MB` (8192), `VM_CPUS` (4),
`OVMF_CODE`, `APPLESMC_OSK`, `WORKDIR` (`/tmp/rilu-vm`).
Needs: KVM (`/dev/kvm`), `qemu-system-x86`, `qemu-efi-x86`, `7z`, `mtools`.

Attribution: OpenCore ISO LongQT-sea/OpenCore-ISO v0.7; recovery
technique LongQT-sea/macos-iso-builder + acidanthera/OpenCorePkg
`macrecovery.py`. Scripts here are our own implementations.
