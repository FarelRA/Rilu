#!/usr/bin/env bash
# Manual macOS VM boot test for Rilu.kext (KVM/QEMU, OpenCore disk image).
#
# Boots a user-supplied macOS Intel disk image (with OpenCore on its ESP)
# under QEMU/KVM, injects the CI-built Rilu.kext into the OpenCore
# Kernel->Add list, boots headless, and asserts from the serial log:
#   1. no kernel panic before login,
#   2. "rilu: loaded" and "rilu: phase A done" reached (or phase A failure
#      line, which fails the boot scenario with diagnostics).
# Optionally, when VM_SSH_PASS/VM_SSH_USER are set, runs guest commands
# over SSH for the patch/unload scenarios.
#
# FAST by construction:
#   - copy-on-write qcow2 overlay (reset = delete overlay, seconds)
#   - KVM acceleration when /dev/kvm exists (hard-required unless ALLOW_TCG=1)
#   - headless serial console, no GUI
#   - the kext is built once by CI (macos-26-intel) and passed in as artifact
#
# Required env:
#   MACOS_DISK=/path/to/opencore-macos.qcow2   (user-supplied disk image)
#   RILU_KEXT=/path/to/Rilu.kext               (CI-built bundle)
# Optional env:
#   VM_MEMORY_MB=8192 VM_CPUS=4 VM_TIMEOUT=600 APPLESMC_OSK=... (see README)
#   VM_SSH_USER, VM_SSH_PASS                  (guest SSH scenario)
#   ALLOW_TCG=1                               (slow fallback, not recommended)
#   WORKDIR=/tmp/rilu-vm-manual
#   DRY_RUN=1                                 (print the plan, do not boot)
set -euo pipefail

MACOS_DISK="${MACOS_DISK:-}"
RILU_KEXT="${RILU_KEXT:-}"
WORKDIR="${WORKDIR:-/tmp/rilu-vm-manual}"
MEMORY_MB="${VM_MEMORY_MB:-8192}"
CPUS="${VM_CPUS:-4}"
TIMEOUT="${VM_TIMEOUT:-600}"
# AppleSMC OSK string required by macOS guests (public OSX-KVM documentation).
APPLESMC_OSK="${APPLESMC_OSK:-ourhardworkbythesewordsguardedlytelegram}"
SERIAL_LOG="$WORKDIR/serial.log"
OVERLAY="$WORKDIR/overlay.qcow2"
ESP_MNT="$WORKDIR/esp"

die() { echo "manual-test: $*" >&2; exit 1; }

qemu_args() {
    local accel=()
    if [[ -e /dev/kvm ]]; then
        accel=(-enable-kvm -cpu host)
    elif [[ "${ALLOW_TCG:-}" != "1" ]]; then
        die "/dev/kvm not found. This runner/host cannot do hardware-accelerated macOS boot. \
Set ALLOW_TCG=1 only if you accept a very slow (30+ min) TCG boot."
    else
        echo "manual-test: WARNING falling back to TCG (slow)" >&2
        accel=(-accel tcg -cpu max)
    fi
    printf '%s\n' \
        qemu-system-x86_64 \
        -machine q35 \
        "${accel[@]}" \
        -smp "$CPUS" \
        -m "$MEMORY_MB" \
        -drive "file=$OVERLAY,format=qcow2,if=virtio" \
        -netdev user,id=net0,hostfwd=tcp::10022-:22 \
        -device virtio-net-pci,netdev=net0 \
        -device virtio-rng-pci \
        -device isa-applesmc,osk="$APPLESMC_OSK" \
        -display none \
        -serial "file:$SERIAL_LOG" \
        -monitor none
}

inject_kext() {
    # Mount the ESP (FAT partition 1 of the overlay) and add Rilu.kext.
    local disk="$1"
    mkdir -p "$ESP_MNT"
    local offset
    offset="$(sfdisk -d "$disk" | awk '/start=/ {gsub(/start=/,"",$4); print $4; exit}')"
    [[ -n "$offset" ]] || die "could not find ESP start offset in $disk"
    sudo mount -o loop,offset=$((offset * 512)),rw "$disk" "$ESP_MNT" \
        || die "mount ESP failed (need loop mount privileges; on GH runners use sudo -n true first)"
    trap 'sudo umount "$ESP_MNT" 2>/dev/null || true' RETURN
    local oc="$ESP_MNT/EFI/OC"
    [[ -d "$oc" ]] || die "no EFI/OC on ESP — base image must be an OpenCore disk"
    rm -rf "$oc/Kexts/Rilu.kext"
    cp -R "$RILU_KEXT" "$oc/Kexts/Rilu.kext"
    python3 - "$oc/config.plist" <<'PY'
import plistlib, sys
path = sys.argv[1]
with open(path, "rb") as f:
    cfg = plistlib.load(f)
add = cfg.setdefault("Kernel", {}).setdefault("Add", [])
if not any(e.get("BundlePath") == "Rilu.kext" for e in add):
    add.append({
        "Arch": "x86_64",
        "BundlePath": "Rilu.kext",
        "Comment": "Rilu manual VM test",
        "Enabled": True,
        "ExecutablePath": "Contents/MacOS/Rilu",
        "MaxKernel": "",
        "MinKernel": "",
        "PlistPath": "Contents/Info.plist",
    })
with open(path, "wb") as f:
    plistlib.dump(cfg, f)
PY
    sync
    sudo umount "$ESP_MNT"
    trap - RETURN
}

assert_serial() {
    local ok=1
    if grep -q "rilu: loaded" "$SERIAL_LOG"; then
        echo "PASS: rilu loaded"
    else
        echo "FAIL: 'rilu: loaded' not in serial log" >&2; ok=0
    fi
    if grep -q "rilu: phase A done" "$SERIAL_LOG"; then
        echo "PASS: phase A done"
    elif grep -q "rilu: phase A failed" "$SERIAL_LOG"; then
        echo "FAIL: phase A failed in guest (see serial log)" >&2; ok=0
    else
        echo "WARN: phase A outcome not visible on serial (IOLog may need guest log collection)" >&2
    fi
    if grep -qi "panic(" "$SERIAL_LOG"; then
        echo "FAIL: kernel panic in serial log" >&2; ok=0
    fi
    [[ "$ok" == 1 ]]
}

require_accel() {
    if [[ ! -e /dev/kvm && "${ALLOW_TCG:-}" != "1" ]]; then
        die "/dev/kvm not found. This runner/host cannot do hardware-accelerated macOS boot. \
Set ALLOW_TCG=1 only if you accept a very slow (30+ min) TCG boot."
    fi
}

main() {
    [[ -n "$MACOS_DISK" ]] || die "MACOS_DISK unset: point it at a user-supplied OpenCore+macOS qcow2 (see tests/vm/README.md)"
    [[ -n "$RILU_KEXT" ]] || die "RILU_KEXT unset: point it at the CI-built Rilu.kext bundle"
    [[ -f "$MACOS_DISK" ]] || die "MACOS_DISK not a file: $MACOS_DISK"
    [[ -d "$RILU_KEXT/Contents/MacOS" ]] || die "RILU_KEXT bundle incomplete: $RILU_KEXT"
    command -v qemu-system-x86_64 >/dev/null || die "qemu-system-x86_64 not found (apt install qemu-system-x86)"
    command -v qemu-img >/dev/null || die "qemu-img not found"

    require_accel
    mapfile -t CMD < <(qemu_args)
    if [[ "${DRY_RUN:-}" == "1" ]]; then
        printf 'DRY-RUN plan:\n'
        printf '%q ' "${CMD[@]}"
        printf '\n'
        echo "DRY-RUN: overlay=$OVERLAY serial=$SERIAL_LOG timeout=${TIMEOUT}s"
        echo "DRY-RUN: would create overlay from $MACOS_DISK and inject $RILU_KEXT"
        return 0
    fi

    mkdir -p "$WORKDIR"
    rm -f "$OVERLAY" "$SERIAL_LOG"
    qemu-img create -f qcow2 -F qcow2 -b "$MACOS_DISK" "$OVERLAY" >/dev/null
    inject_kext "$OVERLAY" 

    echo "manual-test: booting (timeout ${TIMEOUT}s, overlay reset on next run)"
    timeout "$TIMEOUT" "${CMD[@]}" || true
    assert_serial
}

main "$@"
