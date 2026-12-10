#!/usr/bin/env bash
# Manual macOS VM boot test for Rilu.kext — LongQT OpenCore pipeline.
#
# Boots a Tahoe *recovery* system (real XNU kernel, no install needed)
# under QEMU/KVM using:
#   - an injected LongQT OpenCore BOOT.img (tests/vm/inject.sh output)
#   - a recovery ISO built by tests/vm/build-recovery-iso.sh
#     (macrecovery from Apple CDN + hdiutil makehybrid)
# OpenCore loads Rilu.kext from Kernel->Add during the recovery boot;
# we assert from the serial log and/or framebuffer screendump OCR that
# the kernel came up without a panic and Rilu's Phase A ran.
#
# Required env:
#   BOOT_IMG=/path/boot.img         (inject.sh output)
#   RECOVERY_ISO=/path/recovery.iso (build-recovery-iso.sh output)
# Optional env:
#   VM_MEMORY_MB=8192 VM_CPUS=4 VM_TIMEOUT=600
#   OVMF_CODE=/usr/share/OVMF/OVMF_CODE_4M.fd
#   APPLESMC_OSK=... (default: public OSX-KVM value)
#   ALLOW_TCG=1 (slow fallback), DRY_RUN=1 (print plan only), WORKDIR
set -euo pipefail

BOOT_IMG="${BOOT_IMG:-}"
RECOVERY_ISO="${RECOVERY_ISO:-}"
WORKDIR="${WORKDIR:-/tmp/rilu-vm-manual}"
MEMORY_MB="${VM_MEMORY_MB:-8192}"
CPUS="${VM_CPUS:-4}"
TIMEOUT="${VM_TIMEOUT:-600}"
APPLESMC_OSK="${APPLESMC_OSK:-ourhardworkbythesewordsguardedlytelegram}"
SERIAL_LOG="$WORKDIR/serial.log"
SCRATCH="$WORKDIR/scratch.qcow2"
OVMF_VARS="$WORKDIR/OVMF_VARS.fd"
MONSOCK="$WORKDIR/monitor.sock"
LAST_OCR="$WORKDIR/last-frame.txt"

die() { echo "manual-test: $*" >&2; exit 1; }

require_accel() {
    if [[ ! -e /dev/kvm && "${ALLOW_TCG:-}" != "1" ]]; then
        die "/dev/kvm not found (fail fast). Use a KVM-capable runner/host, or ALLOW_TCG=1 for a very slow boot."
    fi
}

find_ovmf() {
    local code="${OVMF_CODE:-}"
    if [[ -z "$code" ]]; then
        for c in /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd \
                 /usr/share/qemu/OVMF_CODE_4M.fd /usr/share/qemu/OVMF_CODE.fd; do
            [[ -f "$c" ]] && { code="$c"; break; }
        done
    fi
    if [[ -z "$code" && "${DRY_RUN:-}" == "1" ]]; then
        echo "/usr/share/OVMF/OVMF_CODE_4M.fd"
        return
    fi
    [[ -n "$code" && -f "$code" ]] || die "OVMF_CODE not found (apt install qemu-efi-x86 or set OVMF_CODE)"
    echo "$code"
}

find_ovmf_vars() {
    local code="$1"
    local vars="${code/CODE/VARS}"
    if [[ -f "$vars" ]]; then echo "$vars"; return; fi
    for v in /usr/share/OVMF/OVMF_VARS_4M.fd /usr/share/OVMF/OVMF_VARS.fd \
             /usr/share/qemu/OVMF_VARS_4M.fd /usr/share/qemu/OVMF_VARS.fd; do
        [[ -f "$v" ]] && { echo "$v"; return; }
    done
    if [[ "${DRY_RUN:-}" == "1" ]]; then echo "/usr/share/OVMF/OVMF_VARS_4M.fd"; return; fi
    die "OVMF VARS template not found next to $code (apt install qemu-efi-x86)"
}

qemu_cmdline() {
    local ovmf_code="$1"
    local accel=(-enable-kvm -cpu "Skylake-Client-v4,vendor=GenuineIntel")
    if [[ ! -e /dev/kvm ]]; then
        accel=(-accel tcg -cpu max)
    fi
    # LongQT README hardware profile: q35, Skylake-Client-v4 (never host
    # passthrough), virtio disk/net, AppleSMC device.
    printf '%s\n' \
        qemu-system-x86_64 \
        -machine q35 \
        "${accel[@]}" \
        -smp "$CPUS" \
        -m "$MEMORY_MB" \
        -drive "if=pflash,format=raw,readonly=on,file=$ovmf_code" \
        -drive "if=pflash,format=raw,file=$OVMF_VARS" \
        -drive "file=$BOOT_IMG,format=raw,if=virtio" \
        -drive "file=$SCRATCH,format=qcow2,if=virtio" \
        -cdrom "$RECOVERY_ISO" \
        -netdev user,id=net0 \
        -device virtio-net-pci,netdev=net0 \
        -device virtio-rng-pci \
        -device isa-applesmc,osk="$APPLESMC_OSK" \
        -display none \
        -serial "file:$SERIAL_LOG" \
        -monitor "unix:$MONSOCK,server,nowait" \
        -boot order=d,c
}

monitor_cmd() {
    python3 - "$MONSOCK" "$1" <<'PY'
import socket, sys, time
sock_path, cmd = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect(sock_path)
time.sleep(0.2)
s.recv(4096)
s.sendall((cmd + "\n").encode())
time.sleep(0.5)
try:
    s.recv(8192)
except socket.timeout:
    pass
s.close()
PY
}

assert_serial() {
    grep -q "rilu: loaded" "$SERIAL_LOG" 2>/dev/null && return 0
    return 1
}

assert_ocr() {
    [[ -f "$LAST_OCR" ]] && grep -qi "rilu" "$LAST_OCR"
}

poll_until_ready() {
    local deadline=$((SECONDS + TIMEOUT))
    while (( SECONDS < deadline )); do
        if assert_serial; then
            echo "PASS: serial shows 'rilu: loaded'"
            return 0
        fi
        if grep -qi "panic(" "$SERIAL_LOG" 2>/dev/null; then
            echo "FAIL: kernel panic in serial log" >&2
            return 1
        fi
        # Framebuffer screendump + OCR every ~20s as secondary evidence
        # (-v verbose boot prints IOLog to the display).
        if command -v tesseract >/dev/null && monitor_cmd "screendump $WORKDIR/frame.ppm" 2>/dev/null; then
            if tesseract "$WORKDIR/frame.ppm" "$WORKDIR/last-frame" >/dev/null 2>&1; then
                if assert_ocr; then
                    echo "PASS: framebuffer OCR shows Rilu activity"
                    return 0
                fi
            fi
        fi
        sleep 10
    done
    echo "FAIL: timeout after ${TIMEOUT}s without Rilu evidence" >&2
    echo "--- serial tail ---" >&2
    tail -n 40 "$SERIAL_LOG" 2>/dev/null >&2 || true
    echo "--- last OCR ---" >&2
    cat "$LAST_OCR" 2>/dev/null >&2 || true
    return 1
}

main() {
    [[ -n "$BOOT_IMG" && -f "$BOOT_IMG" ]] || die "BOOT_IMG unset/missing (run tests/vm/inject.sh first)"
    [[ -n "$RECOVERY_ISO" && -f "$RECOVERY_ISO" ]] || die "RECOVERY_ISO unset/missing (run tests/vm/build-recovery-iso.sh on macOS)"
    command -v qemu-system-x86_64 >/dev/null || die "qemu-system-x86_64 not found (apt install qemu-system-x86)"
    command -v qemu-img >/dev/null || die "qemu-img not found"
    require_accel

    local ovmf_code ovmf_vars
    ovmf_code="$(find_ovmf)"
    ovmf_vars="$(find_ovmf_vars "$ovmf_code")"

    mkdir -p "$WORKDIR"
    if [[ "${DRY_RUN:-}" != "1" ]]; then
        cp "$ovmf_vars" "$OVMF_VARS"
    fi
    rm -f "$SCRATCH" "$SERIAL_LOG"
    qemu-img create -f qcow2 "$SCRATCH" 32G >/dev/null

    mapfile -t CMD < <(qemu_cmdline "$ovmf_code")
    if [[ "${DRY_RUN:-}" == "1" ]]; then
        printf 'DRY-RUN plan:\n'
        printf '%q ' "${CMD[@]}"
        printf '\n'
        echo "DRY-RUN: boot=$BOOT_IMG recovery=$RECOVERY_ISO timeout=${TIMEOUT}s"
        return 0
    fi

    echo "manual-test: booting Tahoe recovery with Rilu.kext (timeout ${TIMEOUT}s)"
    timeout "$TIMEOUT" "${CMD[@]}" &
    local qemu_pid=$!
    # Poll in parallel; kill QEMU on success/failure/timeout for fast CI.
    if poll_until_ready; then
        kill "$qemu_pid" 2>/dev/null || true
        wait "$qemu_pid" 2>/dev/null || true
        echo "manual-test: PASS"
        return 0
    fi
    kill "$qemu_pid" 2>/dev/null || true
    wait "$qemu_pid" 2>/dev/null || true
    die "manual-test: FAIL (see serial-log artifact)"
}

main "$@"
