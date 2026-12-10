#!/usr/bin/env bash
# Boot Tahoe recovery under QEMU/KVM with Rilu.kext injected via OpenCore
# (LongQT BOOT.img), then assert Rilu loaded without a kernel panic.
#
# Inputs (env):
#   BOOT_IMG      injected OpenCore ESP image (inject.sh output)
#   RECOVERY_ISO  Tahoe recovery ISO (build-recovery-iso.sh output)
# Outputs: serial log + final screendump/OCR under $WORKDIR.
set -euo pipefail

BOOT_IMG="${BOOT_IMG:?set BOOT_IMG (output of tests/vm/inject.sh)}"
RECOVERY_ISO="${RECOVERY_ISO:?set RECOVERY_ISO (output of tests/vm/build-recovery-iso.sh)}"
WORKDIR="${WORKDIR:-/tmp/rilu-vm}"
TIMEOUT="${VM_TIMEOUT:-300}"
MEMORY_MB="${VM_MEMORY_MB:-8192}"
CPUS="${VM_CPUS:-4}"
APPLESMC_OSK="${APPLESMC_OSK:-ourhardworkbythesewordsguardedlytelegram}"

[[ -e /dev/kvm ]] || { echo "error: /dev/kvm missing (need a KVM-capable host/runner)" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null || { echo "error: qemu-system-x86_64 not found" >&2; exit 1; }

mkdir -p "$WORKDIR"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS_SRC="${OVMF_CODE/CODE/VARS}"
[[ -f "$OVMF_CODE" && -f "$OVMF_VARS_SRC" ]] || { echo "error: OVMF firmware not found (apt install qemu-efi-x86)" >&2; exit 1; }
cp "$OVMF_VARS_SRC" "$WORKDIR/OVMF_VARS.fd"
qemu-img create -f qcow2 -q "$WORKDIR/scratch.qcow2" 32G
rm -f "$WORKDIR/serial.log" "$WORKDIR/frame.ppm"

# LongQT QEMU profile: q35, Skylake-Client-v4 (never host passthrough),
# virtio disk/net, AppleSMC, headless with serial-to-file + monitor socket.
set -- qemu-system-x86_64 \
    -machine q35 \
    -enable-kvm \
    -cpu "Skylake-Client-v4,vendor=GenuineIntel" \
    -smp "$CPUS" -m "$MEMORY_MB" \
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,file=$WORKDIR/OVMF_VARS.fd" \
    -drive "file=$BOOT_IMG,format=raw,if=virtio" \
    -drive "file=$WORKDIR/scratch.qcow2,format=qcow2,if=virtio" \
    -cdrom "$RECOVERY_ISO" \
    -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
    -device virtio-rng-pci \
    -device isa-applesmc,osk="$APPLESMC_OSK" \
    -display none \
    -no-reboot \
    -serial "file:$WORKDIR/serial.log" \
    -monitor "unix:$WORKDIR/monitor.sock,server,nowait" \
    -boot order=dc

echo "boot: $BOOT_IMG + $RECOVERY_ISO (timeout ${TIMEOUT}s)"
timeout "$TIMEOUT" "$@" &
QEMU_PID=$!

# Poll every 10s: screendump the framebuffer (verbose -v boot prints IOLog
# to display) and OCR it; also watch the serial log directly.
deadline=$((SECONDS + TIMEOUT))
result=""
while (( SECONDS < deadline )); do
    if grep -q "rilu: loaded" "$WORKDIR/serial.log" 2>/dev/null; then
        result="serial"; break
    fi
    if grep -qi "panic" "$WORKDIR/serial.log" 2>/dev/null; then
        result="panic"; break
    fi
    FRAME="$WORKDIR/frame$((SECONDS % 3)).ppm"
    if python3 - "$WORKDIR/monitor.sock" "$FRAME" <<'PY' 2>/dev/null
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect(sys.argv[1])
time.sleep(0.2); s.recv(4096)
s.sendall(f"screendump {sys.argv[2]}\n".encode())
time.sleep(0.5)
PY
    then
        if command -v tesseract >/dev/null && tesseract "$FRAME" "$WORKDIR/frame" >/dev/null 2>&1; then
            cp "$WORKDIR/frame.txt" "$WORKDIR/last-frame.txt" 2>/dev/null || true
            if grep -qi "rilu" "$WORKDIR/frame.txt" 2>/dev/null && ! grep -qi "panic" "$WORKDIR/frame.txt"; then
                result="framebuffer"; break
            fi
            if grep -qi "panic" "$WORKDIR/frame.txt" 2>/dev/null; then
                result="panic"; break
            fi
        fi
    fi
    kill -0 "$QEMU_PID" 2>/dev/null || break
    # Tight polling early (verbose IOLog scrolls past in seconds), relaxed later.
    if (( SECONDS < 90 )); then sleep 1; else sleep 5; fi
done

kill "$QEMU_PID" 2>/dev/null || true
wait "$QEMU_PID" 2>/dev/null || true

# QEMU file-chardev buffers serial output until exit: re-check markers now.
if [[ -z "$result" ]] && grep -q "RILU-PHASEA-OK" "$WORKDIR/serial.log" 2>/dev/null &&
    grep -q "PLUGIN-REVERTED" "$WORKDIR/serial.log" 2>/dev/null &&
    grep -q "PLUGIN-FILEREAD-OK" "$WORKDIR/serial.log" 2>/dev/null &&
    grep -qx "PLUGIN-FILEREAD-MISSING" "$WORKDIR/serial.log" 2>/dev/null; then
    result="serial"
elif [[ -z "$result" ]] && grep -q "RILU-START" "$WORKDIR/serial.log" 2>/dev/null; then
    result="started-only"
fi

case "$result" in
    serial) echo "PASS: serial shows RILU markers" ;;
    started-only) echo "FAIL: kmod_start ran but Phase A/plugin proof incomplete (see serial markers)" >&2; grep -a "RILU-\|PLUGIN-" "$WORKDIR/serial.log" >&2 || true; exit 1 ;;
    framebuffer) echo "PASS: Rilu activity on framebuffer (OCR)" ;;
    panic) echo "FAIL: kernel panic detected" >&2; tail -n 50 "$WORKDIR/serial.log" >&2 || true; exit 1 ;;
    *) echo "FAIL: no Rilu evidence within ${TIMEOUT}s" >&2
       echo "--- serial tail ---" >&2; tail -n 50 "$WORKDIR/serial.log" >&2 || true
       echo "--- last frame OCR ---" >&2; cat "$WORKDIR/frame.txt" 2>/dev/null >&2 || true
       exit 1 ;;
esac
