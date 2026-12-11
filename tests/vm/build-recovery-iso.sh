#!/usr/bin/env bash
# Build a macOS Tahoe recovery ISO from Apple's servers (macOS host).
#
# Replicates the proven LongQT-sea/macos-iso-builder recovery flow:
#   macrecovery.py (pinned OpenCorePkg 1.0.8) -> BaseSystem.dmg
#   -> hdiutil makehybrid ISO.
# Runs on the macos-26-intel CI runner (needs hdiutil) or any Intel Mac.
# Output: $OUT (default ./Tahoe_Recovery.iso) + .sha256 sidecar.
#
# Env: OUT, BOARD_ID (default Mac-CFF7D910A743CAAF = MacPro7,1 class,
# the reference board LongQT uses for Tahoe), OS_VERSION (macrecovery
# -os argument, default "latest"), WORKDIR.
set -euo pipefail

BOARD_ID="${BOARD_ID:-Mac-CFF7D910A743CAAF}"
OS_VERSION="${OS_VERSION:-latest}"
OUT="${OUT:-./Tahoe_Recovery.iso}"
WORKDIR="${WORKDIR:-$(mktemp -d)}"
OCPKG_REF="${OCPKG_REF:-1.0.8}"

[[ "$(uname -s)" == "Darwin" ]] || { echo "build-recovery-iso: macOS host required (hdiutil)" >&2; exit 1; }
command -v hdiutil >/dev/null || { echo "build-recovery-iso: hdiutil not found" >&2; exit 1; }

if [[ -f "$OUT" && "${FORCE:-}" != "1" ]]; then
    echo "build-recovery-iso: cache hit $OUT (FORCE=1 to rebuild)"
    shasum -a 256 "$OUT"
    exit 0
fi

mkdir -p "$WORKDIR"
cd "$WORKDIR"
if [[ ! -f macrecovery.py ]]; then
    curl -fL --retry 3 -o macrecovery.py \
        "https://raw.githubusercontent.com/acidanthera/OpenCorePkg/${OCPKG_REF}/Utilities/macrecovery/macrecovery.py"
    curl -fL --retry 3 -o boards.json \
        "https://raw.githubusercontent.com/acidanthera/OpenCorePkg/${OCPKG_REF}/Utilities/macrecovery/boards.json"
fi

echo "build-recovery-iso: downloading recovery (OS $OS_VERSION) for board $BOARD_ID (Apple CDN)..."
# `script` allocates a tty some macrecovery versions probe for; harmless here.
script -q /dev/null python3 macrecovery.py \
    -b "$BOARD_ID" -m 00000000000000000 -os "$OS_VERSION" download

DMG="com.apple.recovery.boot/BaseSystem.dmg"
[[ -f "$DMG" ]] || { echo "build-recovery-iso: $DMG missing after download" >&2; exit 1; }

# LongQT builder also runs this under sudo (makehybrid needs it on CI runners).
sudo hdiutil makehybrid -hfs -udf -default-volume-name "Tahoe_Recovery" -o "$OUT" "$DMG"
shasum -a 256 "$OUT" | tee "$OUT.sha256"
ls -lh "$OUT"
