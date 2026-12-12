#!/usr/bin/env bash
# Inject Rilu.kext into a LongQT OpenCore BOOT.img (FAT ESP image).
#
# Usage: inject.sh <LongQT-OpenCore.iso> <Rilu.kext> <out BOOT.img>
#   - extracts BOOT.img from the ISO (7z)
#   - copies Rilu.kext to EFI/OC/Kexts (mtools, no mount needed)
#   - edits config.plist: disables Lilu.kext (clean single-framework
#     proof), appends Rilu.kext (x86_64, MinKernel 25.0.0), sets
#     boot-args "-v keepsyms=1 debug=0x144" for serial/verbose evidence
# Requirements: 7z, mcopy/mdir (mtools), python3 (plistlib).
set -euo pipefail

die() { echo "inject: $*" >&2; exit 1; }
ISO="${1:-}"; KEXT="${2:-}"; OUT="${3:-}"
[[ -n "$ISO" && -f "$ISO" ]] || die "usage: inject.sh <LongQT.iso> <Rilu.kext> <out BOOT.img>"
[[ -n "$KEXT" && -d "$KEXT/Contents/MacOS" ]] || die "Rilu.kext bundle incomplete: ${KEXT:-}"
[[ -n "$OUT" ]] || die "usage: inject.sh <LongQT.iso> <Rilu.kext> <out BOOT.img>"
command -v 7z >/dev/null || die "7z not found (apt install p7zip-full)"
command -v mcopy >/dev/null || die "mcopy not found (apt install mtools)"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
7z x -y -o"$TMP" "$ISO" BOOT.img >/dev/null
[[ -f "$TMP/BOOT.img" ]] || die "BOOT.img not found in $ISO"
cp "$TMP/BOOT.img" "$OUT"

# Control mode: pass the stock LongQT image through untouched.
if [[ "${SKIP_RILU:-}" == "1" ]]; then
    echo "inject: SKIP_RILU=1 control mode — stock BOOT.img untouched"
    exit 0
fi

# Grow the ESP: the stock LongQT BOOT.img is a 4.4 MiB FAT16
# superfloppy with ~214 KiB free; the host kext plus four plugin
# bundles overflow it. Recreate a 64 MiB FAT16 image and copy the
# tree over (best-effort: on any failure keep the stock image).
grown="$(mktemp)"
esp_dir="$(mktemp -d)"
if truncate -s 64M "$grown" \
    && mformat -i "$grown" :: \
    && mcopy -s -i "$OUT" ::/* "$esp_dir/" \
    && mcopy -s -i "$grown" "$esp_dir"/* ::; then
    mv "$grown" "$OUT"
    echo "inject: ESP grown to 64 MiB"
else
    echo "inject: ESP grow failed; continuing with stock image" >&2
    rm -f "$grown"
fi
rm -rf "$esp_dir"

mcopy -s -i "$OUT" "$KEXT" ::/EFI/OC/Kexts/Rilu.kext

# Extra kexts (comma-separated dirs, e.g. example plugin bundle).
IFS=',' read -ra EXTRA_ARR <<< "${EXTRA_KEXTS:-}"
for extra in "${EXTRA_ARR[@]}"; do
    [[ -n "$extra" ]] || continue
    mcopy -s -i "$OUT" "$extra" "::/EFI/OC/Kexts/$(basename "$extra")"
    echo "inject: added extra kext $extra"
done

# Isolation: STRIP_PERSONALITY=1 removes IOKitPersonalities from the
# injected copy's Info.plist (pure-kmod load path, no class lookup).
if [[ "${STRIP_PERSONALITY:-}" == "1" || "${STRIP_PERSONALITY:-}" == "true" ]]; then
    mcopy -i "$OUT" ::/EFI/OC/Kexts/Rilu.kext/Contents/Info.plist "$TMP/RiluInfo.plist"
    python3 - "$TMP/RiluInfo.plist" <<'PYEOF'
import plistlib, sys
path = sys.argv[1]
with open(path, "rb") as f:
    cfg = plistlib.load(f)
cfg.pop("IOKitPersonalities", None)
with open(path, "wb") as f:
    plistlib.dump(cfg, f)
PYEOF
    mcopy -o -i "$OUT" "$TMP/RiluInfo.plist" ::/EFI/OC/Kexts/Rilu.kext/Contents/Info.plist
    echo "inject: stripped IOKitPersonalities (isolation mode)"
fi

mcopy -i "$OUT" ::/EFI/OC/config.plist "$TMP/config.plist"
python3 - "$TMP/config.plist" <<'PY'
import plistlib, sys
path = sys.argv[1]
with open(path, "rb") as f:
    cfg = plistlib.load(f)
add = cfg.setdefault("Kernel", {}).setdefault("Add", [])
import os
mode = os.environ.get("RILU_MODE", "inject")
for e in add:
    if e.get("BundlePath") == "Lilu.kext" and mode != "keep-lilu":
        e["Enabled"] = False
if mode != "config-only" and not any(e.get("BundlePath") == "Rilu.kext" for e in add):
    enabled = mode != "disabled"
    add.append({
        "Arch": "x86_64",
        "BundlePath": "Rilu.kext",
        "Comment": "Rilu manual VM test",
        "Enabled": enabled,
        "ExecutablePath": "Contents/MacOS/Rilu",
        "MaxKernel": "",
        "MinKernel": os.environ.get("RILU_MIN_KERNEL", "25.0.0"),
        "PlistPath": "Contents/Info.plist",
    })
import os as _os
for _extra in [x for x in _os.environ.get("EXTRA_KEXTS", "").split(",") if x.strip()]:
    _bundle = _os.path.basename(_extra.rstrip("/"))
    # Executable name from the bundle itself, not the directory name:
    # artifact downloads strip the .kext dir, so basename can be the
    # artifact root ("cryptex") while the binary is "CryptexFixup".
    _macos = _os.path.join(_extra, "Contents", "MacOS")
    _exe = _bundle.removesuffix(".kext")
    try:
        _files = sorted(
            n for n in _os.listdir(_macos)
            if _os.path.isfile(_os.path.join(_macos, n))
        )
        if _files:
            _exe = _files[0]
    except OSError:
        pass
    if not any(e.get("BundlePath") == _bundle for e in add):
        add.append({
            "Arch": "x86_64",
            "BundlePath": _bundle,
            "Comment": "Rilu VM test extra",
            "Enabled": True,
            "ExecutablePath": f"Contents/MacOS/{_exe}",
            "MaxKernel": "",
            "MinKernel": os.environ.get("RILU_MIN_KERNEL", "25.0.0"),
            "PlistPath": "Contents/Info.plist",
        })
# Write boot-args into whichever GUID dict already carries it in the
# stock config (LongQT/OpenCore uses ...FE41995C9F82; the textbook
# Apple GUID ...0A28C84DAF11 dict is ignored by this OpenCore build —
# guest evidence: extra tokens never reached XNU boot-args).
nv_add = cfg.setdefault("NVRAM", {}).setdefault("Add", {})
boot_guid = next(
    (g for g, d in nv_add.items() if isinstance(d, dict) and "boot-args" in d),
    "7C436110-AB2A-4BBB-A880-0A28C84DAF11",
)
nv = nv_add.setdefault(boot_guid, {})
extra = os.environ.get("RILU_BOOTARGS_EXTRA", "").strip()
nv["boot-args"] = "-v keepsyms=1 debug=0x144" + (f" {extra}" if extra else "")
# Serial console: kernel IOLog/printf to COM1 like efiboot already does.
cfg.setdefault("Misc", {}).setdefault("Serial", {})["Init"] = True
with open(path, "wb") as f:
    plistlib.dump(cfg, f)
PY
mcopy -o -i "$OUT" "$TMP/config.plist" ::/EFI/OC/config.plist

echo "inject: wrote $OUT"
mdir -i "$OUT" ::/EFI/OC/Kexts/Rilu.kext/Contents/MacOS
