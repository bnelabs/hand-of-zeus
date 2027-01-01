#!/bin/sh
set -eu

app_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
target_root="$app_dir/target"
bundle_name='Hand of Zeus (HoZ).app'

cd "$app_dir"
export YRX_REGENERATE_MODULES_RS=false

profile=${ZEUS_PROFILE:-release}
cargo_target=${ZEUS_TARGET:-}
version=${ZEUS_VERSION:-$(python3 -c '
import re
from pathlib import Path
text = Path("Cargo.toml").read_text(encoding="utf-8")
m = re.search(r"^version\s*=\s*\"([^\"]+)\"", text, re.MULTILINE)
print(m.group(1) if m else "0.6.0-rc.1")
')}

if [ -n "$cargo_target" ]; then
    target_flag="--target $cargo_target"
    bin_base="$target_root/$cargo_target"
    case "$cargo_target" in
        aarch64-apple-darwin) arch_label="arm64" ;;
        x86_64-apple-darwin) arch_label="x86_64" ;;
        *) arch_label="$cargo_target" ;;
    esac
else
    target_flag=""
    bin_base="$target_root"
    arch_label=$(uname -m)
fi

if [ "$profile" = "debug" ]; then
    # shellcheck disable=SC2086
    cargo build $target_flag -p zeus --bin zeus --target-dir "$target_root" -j 2 >&2
    # shellcheck disable=SC2086
    cargo build $target_flag -p zeus --bin zeus-headless --bin zeus-sync --no-default-features --target-dir "$target_root" -j 2 >&2
    # shellcheck disable=SC2086
    cargo build $target_flag -p zeus-stub --bin zeus-stub --target-dir "$target_root" -j 2 >&2
    bin_dir="$bin_base/debug"
    bundle="$target_root/$bundle_name"
else
    # shellcheck disable=SC2086
    cargo build --release $target_flag -p zeus --bin zeus --target-dir "$target_root" -j 2 >&2
    # shellcheck disable=SC2086
    cargo build --release $target_flag -p zeus --bin zeus-headless --bin zeus-sync --no-default-features --target-dir "$target_root" -j 2 >&2
    # shellcheck disable=SC2086
    cargo build --release $target_flag -p zeus-stub --bin zeus-stub --target-dir "$target_root" -j 2 >&2
    bin_dir="$bin_base/release"
    if [ -n "$cargo_target" ]; then
        bundle="$target_root/$cargo_target/$bundle_name"
    else
        bundle="$target_root/$bundle_name"
    fi
fi

staging=$(mktemp -d "$target_root/hoz-bundle.XXXXXX")
trap 'rm -rf "$staging"' EXIT
icon_sizes="$staging/icons"
contents="$staging/$bundle_name/Contents"
mkdir -p "$icon_sizes" "$contents/MacOS" "$contents/Resources"

for size in 16 32 64 128 256 512 1024; do
    sips -z "$size" "$size" assets/hand-of-zeus.png \
        --out "$icon_sizes/$size.png" >/dev/null
done

python3 - "$icon_sizes" "$contents/Resources/HandOfZeus.icns" <<'PY'
import struct
import sys
from pathlib import Path

source, destination = map(Path, sys.argv[1:])
types = [(16, b"icp4"), (32, b"icp5"), (64, b"icp6"), (128, b"ic07"),
         (256, b"ic08"), (512, b"ic09"), (1024, b"ic10")]
chunks = []
for size, kind in types:
    png = (source / f"{size}.png").read_bytes()
    assert struct.unpack_from(">II", png, 16) == (size, size)
    chunks.append(struct.pack(">4sI", kind, len(png) + 8) + png)
icon = b"".join(chunks)
destination.write_bytes(struct.pack(">4sI", b"icns", len(icon) + 8) + icon)
PY

cp macos/Info.plist "$contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $version" "$contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $version" "$contents/Info.plist"

for b in zeus zeus-headless zeus-stub zeus-sync; do
    cp "$bin_dir/$b" "$contents/MacOS/$b"
done
cp CREDITS.md "$contents/Resources/Credits.txt"
cp LICENSE "$contents/Resources/LICENSE.txt"

staged_bundle=$(dirname "$contents")
for b in zeus-headless zeus-stub zeus-sync; do
    codesign --force --sign - "$contents/MacOS/$b" >&2
done
codesign --force --sign - "$staged_bundle" >&2

if [ -e "$bundle" ]; then
    mv "$bundle" "$staging/previous.app"
fi
mkdir -p "$(dirname "$bundle")"
if ! mv "$staged_bundle" "$bundle"; then
    if [ -e "$staging/previous.app" ]; then
        mv "$staging/previous.app" "$bundle"
    fi
    exit 1
fi

if [ "${ZEUS_DMG:-0}" = "1" ]; then
    out_dir="${ZEUS_OUT_DIR:-$target_root/dist}"
    mkdir -p "$out_dir"
    dmg_stage="$staging/dmg"
    mkdir -p "$dmg_stage"
    cp -R "$bundle" "$dmg_stage/$bundle_name"
    ln -s /Applications "$dmg_stage/Applications"
    cp LICENSE "$dmg_stage/LICENSE"
    cp CREDITS.md "$dmg_stage/CREDITS.md"

    dmg_path="$out_dir/Hand-of-Zeus-${version}-macos-${arch_label}.dmg"
    rm -f "$dmg_path"
    hdiutil create -volname "Hand of Zeus" -srcfolder "$dmg_stage" -ov -format UDZO "$dmg_path" >/dev/null

    tar_path="$out_dir/hand-of-zeus-${version}-macos-${arch_label}.tar.gz"
    tar -C "$bin_dir" -czf "$tar_path" zeus zeus-headless zeus-stub zeus-sync
    printf '%s\n%s\n%s\n' "$bundle" "$dmg_path" "$tar_path"
else
    printf '%s\n' "$bundle"
fi
