#!/bin/sh
set -eu

app_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
target="$app_dir/target"
bundle_name='Hand of Zeus (HoZ).app'
bundle="$target/$bundle_name"

cd "$app_dir"
profile=${ZEUS_PROFILE:-release}
if [ "$profile" = "debug" ]; then
    cargo build -p zeus --bin zeus --bin zeus-headless --target-dir "$target" >&2
    binary="$target/debug/zeus"
else
    cargo build --release -p zeus --bin zeus --bin zeus-headless --target-dir "$target" >&2
    binary="$target/release/zeus"
fi
staging=$(mktemp -d "$target/hoz-bundle.XXXXXX")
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
cp "$binary" "$contents/MacOS/zeus"
cp "$(dirname "$binary")/zeus-headless" "$contents/MacOS/zeus-headless"
cp CREDITS.md "$contents/Resources/Credits.txt"
staged_bundle=$(dirname "$contents")
codesign --force --sign - "$contents/MacOS/zeus-headless" >&2
codesign --force --sign - "$staged_bundle" >&2

if [ -e "$bundle" ]; then
    mv "$bundle" "$staging/previous.app"
fi
if ! mv "$staged_bundle" "$bundle"; then
    if [ -e "$staging/previous.app" ]; then
        mv "$staging/previous.app" "$bundle"
    fi
    exit 1
fi
printf '%s\n' "$bundle"
