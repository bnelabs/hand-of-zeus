#!/bin/sh
set -eu

if [ "$#" -lt 4 ]; then
  echo "Usage: $0 <version> <arch: amd64|arm64> <bin_dir> <out_dir>" >&2
  exit 1
fi

VERSION="$1"
ARCH="$2"
BIN_DIR=$(CDPATH= cd -- "$3" && pwd)
mkdir -p "$4"
OUT_DIR=$(CDPATH= cd -- "$4" && pwd)
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

STAGE="$WORK/stage"
mkdir -p \
  "$STAGE/usr/local/bin" \
  "$STAGE/usr/local/share/applications" \
  "$STAGE/usr/local/share/icons/hicolor/512x512/apps" \
  "$STAGE/usr/local/share/doc/hand-of-zeus"

for bin in zeus zeus-headless zeus-stub zeus-sync; do
  cp "$BIN_DIR/$bin" "$STAGE/usr/local/bin/$bin"
  chmod 755 "$STAGE/usr/local/bin/$bin"
  strip "$STAGE/usr/local/bin/$bin" || true
done

cp "$REPO_ROOT/packaging/linux/hand-of-zeus.desktop" "$STAGE/usr/local/share/applications/hand-of-zeus.desktop"
cp "$REPO_ROOT/assets/hand-of-zeus.png" "$STAGE/usr/local/share/icons/hicolor/512x512/apps/hand-of-zeus.png"
cp "$REPO_ROOT/LICENSE" "$STAGE/usr/local/share/doc/hand-of-zeus/LICENSE"
cp "$REPO_ROOT/CREDITS.md" "$STAGE/usr/local/share/doc/hand-of-zeus/CREDITS.md"
cp "$REPO_ROOT/README.md" "$STAGE/usr/local/share/doc/hand-of-zeus/README.md"

ABI=$(uname -m)
OS_VER=$(freebsd-version | cut -d- -f1 | cut -d. -f1)
FLATSIZE=$(du -sk "$STAGE" | awk '{print $1 * 1024}')
PKG_VERSION=$(printf '%s' "$VERSION" | sed 's/-/./g')

cat > "$WORK/+MANIFEST" <<EOF
name: "hand-of-zeus"
version: "${PKG_VERSION}"
origin: "devel/hand-of-zeus"
comment: "Written in shadow; read in the light."
www: "https://github.com/bnelabs/hand-of-zeus"
maintainer: "bnelabs@users.noreply.github.com"
prefix: "/usr/local"
abi: "FreeBSD:${OS_VER}:${ARCH}"
arch: "freebsd:${OS_VER}:${ARCH}"
desc: "Reverse-engineering workstation, typed SSA decompiler, firmware and protocol analysis, and 43-tool MCP server."
licenselogic: "single"
licenses: ["LicenseRef-MITNC-1.1"]
flatsize: ${FLATSIZE}
deps: {
  gtk3: { origin: "x11-toolkits/gtk3" }
  libxkbcommon: { origin: "x11/libxkbcommon" }
  mesa-libs: { origin: "graphics/mesa-libs" }
  wayland: { origin: "graphics/wayland" }
}
EOF

cat > "$WORK/plist" <<'EOF'
bin/zeus
bin/zeus-headless
bin/zeus-stub
bin/zeus-sync
share/applications/hand-of-zeus.desktop
share/icons/hicolor/512x512/apps/hand-of-zeus.png
share/doc/hand-of-zeus/LICENSE
share/doc/hand-of-zeus/CREDITS.md
share/doc/hand-of-zeus/README.md
EOF

pkg create -m "$WORK" -r "$STAGE" -p "$WORK/plist" -o "$OUT_DIR"
# Rename pkg output deterministically
created_pkg=$(find "$OUT_DIR" -maxdepth 1 -name 'hand-of-zeus-*.pkg' | head -n 1)
if [ -n "$created_pkg" ] && [ "$created_pkg" != "$OUT_DIR/hand-of-zeus-${VERSION}-freebsd-${ARCH}.pkg" ]; then
  mv "$created_pkg" "$OUT_DIR/hand-of-zeus-${VERSION}-freebsd-${ARCH}.pkg"
fi

# Portable .tar.xz
TAR_ROOT="$WORK/portable/hand-of-zeus-${VERSION}-freebsd-${ARCH}"
mkdir -p "$TAR_ROOT/bin"
cp "$STAGE"/usr/local/bin/* "$TAR_ROOT/bin/"
cp -R "$STAGE/usr/local/share" "$TAR_ROOT/share"
cp "$REPO_ROOT/LICENSE" "$REPO_ROOT/CREDITS.md" "$REPO_ROOT/README.md" "$TAR_ROOT/"
tar -C "$WORK/portable" -cJf \
  "$OUT_DIR/hand-of-zeus-${VERSION}-freebsd-${ARCH}.tar.xz" \
  "hand-of-zeus-${VERSION}-freebsd-${ARCH}"

ls -lh "$OUT_DIR"
