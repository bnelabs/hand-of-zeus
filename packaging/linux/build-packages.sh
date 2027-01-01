#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 4 ]; then
  echo "Usage: $0 <version> <arch: x86_64|aarch64> <bin_dir> <out_dir>" >&2
  exit 1
fi

VERSION="$1"
ARCH="$2"
BIN_DIR="$(cd "$3" && pwd)"
OUT_DIR="$(mkdir -p "$4" && cd "$4" && pwd)"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

case "$ARCH" in
  x86_64)
    DEB_ARCH="amd64"
    RPM_ARCH="x86_64"
    ARCH_PKG="x86_64"
    ;;
  aarch64|arm64)
    ARCH="aarch64"
    DEB_ARCH="arm64"
    RPM_ARCH="aarch64"
    ARCH_PKG="aarch64"
    ;;
  *)
    echo "Unsupported Linux arch: $ARCH" >&2
    exit 1
    ;;
esac

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

STAGE="$WORK/stage"
mkdir -p \
  "$STAGE/usr/bin" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/doc/hand-of-zeus"

STRIP_BIN="${STRIP:-strip}"
if [ "$ARCH" = "aarch64" ] && [ "$(uname -m)" != "aarch64" ] && command -v aarch64-linux-gnu-strip >/dev/null 2>&1; then
  STRIP_BIN="aarch64-linux-gnu-strip"
fi

for bin in zeus zeus-headless zeus-stub zeus-sync; do
  install -Dm755 "$BIN_DIR/$bin" "$STAGE/usr/bin/$bin"
  "$STRIP_BIN" --strip-unneeded "$STAGE/usr/bin/$bin" || true
done

install -Dm644 "$SCRIPT_DIR/hand-of-zeus.desktop" "$STAGE/usr/share/applications/hand-of-zeus.desktop"
install -Dm644 "$REPO_ROOT/LICENSE" "$STAGE/usr/share/doc/hand-of-zeus/LICENSE"
install -Dm644 "$REPO_ROOT/CREDITS.md" "$STAGE/usr/share/doc/hand-of-zeus/CREDITS.md"
install -Dm644 "$REPO_ROOT/README.md" "$STAGE/usr/share/doc/hand-of-zeus/README.md"

for size in 64 128 256 512; do
  icon_dir="$STAGE/usr/share/icons/hicolor/${size}x${size}/apps"
  mkdir -p "$icon_dir"
  if command -v ffmpeg >/dev/null 2>&1; then
    ffmpeg -y -v error -i "$REPO_ROOT/assets/hand-of-zeus.png" \
      -vf "scale=${size}:${size}:flags=lanczos" "$icon_dir/hand-of-zeus.png"
  else
    cp "$REPO_ROOT/assets/hand-of-zeus.png" "$icon_dir/hand-of-zeus.png"
  fi
done

INSTALLED_KB="$(du -sk "$STAGE" | awk '{print $1}')"
INSTALLED_BYTES="$(du -sb "$STAGE" | awk '{print $1}')"

DEB_VERSION="${VERSION//-/\~}"
RPM_VERSION="${VERSION//-/\~}"
ARCH_VERSION="${VERSION//-/}"

# 1. Ubuntu / Debian .deb
DEB_ROOT="$WORK/deb"
mkdir -p "$DEB_ROOT/DEBIAN"
cp -a "$STAGE/." "$DEB_ROOT/"
cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: hand-of-zeus
Version: ${DEB_VERSION}
Section: devel
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Depends: libc6, libgtk-3-0t64 | libgtk-3-0, libxkbcommon0, libwayland-client0, libgl1
Maintainer: Hand of Zeus <https://github.com/bnelabs/hand-of-zeus>
Homepage: https://github.com/bnelabs/hand-of-zeus
Description: Reverse-engineering workstation, typed SSA decompiler, and MCP server
 Written in shadow; read in the light.
 Hand of Zeus (HoZ) combines multi-ISA disassembly, typed Value+Memory SSA
 decompilation, firmware and protocol analysis, C11 rehosting,
 dynamic debugging, and a 43-tool MCP server.
EOF
dpkg-deb --build --root-owner-group "$DEB_ROOT" \
  "$OUT_DIR/hand-of-zeus_${VERSION}_${DEB_ARCH}.deb"

# 2. Fedora / RHEL .rpm
RPM_TOP="$WORK/rpmbuild"
mkdir -p "$RPM_TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
RPM_RC_FLAG=()
HOST_ARCH="$(uname -m)"
if [ "$RPM_ARCH" != "$HOST_ARCH" ] && [ -f /usr/lib/rpm/rpmrc ]; then
  RPM_RC="$WORK/rpmrc"
  cp /usr/lib/rpm/rpmrc "$RPM_RC"
  printf "\nbuildarch_compat: %s: %s noarch\narch_compat: %s: %s noarch\n" \
    "$HOST_ARCH" "$RPM_ARCH" "$HOST_ARCH" "$RPM_ARCH" >> "$RPM_RC"
  RPM_RC_FLAG=(--rcfile "$RPM_RC")
fi
rpmbuild "${RPM_RC_FLAG[@]}" \
  --define "_topdir $RPM_TOP" \
  --define "_version $RPM_VERSION" \
  --define "_arch $RPM_ARCH" \
  --define "_stagedir $STAGE" \
  --target "$RPM_ARCH" \
  -bb "$SCRIPT_DIR/hand-of-zeus.spec"
find "$RPM_TOP/RPMS" -name '*.rpm' -exec cp {} \
  "$OUT_DIR/hand-of-zeus-${VERSION}-1.${RPM_ARCH}.rpm" \;

# 3. Arch Linux .pkg.tar.zst
ARCH_ROOT="$WORK/arch"
mkdir -p "$ARCH_ROOT/usr/share/licenses/hand-of-zeus"
cp -a "$STAGE/." "$ARCH_ROOT/"
install -Dm644 "$REPO_ROOT/LICENSE" "$ARCH_ROOT/usr/share/licenses/hand-of-zeus/LICENSE"
cat > "$ARCH_ROOT/.PKGINFO" <<EOF
pkgname = hand-of-zeus
pkgbase = hand-of-zeus
pkgver = ${ARCH_VERSION}-1
pkgdesc = Reverse-engineering workstation, typed SSA decompiler, and MCP server — Written in shadow; read in the light.
url = https://github.com/bnelabs/hand-of-zeus
builddate = $(date +%s)
packager = Hand of Zeus CI <https://github.com/bnelabs/hand-of-zeus>
size = ${INSTALLED_BYTES}
arch = ${ARCH_PKG}
license = LicenseRef-MITNC-1.1
depend = gtk3
depend = libxkbcommon
depend = mesa
depend = wayland
EOF
(cd "$ARCH_ROOT" && tar --sort=name --numeric-owner --owner=0 --group=0 --zstd -cf \
  "$OUT_DIR/hand-of-zeus-${VERSION}-1-${ARCH_PKG}.pkg.tar.zst" .PKGINFO usr)

# 4. Portable .tar.gz
TAR_ROOT="$WORK/portable/hand-of-zeus-${VERSION}-linux-${ARCH}"
mkdir -p "$TAR_ROOT/bin"
cp -a "$STAGE/usr/bin/." "$TAR_ROOT/bin/"
cp -a "$STAGE/usr/share" "$TAR_ROOT/share"
cp "$REPO_ROOT/LICENSE" "$REPO_ROOT/CREDITS.md" "$REPO_ROOT/README.md" "$TAR_ROOT/"
cat > "$TAR_ROOT/install.sh" <<'EOF'
#!/usr/bin/env sh
set -eu
prefix="${1:-${PREFIX:-$HOME/.local}}"
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir -p "$prefix/bin" "$prefix/share/applications" "$prefix/share/icons/hicolor"
cp "$dir"/bin/* "$prefix/bin/"
chmod 755 "$prefix/bin/zeus" "$prefix/bin/zeus-headless" "$prefix/bin/zeus-stub" "$prefix/bin/zeus-sync"
cp "$dir/share/applications/hand-of-zeus.desktop" "$prefix/share/applications/"
cp -R "$dir/share/icons/hicolor/." "$prefix/share/icons/hicolor/"
echo "Installed Hand of Zeus into $prefix/bin"
EOF
chmod 755 "$TAR_ROOT/install.sh"
tar -C "$WORK/portable" -czf \
  "$OUT_DIR/hand-of-zeus-${VERSION}-linux-${ARCH}.tar.gz" \
  "hand-of-zeus-${VERSION}-linux-${ARCH}"

ls -lh "$OUT_DIR"
