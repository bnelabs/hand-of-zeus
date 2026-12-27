#!/usr/bin/env python3
"""Extract release notes for a given version from CHANGELOG.md."""

from __future__ import annotations

import re
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: extract-changelog.py <version-or-tag>", file=sys.stderr)
        return 1

    raw_ver = sys.argv[1].strip()
    version = raw_ver[1:] if raw_ver.startswith("v") else raw_ver

    changelog_path = Path(__file__).resolve().parent.parent / "CHANGELOG.md"
    notes = ""
    if changelog_path.is_file():
        text = changelog_path.read_text(encoding="utf-8")
        pattern = re.compile(
            rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)",
            re.MULTILINE | re.DOTALL,
        )
        match = pattern.search(text)
        if match:
            notes = match.group(1).strip()

    if not notes:
        notes = (
            "*Written in shadow; read in the light.*\n\n"
            f"Release **v{version}** of **Hand of Zeus (`HoZ`)**."
        )

    footer = (
        "\n\n---\n\n"
        "### Downloads by Platform\n"
        "- **macOS (`arm64` Apple Silicon / `x86_64` Intel):** `.dmg` (app bundle + CLI tools) or `.tar.gz`\n"
        "- **Ubuntu / Debian (`amd64` / `arm64`):** `sudo apt install ./hand-of-zeus_"
        f"{version}_<arch>.deb`\n"
        "- **Fedora / RHEL (`x86_64` / `aarch64`):** `sudo dnf install ./hand-of-zeus-"
        f"{version}-1.<arch>.rpm`\n"
        "- **Arch Linux (`x86_64` / `aarch64`):** `sudo pacman -U ./hand-of-zeus-"
        f"{version}-1-<arch>.pkg.tar.zst`\n"
        "- **Windows (`x86_64` / `arm64`):** `Hand-of-Zeus-"
        f"{version}-windows-<arch>-setup.exe` or portable `.zip`\n"
        "- **FreeBSD (`amd64`):** `sudo pkg add ./hand-of-zeus-"
        f"{version}-freebsd-amd64.pkg` or `.tar.xz`\n"
        "- **Verification:** Check `SHA256SUMS.txt` attached to this release."
    )

    header = (
        '<p align="center"><img src="https://raw.githubusercontent.com/bnelabs/hand-of-zeus/main/assets/hoz-monogram.jpg" '
        'alt="HoZ — Hand of Zeus" width="240"></p>\n\n'
    )

    print(header + notes + footer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
