#!/usr/bin/env python3
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
"""Check first-party source/build files for copyright and SPDX headers."""

import argparse
from pathlib import Path
import subprocess
import sys

SUFFIXES = {".swift", ".py", ".sh", ".yml", ".yaml"}
SLASH_COMMENTS = {".swift"}


def first_party_sources(root: Path):
    result = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    for name in sorted(set(result.stdout.decode().split("\0")) - {""}):
        path = root / name
        if path.is_file() and (path.suffix in SUFFIXES or name.startswith(".githooks/")):
            yield path


def check_or_fix_file(path: Path, root: Path, fix: bool) -> str | None:
    content = path.read_text(encoding="utf-8")
    beginning = "\n".join(content.splitlines()[:12])
    if "Copyright" in beginning and "SPDX-License-Identifier:" in beginning:
        return None
    rel = str(path.relative_to(root))
    if not fix:
        return rel
    if "Copyright" in beginning or "SPDX-License-Identifier:" in beginning:
        return f"{rel} (review existing notice)"
    prefix = "//" if path.suffix in SLASH_COMMENTS else "#"
    notice = f"{prefix} Copyright the SwiftSecp384k1 contributors.\n{prefix} SPDX-License-Identifier: MIT\n"
    lines = content.splitlines(keepends=True)
    insertion = 1 if lines and lines[0].startswith(("#!", "// swift-tools-version:")) else 0
    lines.insert(insertion, notice)
    path.write_text("".join(lines), encoding="utf-8")
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fix", action="store_true")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    missing = []
    count = 0

    for path in first_party_sources(root):
        count += 1
        issue = check_or_fix_file(path, root, args.fix)
        if issue is not None:
            missing.append(issue)

    for name in missing:
        print(f"Missing/review source notice: {name}", file=sys.stderr)
    if missing:
        return 1
    print(f"Checked {count} first-party source/build files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
