#!/usr/bin/env python3
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
"""Verify SwiftSecp384k1 has zero dependencies, zero native/resource targets, stdlib-only imports, and no Foundation linkage."""

import argparse
import json
from pathlib import Path
import platform
import re
import subprocess
import sys

ALLOWED_IMPORTS = {"Swift"}

FORBIDDEN_TARGET_TYPES = {"binary", "system", "plugin", "macro"}
FORBIDDEN_LINKED_LIBRARIES = (
    "Foundation",
    "libFoundation",
    "CryptoKit",
    "CommonCrypto",
    "Security.framework",
)

NATIVE_SUFFIXES = {
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
    ".m", ".mm", ".rs", ".s", ".S", ".a", ".xcframework",
}

ACCESS_MODIFIERS = {"internal", "private", "public", "package", "fileprivate"}
IMPORT_KINDS = {"typealias", "struct", "class", "enum", "protocol", "let", "var", "func"}
TOKEN_RE = re.compile(r"@?[A-Za-z_]\w*|[();{}]")


def strip_comments_and_strings(source: str) -> str:
    """Remove Swift line comments, nested block comments, and string literals so imports cannot hide."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    in_line_comment = False
    in_string = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            i += 1
            continue

        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
                out.append(" ")
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
            elif ch == '"':
                in_string = False
                out.append(" ")
                i += 1
            else:
                i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
        elif ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
        elif ch == '"':
            in_string = True
            i += 1
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def extract_imported_modules(source: str) -> list[str]:
    """Tokenize comment-stripped Swift source and return all imported root module names."""
    cleaned = strip_comments_and_strings(source)
    tokens = TOKEN_RE.findall(cleaned)
    modules: list[str] = []
    idx = 0
    while idx < len(tokens):
        if tokens[idx] == "import":
            # Guard against identifier named `import` in member access or param label:
            # Swift only allows `import` declarations at top-level or after access modifiers/attributes.
            prev = tokens[idx - 1] if idx > 0 else ""
            if prev in ("", ";", "}", ")", "public", "internal", "private", "fileprivate", "package") or prev.startswith("@"):
                cursor = idx + 1
                if cursor < len(tokens) and tokens[cursor] in IMPORT_KINDS:
                    cursor += 1
                if cursor < len(tokens) and not tokens[cursor].startswith("@") and tokens[cursor] not in "();{}":
                    modules.append(tokens[cursor])
                    idx = cursor + 1
                    continue
        idx += 1
    return modules


def run_json_command(cmd: list[str], cwd: Path) -> dict:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def check_swiftpm_dependencies(root: Path) -> list[str]:
    data = run_json_command(["swift", "package", "show-dependencies", "--format", "json"], root)
    deps = data.get("dependencies", [])
    if deps:
        return [f"Expected 0 SwiftPM dependencies, found {len(deps)}: {[d.get('identity') for d in deps]}"]
    return []


def check_evaluated_manifest(root: Path) -> tuple[list[Path], list[str]]:
    errors: list[str] = []
    dump = run_json_command(["swift", "package", "dump-package"], root)
    if dump.get("dependencies"):
        errors.append(f"Package.swift declares external dependencies: {dump['dependencies']}")

    for target in dump.get("targets", []):
        name = target.get("name", "<unknown>")
        ttype = target.get("type", "")
        if ttype == "test":
            continue
        if ttype in FORBIDDEN_TARGET_TYPES:
            errors.append(f"Forbidden target type `{ttype}` for target `{name}` in Package.swift")
        if target.get("resources"):
            errors.append(
                f"Target `{name}` declares resources ({target['resources']}), which causes SwiftPM to "
                f"generate a Foundation-importing resource bundle accessor"
            )
        for setting in target.get("settings", []):
            tool = setting.get("tool", "")
            kind = setting.get("kind", {})
            if tool in ("c", "cxx", "linker"):
                errors.append(f"Forbidden `{tool}` build setting on target `{name}`")
            if isinstance(kind, dict) and "unsafeFlags" in kind:
                errors.append(f"Forbidden `unsafeFlags` setting on target `{name}`")

    desc = run_json_command(["swift", "package", "describe", "--type", "json"], root)
    source_dirs: list[Path] = []
    for target in desc.get("targets", []):
        if target.get("type") == "test":
            continue
        rel_path = target.get("path")
        if rel_path:
            source_dirs.append(root / rel_path)
    if not source_dirs:
        errors.append("No non-test Swift targets discovered via `swift package describe --type json`")
    return source_dirs, errors


def check_target_sources(source_dirs: list[Path], root: Path) -> tuple[int, list[str]]:
    swift_count = 0
    errors: list[str] = []
    for src_dir in sorted(set(source_dirs)):
        if not src_dir.is_dir():
            errors.append(f"Target source directory does not exist: {src_dir}")
            continue
        for path in sorted(src_dir.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix in NATIVE_SUFFIXES:
                errors.append(f"Non-Swift native source/binary found in library target: {path.relative_to(root)}")
            elif path.suffix == ".swift":
                swift_count += 1
                source = path.read_text(encoding="utf-8")
                for mod in extract_imported_modules(source):
                    if mod not in ALLOWED_IMPORTS:
                        errors.append(
                            f"Forbidden non-stdlib import `{mod}` in {path.relative_to(root)} "
                            f"(library targets must use Swift standard library only)"
                        )
    if swift_count == 0:
        errors.append("No Swift source files found across non-test library targets")
    return swift_count, errors


def check_binary_linkage(binary: Path) -> list[str]:
    if not binary.is_file():
        return [f"Binary not found for linkage check: {binary}"]
    system = platform.system()
    cmd = ["otool", "-L", str(binary)] if system == "Darwin" else ["ldd", str(binary)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    errors = []
    for line in proc.stdout.splitlines():
        for forbidden in FORBIDDEN_LINKED_LIBRARIES:
            if forbidden in line:
                errors.append(f"Forbidden dynamic library `{forbidden}` linked into {binary}: {line.strip()}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check-binary",
        type=Path,
        default=None,
        help="Optional built executable path to inspect with otool -L / ldd for zero Foundation linkage.",
    )
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    errors = check_swiftpm_dependencies(root)
    source_dirs, manifest_errors = check_evaluated_manifest(root)
    errors.extend(manifest_errors)
    swift_count, source_errors = check_target_sources(source_dirs, root)
    errors.extend(source_errors)

    if args.check_binary is not None:
        errors.extend(check_binary_linkage(args.check_binary))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    extra = f" and zero Foundation linkage on {args.check_binary}" if args.check_binary else ""
    print(
        f"Verified zero dependencies, clean evaluated manifest, and Swift-stdlib-only imports "
        f"across {swift_count} Swift files in {len(source_dirs)} target(s){extra}."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
