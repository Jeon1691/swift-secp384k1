#!/usr/bin/env python3
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
"""Verify Tests/SwiftSecp384k1Tests/Vectors/manifest.json provenance, schema, SHA-256 digests, and orphan files."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

VALID_PROFILES = {"roasbeef", "callebtc", "sha384-common"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def parse_pinned_commits_from_curvespec(root: Path) -> dict[str, str]:
    spec = (root / "Sources" / "SwiftSecp384k1" / "CurveSpec.swift").read_text(encoding="utf-8")
    commits: dict[str, str] = {}
    for key, enum_name in (("roasbeef", "RoasbeefSecp384k1"), ("callebtc", "CallebtcSecp384k1")):
        start = spec.find(f"public enum {enum_name}:")
        if start < 0:
            raise ValueError(f"Could not find `{enum_name}` in CurveSpec.swift")
        brace = spec.find("{", start)
        if brace < 0:
            raise ValueError(f"Could not find body for `{enum_name}`")
        depth = 0
        end = -1
        for idx in range(brace, len(spec)):
            if spec[idx] == "{":
                depth += 1
            elif spec[idx] == "}":
                depth -= 1
                if depth == 0:
                    end = idx + 1
                    break
        if end < 0:
            raise ValueError(f"Unterminated body for `{enum_name}`")
        match = re.search(r'upstreamCommit:\s*"([0-9a-f]{40})"', spec[brace:end])
        if not match:
            raise ValueError(f"Could not find upstreamCommit in `{enum_name}`")
        commits[key] = match.group(1)
    return commits


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    vec_dir = (root / "Tests" / "SwiftSecp384k1Tests" / "Vectors").resolve()
    manifest_path = vec_dir / "manifest.json"
    if not manifest_path.is_file():
        print(f"ERROR: Missing vector manifest at {manifest_path}", file=sys.stderr)
        return 1

    expected_commits = parse_pinned_commits_from_curvespec(root)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    upstreams = manifest.get("upstreams", {})
    for key, expected_commit in expected_commits.items():
        actual_commit = upstreams.get(key, {}).get("commit")
        if actual_commit != expected_commit:
            print(
                f"ERROR: Manifest `{key}` commit {actual_commit} != CurveSpec.swift {expected_commit}",
                file=sys.stderr,
            )
            return 1

    vectors = manifest.get("vectors", {})
    if not isinstance(vectors, dict):
        print("ERROR: `vectors` in manifest.json must be a JSON object", file=sys.stderr)
        return 1

    registered_files: set[Path] = set()
    for name, meta in sorted(vectors.items()):
        if not isinstance(meta, dict):
            print(f"ERROR: Vector entry `{name}` must be a JSON object", file=sys.stderr)
            return 1
        profile = meta.get("profile")
        if profile not in VALID_PROFILES:
            print(f"ERROR: Vector `{name}` has invalid profile `{profile}`", file=sys.stderr)
            return 1
        if not meta.get("source"):
            print(f"ERROR: Vector `{name}` missing `source` provenance field", file=sys.stderr)
            return 1
        expected = meta.get("sha256", "")
        if not isinstance(expected, str) or not SHA256_RE.match(expected):
            print(f"ERROR: Vector `{name}` has invalid sha256 `{expected}`", file=sys.stderr)
            return 1

        target = (vec_dir / name).resolve()
        if not target.is_relative_to(vec_dir) or not target.is_file():
            print(f"ERROR: Vector file missing or outside Vectors directory: {name}", file=sys.stderr)
            return 1
        registered_files.add(target)

        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            print(f"ERROR: SHA-256 mismatch for {name}: expected {expected}, got {actual}", file=sys.stderr)
            return 1

    # Detect untracked/orphan files in Vectors/ not registered in manifest.json
    for path in sorted(vec_dir.rglob("*")):
        if not path.is_file() or path == manifest_path or path.name == ".DS_Store":
            continue
        if path.resolve() not in registered_files:
            print(
                f"ERROR: Orphan vector file not registered in manifest.json: {path.relative_to(vec_dir)}",
                file=sys.stderr,
            )
            return 1

    # Replay every registered in-repo clean-room Python generator in `--check` mode (no disk writes).
    generators: set[Path] = set()
    prefix = "in-repo-clean-room-python:"
    for meta in vectors.values():
        source = meta.get("source", "")
        if isinstance(source, str) and source.startswith(prefix):
            rel_script = source[len(prefix):]
            script_path = (root / rel_script).resolve()
            if not script_path.is_relative_to(root) or not script_path.is_file():
                print(f"ERROR: Generator script missing or outside repo: {rel_script}", file=sys.stderr)
                return 1
            generators.add(script_path)

    for script_path in sorted(generators):
        res = subprocess.run([sys.executable, str(script_path), "--check"], check=False)
        if res.returncode != 0:
            print(f"ERROR: Generator replay check failed for {script_path.relative_to(root)}", file=sys.stderr)
            return 1

    print(
        f"Verified vector manifest against CurveSpec.swift ({len(expected_commits)} pinned upstreams, "
        f"{len(vectors)} vector files registered, {len(generators)} generator(s) replayed, 0 orphan files)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
