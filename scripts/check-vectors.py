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
GENERATOR_PREFIX = "in-repo-clean-room-python:"


def _find_matching_brace(spec: str, brace_start: int, enum_name: str) -> int:
    depth = 0
    for idx in range(brace_start, len(spec)):
        ch = spec[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx + 1
    raise ValueError(f"Unterminated body for `{enum_name}`")


def _extract_enum_commit(spec: str, enum_name: str) -> str:
    start = spec.find(f"public enum {enum_name}:")
    if start < 0:
        raise ValueError(f"Could not find `{enum_name}` in CurveSpec.swift")
    brace = spec.find("{", start)
    if brace < 0:
        raise ValueError(f"Could not find body for `{enum_name}`")
    end = _find_matching_brace(spec, brace, enum_name)
    match = re.search(r'upstreamCommit:\s*"([0-9a-f]{40})"', spec[brace:end])
    if not match:
        raise ValueError(f"Could not find upstreamCommit in `{enum_name}`")
    return match.group(1)


def parse_pinned_commits_from_curvespec(root: Path) -> dict[str, str]:
    spec = (root / "Sources" / "SwiftSecp384k1" / "CurveSpec.swift").read_text(encoding="utf-8")
    return {
        "roasbeef": _extract_enum_commit(spec, "RoasbeefSecp384k1"),
        "callebtc": _extract_enum_commit(spec, "CallebtcSecp384k1"),
    }


def _verify_upstreams(manifest: dict, expected_commits: dict[str, str]) -> str | None:
    upstreams = manifest.get("upstreams", {})
    for key, expected_commit in expected_commits.items():
        actual_commit = upstreams.get(key, {}).get("commit")
        if actual_commit != expected_commit:
            return f"Manifest `{key}` commit {actual_commit} != CurveSpec.swift {expected_commit}"
    return None


def _verify_vector_entry(vec_dir: Path, name: str, meta: object) -> tuple[Path | None, str | None]:
    if not isinstance(meta, dict):
        return None, f"Vector entry `{name}` must be a JSON object"
    profile = meta.get("profile")
    if profile not in VALID_PROFILES:
        return None, f"Vector `{name}` has invalid profile `{profile}`"
    if not meta.get("source"):
        return None, f"Vector `{name}` missing `source` provenance field"
    expected = meta.get("sha256", "")
    if not isinstance(expected, str) or not SHA256_RE.match(expected):
        return None, f"Vector `{name}` has invalid sha256 `{expected}`"
    target = (vec_dir / name).resolve()
    if not target.is_relative_to(vec_dir) or not target.is_file():
        return None, f"Vector file missing or outside Vectors directory: {name}"
    actual = hashlib.sha256(target.read_bytes()).hexdigest()
    if actual != expected:
        return None, f"SHA-256 mismatch for {name}: expected {expected}, got {actual}"
    return target, None


def _find_orphan_vector(vec_dir: Path, manifest_path: Path, registered_files: set[Path]) -> str | None:
    for path in sorted(vec_dir.rglob("*")):
        if not path.is_file() or path == manifest_path or path.name == ".DS_Store":
            continue
        if path.resolve() not in registered_files:
            return f"Orphan vector file not registered in manifest.json: {path.relative_to(vec_dir)}"
    return None


def _collect_and_replay_generators(root: Path, vectors: dict) -> tuple[int, str | None]:
    generators: set[Path] = set()
    for meta in vectors.values():
        source = meta.get("source", "")
        if not isinstance(source, str) or not source.startswith(GENERATOR_PREFIX):
            continue
        rel_script = source[len(GENERATOR_PREFIX):]
        script_path = (root / rel_script).resolve()
        if not script_path.is_relative_to(root) or not script_path.is_file():
            return 0, f"Generator script missing or outside repo: {rel_script}"
        generators.add(script_path)

    for script_path in sorted(generators):
        res = subprocess.run([sys.executable, str(script_path), "--check"], check=False)
        if res.returncode != 0:
            return 0, f"Generator replay check failed for {script_path.relative_to(root)}"
    return len(generators), None


def _fail(message: str) -> int:
    print(f"ERROR: {message}", file=sys.stderr)
    return 1


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    vec_dir = (root / "Tests" / "SwiftSecp384k1Tests" / "Vectors").resolve()
    manifest_path = vec_dir / "manifest.json"
    if not manifest_path.is_file():
        return _fail(f"Missing vector manifest at {manifest_path}")

    expected_commits = parse_pinned_commits_from_curvespec(root)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    upstream_err = _verify_upstreams(manifest, expected_commits)
    if upstream_err:
        return _fail(upstream_err)

    vectors = manifest.get("vectors", {})
    if not isinstance(vectors, dict):
        return _fail("`vectors` in manifest.json must be a JSON object")

    registered_files: set[Path] = set()
    for name, meta in sorted(vectors.items()):
        target, err = _verify_vector_entry(vec_dir, name, meta)
        if err or target is None:
            return _fail(err or f"Invalid vector entry `{name}`")
        registered_files.add(target)

    orphan_err = _find_orphan_vector(vec_dir, manifest_path, registered_files)
    if orphan_err:
        return _fail(orphan_err)

    gen_count, gen_err = _collect_and_replay_generators(root, vectors)
    if gen_err:
        return _fail(gen_err)

    print(
        f"Verified vector manifest against CurveSpec.swift ({len(expected_commits)} pinned upstreams, "
        f"{len(vectors)} vector files registered, {gen_count} generator(s) replayed, 0 orphan files)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
