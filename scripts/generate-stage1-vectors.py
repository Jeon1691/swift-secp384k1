#!/usr/bin/env python3
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
"""Generate deterministic clean-room Stage 1 field & scalar arithmetic test vectors in pure Python."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

PROFILES = {
    "roasbeef": {
        "c": 225_114_369,
        "b": 7,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE267AD6B9071C17330362EA374CBD1D5136432C91592E0C71,
        "gx": 1,
        "gy": 0x74CA6FBA6612E219B7E2E1100CA93B9CA808C90A692DF81D671C842FCEEAED9422614BEE9AECE32569BD9F8E6EEF0065,
        "seed": "swift-secp384k1:stage1:roasbeef:v2",
    },
    "callebtc": {
        "c": 25_454_517,
        "b": 10,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE86E734718D057D608E6711619496B4993B7DDDC71B3D1467,
        "gx": 0xA7B1E206F9D3D7F8A4F19DE3DE57A6692A6877201701C7AF742DE371BCBBA9C4E77634F3FF4AD0C4A2BA9C395C21B3B7,
        "gy": 0xB0E851823F76687991BEF698CF98C23C01A852AF26FF38E5FB3BF83731A9AE40599818792CF1A1952592789CA35E1ABC,
        "seed": "swift-secp384k1:stage1:callebtc:v2",
    },
}

R = 1 << 384
MAX_384 = R - 1


def require(condition: bool, message: str) -> None:
    if not condition:
        print(f"ERROR: {message}", file=sys.stderr)
        raise SystemExit(1)


def hex48(val: int) -> str:
    require(0 <= val <= MAX_384, f"hex48 value out of range: {val}")
    return f"{val:096x}"


def derive_uint384(seed_label: str, domain: str, counter: int) -> int:
    """Portable SHA-256-based 384-bit deterministic stream (independent of Python's random module)."""
    h0 = hashlib.sha256(f"{seed_label}:{domain}:{counter}:0".encode("utf-8")).digest()
    h1 = hashlib.sha256(f"{seed_label}:{domain}:{counter}:1".encode("utf-8")).digest()
    return int.from_bytes(h0 + h1[:16], "big")


def scalar_reduce_wide_trace(a: int, b: int, n: int) -> tuple[int, int, int]:
    """Model Scalar.reduceWide rounds 1-4 exactly to observe (b6, c3, residue)."""
    d = R - n
    prod = a * b
    lo0 = prod & MAX_384
    hi0 = prod >> 384
    round1 = lo0 + hi0 * d
    lo1 = round1 & MAX_384
    hi1 = round1 >> 384
    round2 = lo1 + hi1 * d
    base6 = round2 & MAX_384
    b6 = round2 >> 384
    round3 = base6 + b6 * d
    r3 = round3 & MAX_384
    c3 = round3 >> 384
    r4 = r3 + c3 * d
    require(r4 < R, "Round 4 overflowed 384 bits")
    res = r4 - n if r4 >= n else r4
    require(res == (a * b) % n, "Scalar reduction model mismatch")
    return b6, c3, res


def construct_half_word_round3_carry_pair(n: int) -> tuple[int, int]:
    """Construct canonical (2^383, b) that triggers b6 == 1 and Round-3 carry c3 == 1."""
    d = R - n
    a = 1 << 383
    # For a = 2^383 and b = 2*H (even), a*b = H * R, so round1 = H*d.
    # Choose A = floor(R / d) + 1 so round1 = H*d = A*R + L with L = (H*d) mod R and hi1 = A.
    # Round2 = L + A*d = (H*d - A*R) + A*d. We want round2 in [2*R - d, 2*R) so b6 = 1 and base6 + d >= R.
    # Rearranging: H*d = round2 + A*(R - d) = round2 + A*n, so pick target T in [2*R - d, 2*R)
    # with (T + A*n) divisible by d.
    q = (R // d) + 1
    rem = (2 * R - d + q * n) % d
    delta = (d - rem) % d
    target = (2 * R - d) + delta
    require(2 * R - d <= target < 2 * R, "Failed to construct Round-3 carry target")
    require((target + q * n) % d == 0, "Target divisibility failed")
    h = (target + q * n) // d
    b = 2 * h
    require(0 <= b < n, "Constructed b out of canonical scalar range")
    b6, c3, _ = scalar_reduce_wide_trace(a, b, n)
    require(b6 == 1 and c3 == 1, f"Expected b6=1, c3=1 for constructed pair; got b6={b6}, c3={c3}")
    return a, b


def build_profile_vectors(name: str, cfg: dict) -> dict:
    c = cfg["c"]
    p = R - c
    n = cfg["n"]
    d = R - n
    b = cfg["b"]
    seed_label = cfg["seed"]

    field_edges = [
        0,
        1,
        2,
        c - 1,
        c,
        c + 1,
        (1 << 64) - 1,
        1 << 64,
        (1 << 128) - 1,
        (1 << 192) - 1,
        (1 << 256) - 1,
        (1 << 320) - 1,
        (1 << 383) - 1,
        1 << 383,
        p - c - 1,
        p - c,
        p - c + 1,
        p - 2,
        p - 1,
        cfg["gx"],
        cfg["gy"],
        p - cfg["gy"],
    ]
    for counter in range(16):
        field_edges.append(derive_uint384(seed_label, "field", counter) % p)
    for mask in (0xFFFFFFFFFFFFFFFF, 0x8000000000000000, 0x7FFFFFFFFFFFFFFF):
        candidate = 0
        for i in range(6):
            candidate |= ((mask ^ (i * 0x1111)) & 0xFFFFFFFFFFFFFFFF) << (64 * i)
        field_edges.append(candidate % p)

    field_binary = []
    pair_indices = [
        (0, 0),
        (0, 1),
        (1, 0),
        (0, p - 1),
        (p - 1, 0),
        (p - 1, 1),
        (1, p - 1),
        (p - 1, p - 1),
        (p - 2, p - 1),
        (p - c, c),
        (p - c, c - 1),
        (p - c - 1, c + 1),
        (p - c, p - c),
        ((1 << 64) - 1, (1 << 64) - 1),
        ((1 << 192) - 1, (1 << 192) - 1),
        ((1 << 320) - 1, (1 << 383)),
        (cfg["gx"], cfg["gy"]),
        (cfg["gy"], p - cfg["gy"]),
    ]
    for i in range(len(field_edges)):
        pair_indices.append((field_edges[i], field_edges[(i * 7 + 3) % len(field_edges)]))

    seen_pairs: set[tuple[int, int]] = set()
    for x, y in pair_indices:
        x %= p
        y %= p
        if (x, y) in seen_pairs:
            continue
        seen_pairs.add((x, y))
        field_binary.append(
            {
                "a": hex48(x),
                "b": hex48(y),
                "add": hex48((x + y) % p),
                "sub": hex48((x - y) % p),
                "mul": hex48((x * y) % p),
            }
        )

    small_multipliers = [0, 1, 2, 3, 4, 7, 8, 10, 0xFFFF_FFFF]
    field_unary = []
    for x in dict.fromkeys(field_edges):
        inv = None if x == 0 else pow(x, p - 2, p)
        sqrt_cand = 0 if x == 0 else pow(x, (p + 1) // 4, p)
        has_sqrt = (sqrt_cand * sqrt_cand) % p == x
        small_muls = {str(k): hex48((x * k) % p) for k in small_multipliers}
        field_unary.append(
            {
                "a": hex48(x),
                "neg": hex48((-x) % p),
                "double": hex48((2 * x) % p),
                "sqr": hex48((x * x) % p),
                "inv": hex48(inv) if inv is not None else None,
                "hasSqrt": has_sqrt,
                "sqrt": hex48(sqrt_cand) if has_sqrt else None,
                "mulSmall": small_muls,
            }
        )

    curve_rhs_sqrt = []
    for x in range(10):
        rhs = (pow(x, 3, p) + b) % p
        cand = pow(rhs, (p + 1) // 4, p)
        has_sqrt = (cand * cand) % p == rhs
        curve_rhs_sqrt.append(
            {
                "x": x,
                "rhs": hex48(rhs),
                "hasSqrt": has_sqrt,
                "sqrt": hex48(cand) if has_sqrt else None,
            }
        )

    scalar_edges = [
        0,
        1,
        2,
        d - 1,
        d,
        d + 1,
        (1 << 64) - 1,
        1 << 64,
        (1 << 128) - 1,
        (1 << 192) - 1,
        1 << 192,
        (1 << 193) - 1,
        (1 << 256) - 1,
        (1 << 320) - 1,
        (1 << 383) - 1,
        1 << 383,
        (n - 1) // 2,
        (n + 1) // 2,
        n - d,
        n - 2,
        n - 1,
    ]
    for counter in range(16):
        scalar_edges.append(derive_uint384(seed_label, "scalar", counter) % n)

    constructed_pair = construct_half_word_round3_carry_pair(n)

    scalar_binary = []
    scalar_pairs = [
        (0, 0),
        (0, 1),
        (1, 0),
        (0, n - 1),
        (n - 1, 0),
        (n - 1, 1),
        (1, n - 1),
        (n - 1, n - 1),
        (n - 2, n - 1),
        (n - d, d),
        (n - d, d - 1),
        # Targeted Round-3 carry (c3 == 1) / Round-4 fixtures:
        # (n - 1) * (n - (D + j)) places Round 3 at R + j (j = -1, 0, +1).
        (n - 1, n - (d - 1)),
        (n - 1, n - d),
        (n - 1, n - (d + 1)),
        # Targeted Round-2 high top word (b6 == 3 on Callebtc, b6 == 2 on Roasbeef).
        (n - 1, n - 3 * d),
        # Independently constructed (2^383, b) pair hitting b6 == 1 and c3 == 1.
        constructed_pair,
        ((n - 1) // 2, (n + 1) // 2),
        ((1 << 192) - 1, (1 << 192) - 1),
        ((1 << 383), (1 << 383)),
    ]
    for i in range(len(scalar_edges)):
        scalar_pairs.append((scalar_edges[i], scalar_edges[(i * 5 + 1) % len(scalar_edges)]))

    seen_spairs: set[tuple[int, int]] = set()
    round3_carry_hits = 0
    max_b6 = 0
    for x, y in scalar_pairs:
        x %= n
        y %= n
        if (x, y) in seen_spairs:
            continue
        seen_spairs.add((x, y))
        b6, c3, expected_mul = scalar_reduce_wide_trace(x, y, n)
        max_b6 = max(max_b6, b6)
        if c3 == 1:
            round3_carry_hits += 1
        scalar_binary.append(
            {
                "a": hex48(x),
                "b": hex48(y),
                "add": hex48((x + y) % n),
                "sub": hex48((x - y) % n),
                "mul": hex48(expected_mul),
            }
        )

    require(
        round3_carry_hits >= 3,
        f"{name}: expected >= 3 Round-3 carry (c3 == 1) scalar vectors, got {round3_carry_hits}",
    )
    if name == "callebtc":
        require(max_b6 >= 3, f"{name}: expected max b6 >= 3, got {max_b6}")

    scalar_unary = [
        {
            "a": hex48(x),
            "neg": hex48((-x) % n),
            "sqr": hex48((x * x) % n),
        }
        for x in dict.fromkeys(scalar_edges)
    ]

    digest_reduction = [
        {"input": hex48(v), "reduced": hex48(v % n)}
        for v in (0, 1, n - 1, n, n + 1, p - 1, p, p + 1, MAX_384 - 1, MAX_384)
    ]

    return {
        "profile": name,
        "generator": "scripts/generate-stage1-vectors.py",
        "seed": seed_label,
        "fieldOutOfRange": [hex48(v) for v in (p, p + 1, MAX_384)],
        "scalarOutOfRange": [hex48(v) for v in (n, n + 1, p - 1, p, MAX_384)],
        "fieldBinary": field_binary,
        "fieldUnary": field_unary,
        "curveRhsSqrt": curve_rhs_sqrt,
        "scalarBinary": scalar_binary,
        "scalarUnary": scalar_unary,
        "scalarDigestReduction": digest_reduction,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify Stage 1 arithmetic test vectors.")
    parser.add_argument("--check", action="store_true", help="Verify committed fixtures and manifest without writing.")
    args = parser.parse_args(argv)
    check_mode = args.check
    root = Path(__file__).resolve().parent.parent
    vec_dir = root / "Tests" / "SwiftSecp384k1Tests" / "Vectors"
    manifest_path = vec_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["note"] = (
        "Registered test vector inventory. Each entry requires `profile` "
        "(roasbeef|callebtc|sha384-common), `source`, and lowercase hex `sha256`."
    )
    vectors_map = manifest.setdefault("vectors", {})

    for name, cfg in PROFILES.items():
        filename = f"stage1-{name}.json"
        payload = build_profile_vectors(name, cfg)
        content = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
        out_path = vec_dir / filename
        digest = hashlib.sha256(content).hexdigest()
        expected_entry = {
            "profile": name,
            "source": "in-repo-clean-room-python:scripts/generate-stage1-vectors.py",
            "seed": cfg["seed"],
            "sha256": digest,
        }
        if check_mode:
            require(out_path.is_file(), f"Missing committed fixture {filename}")
            existing = out_path.read_bytes()
            require(existing == content, f"Fixture drift detected in {filename} (regenerate via {Path(__file__).name})")
            require(vectors_map.get(filename) == expected_entry, f"Manifest metadata mismatch for {filename}")
            continue

        out_path.write_bytes(content)
        vectors_map[filename] = expected_entry
        print(
            f"Wrote {filename}: {len(payload['fieldBinary'])} fieldBinary, "
            f"{len(payload['fieldUnary'])} fieldUnary, "
            f"{len(payload['scalarBinary'])} scalarBinary, "
            f"{len(payload['scalarUnary'])} scalarUnary (sha256={digest[:16]}...)"
        )

    if check_mode:
        print("Verified Stage 1 fixtures match scripts/generate-stage1-vectors.py byte-for-byte.")
        return 0

    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
