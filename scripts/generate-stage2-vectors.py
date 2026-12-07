#!/usr/bin/env python3
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
"""Generate deterministic clean-room Stage 2 point arithmetic & x-only lifting test vectors in pure Python."""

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
        "seed": "swift-secp384k1:stage2:roasbeef:v1",
    },
    "callebtc": {
        "c": 25_454_517,
        "b": 10,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE86E734718D057D608E6711619496B4993B7DDDC71B3D1467,
        "gx": 0xA7B1E206F9D3D7F8A4F19DE3DE57A6692A6877201701C7AF742DE371BCBBA9C4E77634F3FF4AD0C4A2BA9C395C21B3B7,
        "gy": 0xB0E851823F76687991BEF698CF98C23C01A852AF26FF38E5FB3BF83731A9AE40599818792CF1A1952592789CA35E1ABC,
        "seed": "swift-secp384k1:stage2:callebtc:v1",
    },
}

R = 1 << 384
MAX_384 = R - 1
Point = tuple[int, int] | None


def require(condition: bool, message: str) -> None:
    if not condition:
        print(f"ERROR: {message}", file=sys.stderr)
        raise SystemExit(1)


def hex48(val: int) -> str:
    require(0 <= val <= MAX_384, f"hex48 value out of range: {val}")
    return f"{val:096x}"


def derive_uint384(seed_label: str, domain: str, counter: int) -> int:
    """Portable SHA-256-based 384-bit deterministic stream."""
    h0 = hashlib.sha256(f"{seed_label}:{domain}:{counter}:0".encode("utf-8")).digest()
    h1 = hashlib.sha256(f"{seed_label}:{domain}:{counter}:1".encode("utf-8")).digest()
    return int.from_bytes(h0 + h1[:16], "big")


def ec_is_on_curve(pt: Point, p: int, b: int) -> bool:
    if pt is None:
        return True
    x, y = pt
    return 0 <= x < p and 0 <= y < p and pow(y, 2, p) == (pow(x, 3, p) + b) % p


def ec_lift_x(x: int, p: int, b: int) -> tuple[int, int] | None:
    rhs = (pow(x, 3, p) + b) % p
    y = pow(rhs, (p + 1) // 4, p)
    if (y * y) % p != rhs:
        return None
    if y & 1:
        y = p - y
    require((y & 1) == 0 and pow(y, 2, p) == rhs, "lift_x failed postcondition")
    return (x, y)


def ec_neg(pt: Point, p: int) -> Point:
    if pt is None:
        return None
    return (pt[0], (-pt[1]) % p)


def ec_add(pt1: Point, pt2: Point, p: int) -> Point:
    if pt1 is None:
        return pt2
    if pt2 is None:
        return pt1
    x1, y1 = pt1
    x2, y2 = pt2
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        slope = (3 * x1 * x1) * pow(2 * y1, p - 2, p) % p
    else:
        slope = (y2 - y1) * pow(x2 - x1, p - 2, p) % p
    x3 = (slope * slope - x1 - x2) % p
    y3 = (slope * (x1 - x3) - y1) % p
    return (x3, y3)


def ec_mul(k: int, pt: Point, p: int) -> Point:
    if k == 0 or pt is None:
        return None
    acc: Point = None
    addend: Point = pt
    while k > 0:
        if k & 1:
            acc = ec_add(acc, addend, p)
        addend = ec_add(addend, addend, p)
        k >>= 1
    return acc


def serialize_point(pt: Point) -> dict:
    if pt is None:
        return {"infinity": True, "x": None, "y": None}
    return {"infinity": False, "x": hex48(pt[0]), "y": hex48(pt[1])}


def build_profile_vectors(name: str, cfg: dict) -> dict:
    c = cfg["c"]
    p = R - c
    n = cfg["n"]
    b = cfg["b"]
    g = (cfg["gx"], cfg["gy"])
    seed_label = cfg["seed"]

    require(ec_is_on_curve(g, p, b), f"{name}: generator not on curve")
    require(ec_mul(n, g, p) is None, f"{name}: [n]G != infinity")

    # 1. X-only lift_x vectors (both valid residues and invalid non-residues)
    lift_xs: list[int] = list(range(16)) + [
        cfg["gx"],
        p - c,
        1 << 383,
        p - 2,
        p - 1,
    ]
    for counter in range(16):
        lift_xs.append(derive_uint384(seed_label, "lift_x", counter) % p)

    lift_x_cases = []
    valid_count = 0
    invalid_count = 0
    for x in dict.fromkeys(lift_xs):
        lifted = ec_lift_x(x, p, b)
        if lifted is not None:
            valid_count += 1
            lift_x_cases.append({"x": hex48(x), "isOnCurve": True, "evenY": hex48(lifted[1])})
        else:
            invalid_count += 1
            lift_x_cases.append({"x": hex48(x), "isOnCurve": False, "evenY": None})

    require(valid_count >= 12 and invalid_count >= 10, f"{name}: insufficient lift_x coverage")

    p4 = ec_lift_x(4, p, b)
    require(p4 is not None, f"{name}: expected x=4 to lift on curve")

    # 2. Point doubling vectors
    doubling_inputs: list[tuple[int, int]] = [
        g,
        ec_neg(g, p),
        p4,
        ec_mul(2, g, p),
        ec_mul(3, g, p),
    ]
    for counter in range(8):
        k = (derive_uint384(seed_label, "dbl", counter) % (n - 1)) + 1
        doubling_inputs.append(ec_mul(k, g, p))

    doubling_cases = []
    for pt in doubling_inputs:
        require(pt is not None and ec_is_on_curve(pt, p, b), "Invalid doubling input")
        dbl = ec_add(pt, pt, p)
        require(ec_is_on_curve(dbl, p, b), "Invalid doubling output")
        doubling_cases.append(
            {
                "p": serialize_point(pt),
                "result": serialize_point(dbl),
            }
        )

    # 3. Point addition vectors (distinct, doubling-via-add, inverse->infinity, arbitrary)
    add_pairs: list[tuple[tuple[int, int], tuple[int, int]]] = [
        (g, g),
        (g, ec_neg(g, p)),
        (g, p4),
        (p4, ec_neg(p4, p)),
        (ec_mul(2, g, p), ec_mul(3, g, p)),
        (ec_mul(5, g, p), ec_mul(5, g, p)),
        (ec_mul(7, g, p), ec_neg(ec_mul(7, g, p), p)),
    ]
    for counter in range(10):
        k1 = (derive_uint384(seed_label, "add1", counter) % (n - 1)) + 1
        k2 = (derive_uint384(seed_label, "add2", counter) % (n - 1)) + 1
        add_pairs.append((ec_mul(k1, g, p), ec_mul(k2, g, p)))

    addition_cases = []
    for pt1, pt2 in add_pairs:
        require(pt1 is not None and pt2 is not None, "Expected finite addition inputs")
        res = ec_add(pt1, pt2, p)
        require(ec_is_on_curve(res, p, b), "Invalid addition output")
        addition_cases.append(
            {
                "p": serialize_point(pt1),
                "q": serialize_point(pt2),
                "result": serialize_point(res),
            }
        )

    # 4. Scalar multiplication of generator G
    gen_scalars = [
        0,
        1,
        2,
        3,
        4,
        7,
        10,
        (1 << 64) - 1,
        1 << 64,
        1 << 128,
        1 << 192,
        1 << 256,
        1 << 320,
        (1 << 383) - 1,
        1 << 383,
        (n - 1) // 2,
        (n + 1) // 2,
        n - 2,
        n - 1,
    ]
    for counter in range(8):
        gen_scalars.append(derive_uint384(seed_label, "mul_g", counter) % n)

    scalar_mul_gen = []
    for k in dict.fromkeys(gen_scalars):
        res = ec_mul(k, g, p)
        require(ec_is_on_curve(res, p, b), "Invalid [k]G result")
        scalar_mul_gen.append({"k": hex48(k), "result": serialize_point(res)})

    # 5. Scalar multiplication of arbitrary non-generator points (liftX(4) and [7]G)
    p7g = ec_mul(7, g, p)
    require(p7g is not None, "Expected [7]G finite")
    arb_cases = []
    for base_idx, base_pt in enumerate((p4, p7g)):
        base_scalars = [
            0,
            1,
            2,
            n - 1,
            derive_uint384(seed_label, f"mul_arb_{base_idx}", 0) % n,
            derive_uint384(seed_label, f"mul_arb_{base_idx}", 1) % n,
        ]
        for k in dict.fromkeys(base_scalars):
            res = ec_mul(k, base_pt, p)
            require(ec_is_on_curve(res, p, b), "Invalid [k]P result")
            arb_cases.append(
                {
                    "k": hex48(k),
                    "p": serialize_point(base_pt),
                    "result": serialize_point(res),
                }
            )

    # 6. Pre-Stage-3 Schnorr-shaped linear combinations: R = [s]G + [-e mod n]P
    schnorr_eq_cases = []
    for counter in range(6):
        d_priv = (derive_uint384(seed_label, "schnorr_d", counter) % (n - 1)) + 1
        pub_raw = ec_mul(d_priv, g, p)
        require(pub_raw is not None, "Expected finite pubkey")
        if pub_raw[1] & 1:
            d_priv = n - d_priv
            pub_even = (pub_raw[0], p - pub_raw[1])
        else:
            pub_even = pub_raw
        k_nonce = (derive_uint384(seed_label, "schnorr_k", counter) % (n - 1)) + 1
        r_pt = ec_mul(k_nonce, g, p)
        require(r_pt is not None, "Expected finite R")
        if r_pt[1] & 1:
            k_nonce = n - k_nonce
            r_pt = (r_pt[0], p - r_pt[1])
        e_chal = derive_uint384(seed_label, "schnorr_e", counter) % n
        s_val = (k_nonce + e_chal * d_priv) % n
        # Independent check: [s]G + [-e]P == R
        computed = ec_add(ec_mul(s_val, g, p), ec_mul((-e_chal) % n, pub_even, p), p)
        require(computed == r_pt, "Schnorr linear combination mismatch")
        schnorr_eq_cases.append(
            {
                "s": hex48(s_val),
                "e": hex48(e_chal),
                "pubkeyX": hex48(pub_even[0]),
                "result": serialize_point(computed),
            }
        )

    # Include an infinity cancellation case: s = e * d (mod n) => [s]G + [-e]P == infinity.
    d_inf = 5
    pub_inf = ec_mul(d_inf, g, p)
    require(pub_inf is not None, "Expected finite pub_inf")
    if pub_inf[1] & 1:
        d_inf = n - d_inf
        pub_inf = (pub_inf[0], p - pub_inf[1])
    e_inf = 123456789
    s_inf = (e_inf * d_inf) % n
    inf_check = ec_add(ec_mul(s_inf, g, p), ec_mul((-e_inf) % n, pub_inf, p), p)
    require(inf_check is None, "Expected infinity cancellation case")
    schnorr_eq_cases.append(
        {
            "s": hex48(s_inf),
            "e": hex48(e_inf),
            "pubkeyX": hex48(pub_inf[0]),
            "result": serialize_point(None),
        }
    )

    return {
        "profile": name,
        "generator": "scripts/generate-stage2-vectors.py",
        "seed": seed_label,
        "liftX": lift_x_cases,
        "pointDoubling": doubling_cases,
        "pointAddition": addition_cases,
        "scalarMulGenerator": scalar_mul_gen,
        "scalarMulArbitrary": arb_cases,
        "schnorrLinearCombination": schnorr_eq_cases,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify Stage 2 point arithmetic test vectors.")
    parser.add_argument("--check", action="store_true", help="Verify committed fixtures and manifest without writing.")
    args = parser.parse_args(argv)
    check_mode = args.check
    root = Path(__file__).resolve().parent.parent
    vec_dir = root / "Tests" / "SwiftSecp384k1Tests" / "Vectors"
    manifest_path = vec_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    vectors_map = manifest.setdefault("vectors", {})

    for name, cfg in PROFILES.items():
        filename = f"stage2-{name}.json"
        payload = build_profile_vectors(name, cfg)
        content = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
        out_path = vec_dir / filename
        digest = hashlib.sha256(content).hexdigest()
        expected_entry = {
            "profile": name,
            "source": "in-repo-clean-room-python:scripts/generate-stage2-vectors.py",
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
            f"Wrote {filename}: {len(payload['liftX'])} liftX, "
            f"{len(payload['pointDoubling'])} dbl, "
            f"{len(payload['pointAddition'])} add, "
            f"{len(payload['scalarMulGenerator'])} mulG, "
            f"{len(payload['scalarMulArbitrary'])} mulP, "
            f"{len(payload['schnorrLinearCombination'])} schnorrEq (sha256={digest[:16]}...)"
        )

    if check_mode:
        print("Verified Stage 2 fixtures match scripts/generate-stage2-vectors.py byte-for-byte.")
        return 0

    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
