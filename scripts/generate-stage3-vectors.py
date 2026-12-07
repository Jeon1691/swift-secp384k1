#!/usr/bin/env python3
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
"""Generate deterministic clean-room Stage 3 SHA-384 & Schnorr verification vectors in pure Python."""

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
        "aux_tag": "secp384k1/aux",
        "nonce_tag": "secp384k1/nonce",
        "challenge_tag": "secp384k1/challenge",
        "seed": "swift-secp384k1:stage3:roasbeef:v1",
    },
    "callebtc": {
        "c": 25_454_517,
        "b": 10,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE86E734718D057D608E6711619496B4993B7DDDC71B3D1467,
        "gx": 0xA7B1E206F9D3D7F8A4F19DE3DE57A6692A6877201701C7AF742DE371BCBBA9C4E77634F3FF4AD0C4A2BA9C395C21B3B7,
        "gy": 0xB0E851823F76687991BEF698CF98C23C01A852AF26FF38E5FB3BF83731A9AE40599818792CF1A1952592789CA35E1ABC,
        "aux_tag": "BIP0340-384/aux",
        "nonce_tag": "BIP0340-384/nonce",
        "challenge_tag": "BIP0340-384/challenge",
        "seed": "swift-secp384k1:stage3:callebtc:v1",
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


def bytes48(val: int) -> bytes:
    require(0 <= val <= MAX_384, f"bytes48 value out of range: {val}")
    return val.to_bytes(48, "big")


def derive_uint384(seed_label: str, domain: str, counter: int) -> int:
    h0 = hashlib.sha256(f"{seed_label}:{domain}:{counter}:0".encode("utf-8")).digest()
    h1 = hashlib.sha256(f"{seed_label}:{domain}:{counter}:1".encode("utf-8")).digest()
    return int.from_bytes(h0 + h1[:16], "big")


def tagged_hash_384(tag: str, *parts: bytes) -> bytes:
    tag_hash = hashlib.sha384(tag.encode("utf-8")).digest()
    h = hashlib.sha384()
    h.update(tag_hash)
    h.update(tag_hash)
    for part in parts:
        h.update(part)
    return h.digest()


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


def ec_lift_x(x: int, p: int, b: int) -> tuple[int, int] | None:
    rhs = (pow(x, 3, p) + b) % p
    y = pow(rhs, (p + 1) // 4, p)
    if (y * y) % p != rhs:
        return None
    if y & 1:
        y = p - y
    return (x, y)


def schnorr_sign(cfg: dict, seckey: int, msg: bytes, aux: bytes | None = None) -> tuple[bytes, bytes]:
    """Clean-room BIP-340-style 384-bit Schnorr signer matching ADR-001."""
    p = R - cfg["c"]
    n = cfg["n"]
    g = (cfg["gx"], cfg["gy"])
    require(1 <= seckey < n, "seckey out of range")
    pub_raw = ec_mul(seckey, g, p)
    require(pub_raw is not None, "pubkey infinity")
    d = n - seckey if (pub_raw[1] & 1) else seckey
    px = bytes48(pub_raw[0])

    aux48 = bytes(48) if aux is None else aux
    require(len(aux48) == 48, "aux must be 48 bytes")
    t_mask = tagged_hash_384(cfg["aux_tag"], aux48)
    d_bytes = bytes48(d)
    masked = bytes(a ^ b for a, b in zip(d_bytes, t_mask))

    rand_bytes = tagged_hash_384(cfg["nonce_tag"], masked, px, msg)
    k0 = int.from_bytes(rand_bytes, "big") % n
    require(k0 != 0, "zero nonce")
    r_pt = ec_mul(k0, g, p)
    require(r_pt is not None, "nonce point infinity")
    k = n - k0 if (r_pt[1] & 1) else k0
    rx = bytes48(r_pt[0])

    e = int.from_bytes(tagged_hash_384(cfg["challenge_tag"], rx, px, msg), "big") % n
    s = (k + e * d) % n
    sig = rx + bytes48(s)
    require(schnorr_verify(cfg, px, msg, sig), "self-verify failed on signed vector")
    return px, sig


def schnorr_verify(cfg: dict, pubkey_bytes: bytes, msg: bytes, sig_bytes: bytes) -> bool:
    p = R - cfg["c"]
    n = cfg["n"]
    b = cfg["b"]
    g = (cfg["gx"], cfg["gy"])
    if len(pubkey_bytes) != 48 or len(sig_bytes) != 96:
        return False
    px_int = int.from_bytes(pubkey_bytes, "big")
    if px_int >= p:
        return False
    pub_pt = ec_lift_x(px_int, p, b)
    if pub_pt is None:
        return False
    r_bytes = sig_bytes[:48]
    s_bytes = sig_bytes[48:]
    r_int = int.from_bytes(r_bytes, "big")
    s_int = int.from_bytes(s_bytes, "big")
    if r_int >= p or s_int >= n:
        return False
    e = int.from_bytes(tagged_hash_384(cfg["challenge_tag"], r_bytes, pubkey_bytes, msg), "big") % n
    r_pt = ec_add(ec_mul(s_int, g, p), ec_mul((-e) % n, pub_pt, p), p)
    if r_pt is None:
        return False
    return (r_pt[1] & 1) == 0 and r_pt[0] == r_int


def build_sha384_vectors() -> dict:
    # Standard NIST/FIPS 180-4 inputs plus exact 128-byte block & padding boundary lengths.
    nist_cases = [
        ("nist-empty", b""),
        ("nist-abc", b"abc"),
        (
            "nist-112-byte-multiblock",
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
            b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        ),
    ]
    boundary_lengths = [1, 47, 48, 95, 96, 110, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 1024]
    cases = []
    for label, payload in nist_cases:
        cases.append(
            {
                "label": label,
                "messageHex": payload.hex(),
                "digest": hashlib.sha384(payload).hexdigest(),
            }
        )
    for length in boundary_lengths:
        payload = bytes(((i * 37 + 13) & 0xFF) for i in range(length))
        cases.append(
            {
                "label": f"boundary-len-{length}",
                "messageHex": payload.hex(),
                "digest": hashlib.sha384(payload).hexdigest(),
            }
        )

    tagged_cases = []
    for profile_name, cfg in PROFILES.items():
        tag = cfg["challenge_tag"]
        tag_hash = hashlib.sha384(tag.encode("utf-8")).digest()
        prefix96 = tag_hash + tag_hash
        for msg_label, msg in (
            ("empty", b""),
            ("32-bytes", bytes(range(32))),
            ("112-bytes", bytes(((i * 19 + 5) & 0xFF) for i in range(112))),
            ("128-bytes", bytes(((i * 29 + 7) & 0xFF) for i in range(128))),
        ):
            tagged_cases.append(
                {
                    "profile": profile_name,
                    "tag": tag,
                    "prefix96": prefix96.hex(),
                    "label": f"{profile_name}-{msg_label}",
                    "payloadHex": msg.hex(),
                    "digest": tagged_hash_384(tag, msg).hex(),
                }
            )

    return {
        "profile": "sha384-common",
        "generator": "scripts/generate-stage3-vectors.py",
        "seed": "swift-secp384k1:stage3:sha384:v1",
        "sha384Cases": cases,
        "taggedHashCases": tagged_cases,
    }


def build_schnorr_vectors(name: str, cfg: dict, other_cfg: dict) -> dict:
    p = R - cfg["c"]
    n = cfg["n"]
    g = (cfg["gx"], cfg["gy"])
    seed_label = cfg["seed"]

    valid_specs: list[tuple[str, int, bytes, bytes | None]] = [
        ("generator-d1-empty-msg", 1, b"", None),
        ("generator-d1-abc-msg", 1, b"abc", None),
        ("seckey-n-minus-1-empty-msg", n - 1, b"", None),
        ("seckey-2-48b-msg", 2, bytes(range(48)), None),
        # Protocol-relative SHA-384 boundaries: 96 (prefix) + 48 (r) + 48 (pk) = 192 bytes precede msg,
        # so msg lengths 47/48 straddle 239/240 (padding split) and 63/64 straddle 255/256 (block split).
        ("seckey-2-47b-proto-pad-boundary", 2, bytes(((i * 7 + 1) & 0xFF) for i in range(47)), None),
        ("seckey-2-63b-proto-block-boundary", 2, bytes(((i * 7 + 2) & 0xFF) for i in range(63)), None),
        ("seckey-2-64b-proto-block-boundary", 2, bytes(((i * 7 + 3) & 0xFF) for i in range(64)), None),
        ("seckey-3-111b-pad-boundary", 3, bytes(((i * 11 + 3) & 0xFF) for i in range(111)), None),
        ("seckey-5-112b-pad-boundary", 5, bytes(((i * 13 + 7) & 0xFF) for i in range(112)), None),
        ("seckey-7-127b-pad-boundary", 7, bytes(((i * 17 + 9) & 0xFF) for i in range(127)), None),
        ("seckey-9-128b-pad-boundary", 9, bytes(((i * 23 + 1) & 0xFF) for i in range(128)), None),
        (
            "seckey-half-n-256b-with-aux",
            (n - 1) // 2,
            bytes(((i * 41 + 5) & 0xFF) for i in range(256)),
            bytes48(derive_uint384(seed_label, "aux", 0)),
        ),
    ]
    for counter in range(5):
        sk = (derive_uint384(seed_label, "seckey", counter) % (n - 1)) + 1
        msg_len = (counter + 1) * 37
        msg = bytes(((i * (counter + 3) + 17) & 0xFF) for i in range(msg_len))
        aux = bytes48(derive_uint384(seed_label, "aux", counter + 1)) if (counter % 2 == 0) else None
        valid_specs.append((f"deterministic-{counter}", sk, msg, aux))

    valid_vectors = []
    for label, sk, msg, aux in valid_specs:
        px, sig = schnorr_sign(cfg, sk, msg, aux)
        valid_vectors.append(
            {
                "label": label,
                "publicKey": px.hex(),
                "messageHex": msg.hex(),
                "signature": sig.hex(),
                "expected": True,
            }
        )

    # Build targeted adversarial / rejection vectors.
    base_sk = (derive_uint384(seed_label, "adv_sk", 0) % (n - 1)) + 1
    base_msg = b"swift-secp384k1 adversarial test message"
    base_px, base_sig = schnorr_sign(cfg, base_sk, base_msg, None)
    base_r_bytes = base_sig[:48]
    base_s_bytes = base_sig[48:]
    base_s_int = int.from_bytes(base_s_bytes, "big")

    invalid_vectors = []

    def add_invalid(label: str, pk_b: bytes, msg_b: bytes, sig_b: bytes, reason: str) -> None:
        require(not schnorr_verify(cfg, pk_b, msg_b, sig_b), f"Expected invalid vector to fail: {label}")
        invalid_vectors.append(
            {
                "label": label,
                "reason": reason,
                "publicKey": pk_b.hex(),
                "messageHex": msg_b.hex(),
                "signature": sig_b.hex(),
                "expected": False,
            }
        )

    # 1. Wrong message (1-bit flip & empty)
    flipped_msg = bytearray(base_msg)
    flipped_msg[0] ^= 0x01
    add_invalid("wrong-message-bitflip", base_px, bytes(flipped_msg), base_sig, "wrong-message")
    add_invalid("wrong-message-empty", base_px, b"", base_sig, "wrong-message")

    # 2. Wrong valid public key
    other_px, _ = schnorr_sign(cfg, 2, base_msg, None)
    require(other_px != base_px, "Expected distinct pubkey")
    add_invalid("wrong-public-key", other_px, base_msg, base_sig, "wrong-public-key")

    # 3. 1-bit flip in r, 1-bit flip in s, negated s
    flip_r = bytearray(base_sig)
    flip_r[47] ^= 0x01
    add_invalid("sig-r-bitflip", base_px, base_msg, bytes(flip_r), "modified-r")

    flip_s = bytearray(base_sig)
    flip_s[95] ^= 0x01
    add_invalid("sig-s-bitflip", base_px, base_msg, bytes(flip_s), "modified-s")

    neg_s_sig = base_r_bytes + bytes48((-base_s_int) % n)
    add_invalid("sig-s-negated", base_px, base_msg, neg_s_sig, "negated-s")

    # 4. Odd affine R.y forgery: same R.x (passes Jacobian X == r*Z^2!), fails ONLY on odd R.y.
    pub_raw = ec_mul(base_sk, g, p)
    require(pub_raw is not None, "base pubkey infinity")
    d_even = n - base_sk if (pub_raw[1] & 1) else base_sk
    k_odd = 42
    r_pt_odd = ec_mul(k_odd, g, p)
    require(r_pt_odd is not None, "k_odd point infinity")
    if (r_pt_odd[1] & 1) == 0:
        k_odd = n - k_odd
        r_pt_odd = (r_pt_odd[0], p - r_pt_odd[1])
    require((r_pt_odd[1] & 1) == 1, "expected odd R.y")
    rx_odd = bytes48(r_pt_odd[0])
    e_odd = int.from_bytes(tagged_hash_384(cfg["challenge_tag"], rx_odd, base_px, base_msg), "big") % n
    s_odd = (k_odd + e_odd * d_even) % n
    # Confirm [s_odd]G - [e_odd]P == r_pt_odd (matching x, ODD y)
    check_odd = ec_add(ec_mul(s_odd, g, p), ec_mul((-e_odd) % n, (pub_raw[0], p - pub_raw[1] if (pub_raw[1] & 1) else pub_raw[1]), p), p)
    require(check_odd == r_pt_odd and (check_odd[1] & 1) == 1, "odd-R.y forgery construction failed")
    add_invalid("odd-affine-R-y-forgery", base_px, base_msg, rx_odd + bytes48(s_odd), "odd-R-y")

    # 5. Point-at-infinity R == infinity forgery: s = e * d_even (mod n) => [s]G - [e]P == infinity.
    e_inf = int.from_bytes(tagged_hash_384(cfg["challenge_tag"], base_r_bytes, base_px, base_msg), "big") % n
    s_inf = (e_inf * d_even) % n
    add_invalid("point-at-infinity-R", base_px, base_msg, base_r_bytes + bytes48(s_inf), "R-is-infinity")

    # 6. s == 0 (valid SchnorrSignature wire parse, must return false from verify)
    add_invalid("zero-s-scalar", base_px, base_msg, base_r_bytes + bytes(48), "zero-s")

    # 7. Out-of-range r >= p and s >= n
    add_invalid("r-equals-p", base_px, base_msg, bytes48(p) + base_s_bytes, "r-out-of-range")
    add_invalid("r-equals-max384", base_px, base_msg, bytes48(MAX_384) + base_s_bytes, "r-out-of-range")
    add_invalid("s-equals-n", base_px, base_msg, base_r_bytes + bytes48(n), "s-out-of-range")
    add_invalid("s-equals-p-minus-1", base_px, base_msg, base_r_bytes + bytes48(p - 1), "s-out-of-range")

    # 8. Invalid public keys (off-curve x = 0, out-of-range x = p)
    require(ec_lift_x(0, p, cfg["b"]) is None, "expected x=0 off-curve")
    add_invalid("pubkey-off-curve-zero", bytes(48), base_msg, base_sig, "pubkey-not-on-curve")
    add_invalid("pubkey-equals-p", bytes48(p), base_msg, base_sig, "pubkey-out-of-range")

    # 9. Wrong signature lengths (0, 95, 97)
    add_invalid("sig-empty", base_px, base_msg, b"", "invalid-sig-length")
    add_invalid("sig-len-95", base_px, base_msg, base_sig[:95], "invalid-sig-length")
    add_invalid("sig-len-97", base_px, base_msg, base_sig + b"\x00", "invalid-sig-length")

    # 10. Valid signature from the OTHER secp384k1 profile whose public key ALSO lifts on THIS curve
    #     (proving rejection occurs in hashing/group arithmetic, not merely key parsing).
    other_valid_px, other_valid_sig = schnorr_sign(other_cfg, 2, base_msg, None)
    other_px_int = int.from_bytes(other_valid_px, "big")
    require(
        other_px_int < p and ec_lift_x(other_px_int, p, cfg["b"]) is not None,
        f"{name}: expected seckey=2 other-profile pubkey to also lift on {name}",
    )
    add_invalid("cross-profile-liftable-signature", other_valid_px, base_msg, other_valid_sig, "cross-profile-liftable")

    # 10b. Generator-key signature from the other profile (non-residue on destination curve).
    other_gen_px, other_gen_sig = schnorr_sign(other_cfg, 1, base_msg, None)
    add_invalid("cross-profile-generator-signature", other_gen_px, base_msg, other_gen_sig, "cross-profile")

    # 11. Valid signature crafted with the OTHER profile's challenge tag on THIS curve must fail
    k_wrong_tag = 99
    r_wt = ec_mul(k_wrong_tag, g, p)
    require(r_wt is not None, "wrong-tag R infinity")
    if r_wt[1] & 1:
        k_wrong_tag = n - k_wrong_tag
        r_wt = (r_wt[0], p - r_wt[1])
    rx_wt = bytes48(r_wt[0])
    e_wt = int.from_bytes(tagged_hash_384(other_cfg["challenge_tag"], rx_wt, base_px, base_msg), "big") % n
    s_wt = (k_wrong_tag + e_wt * d_even) % n
    add_invalid("wrong-challenge-tag", base_px, base_msg, rx_wt + bytes48(s_wt), "wrong-challenge-tag")

    return {
        "profile": name,
        "generator": "scripts/generate-stage3-vectors.py",
        "seed": seed_label,
        "challengeTag": cfg["challenge_tag"],
        "validSignatures": valid_vectors,
        "invalidSignatures": invalid_vectors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify Stage 3 SHA-384 & Schnorr test vectors.")
    parser.add_argument("--check", action="store_true", help="Verify committed fixtures and manifest without writing.")
    args = parser.parse_args(argv)
    check_mode = args.check
    root = Path(__file__).resolve().parent.parent
    vec_dir = root / "Tests" / "SwiftSecp384k1Tests" / "Vectors"
    manifest_path = vec_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    vectors_map = manifest.setdefault("vectors", {})

    outputs: list[tuple[str, str, str, dict]] = [
        (
            "stage3-sha384.json",
            "sha384-common",
            "swift-secp384k1:stage3:sha384:v1",
            build_sha384_vectors(),
        ),
        (
            "stage3-roasbeef.json",
            "roasbeef",
            PROFILES["roasbeef"]["seed"],
            build_schnorr_vectors("roasbeef", PROFILES["roasbeef"], PROFILES["callebtc"]),
        ),
        (
            "stage3-callebtc.json",
            "callebtc",
            PROFILES["callebtc"]["seed"],
            build_schnorr_vectors("callebtc", PROFILES["callebtc"], PROFILES["roasbeef"]),
        ),
    ]

    for filename, profile_name, seed_label, payload in outputs:
        content = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
        out_path = vec_dir / filename
        digest = hashlib.sha256(content).hexdigest()
        expected_entry = {
            "profile": profile_name,
            "source": "in-repo-clean-room-python:scripts/generate-stage3-vectors.py",
            "seed": seed_label,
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
        print(f"Wrote {filename} (profile={profile_name}, sha256={digest[:16]}...)")

    if check_mode:
        print("Verified Stage 3 fixtures match scripts/generate-stage3-vectors.py byte-for-byte.")
        return 0

    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
