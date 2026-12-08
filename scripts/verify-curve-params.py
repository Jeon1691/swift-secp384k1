#!/usr/bin/env python3
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
"""Independently verify both pinned secp384k1 profiles (Roasbeef & callebtc) and full CurveSpec.swift parity."""

import hashlib
from math import isqrt
from pathlib import Path
import random
import re
import sys

PROFILES = {
    "RoasbeefSecp384k1": {
        "repo": "https://github.com/Roasbeef/secp384k1",
        "commit": "b6cb6510c1d1a0613d27fbaf805a49e9012e4cb8",
        "license": None,
        "curve_id": "urn:swift-secp384k1:curve:roasbeef-secp384k1-b6cb651",
        "encoding_profile": "roasbeef-secp384k1-schnorr-sha384-xonly-v0",
        "aux_tag": "secp384k1/aux",
        "nonce_tag": "secp384k1/nonce",
        "challenge_tag": "secp384k1/challenge",
        "a": 0,
        "b": 7,
        "cofactor": 1,
        "c": 225_114_369,
        "c_bits": 28,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE267AD6B9071C17330362EA374CBD1D5136432C91592E0C71,
        "gx": 1,
        "gy": 0x74CA6FBA6612E219B7E2E1100CA93B9CA808C90A692DF81D671C842FCEEAED9422614BEE9AECE32569BD9F8E6EEF0065,
        "gy_odd": True,
        "leading_ones": 356,
        "sqrt_tail": 0x00A541C0,
        "sqrt_tail_bits": 26,
        "inv_tail": 0x029506FD,
        "inv_tail_bits": 28,
        "nums_gen_tag": None,
        "glv_beta": 0x7096ECCEFA2057C85292100CF31E330D82BA2E5A7FA3ED0D44A178F27282F01B4B1AC1A17616E57647A1CF30EFA78CFC,
        "glv_lambda": 0x1ED8C9E3EE45B84875020EEA10BAB47A8688231FF136628392FCFBFE630B58519D3A4D5BD879C1D4C5C7F45BB95B0608,
        "glv_minus_b1": 0x706E83756048D046513EE92DF4188392689EC0FEA9EFBFFD,
        "glv_b2": 0x124F9D65E2C965C89A6EDFF7B53ADB320992DCA36A1AB5D45,
        "glv_g1_low": 0x24F9D65E2C965C89A6EDFF7B53ADB320992DCA36A1AB5D471DEA021D9BCB899E0209E3A8E9B2E219D7F02ECCD22AD27F,
        "glv_g2": 0x706E83756048D046513EE92DF4188392689EC0FEA9EFBFFDCFF6AC6F097674C092697AA13ADF9D13033B6603E77D3BD8,
        "field_mod_inv_2pow60": 0x061D41119039F8FF,
    },
    "CallebtcSecp384k1": {
        "repo": "https://github.com/callebtc/secp384k1",
        "commit": "5ec157929d09afa74906572a656eaaa05d9553a0",
        "license": "MIT",
        "curve_id": "urn:swift-secp384k1:curve:callebtc-secp384k1-5ec1579",
        "encoding_profile": "callebtc-secp384k1-bip0340-384-xonly-v0",
        "aux_tag": "BIP0340-384/aux",
        "nonce_tag": "BIP0340-384/nonce",
        "challenge_tag": "BIP0340-384/challenge",
        "a": 0,
        "b": 10,
        "cofactor": 1,
        "c": 25_454_517,
        "c_bits": 25,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE86E734718D057D608E6711619496B4993B7DDDC71B3D1467,
        "gx": 0xA7B1E206F9D3D7F8A4F19DE3DE57A6692A6877201701C7AF742DE371BCBBA9C4E77634F3FF4AD0C4A2BA9C395C21B3B7,
        "gy": 0xB0E851823F76687991BEF698CF98C23C01A852AF26FF38E5FB3BF83731A9AE40599818792CF1A1952592789CA35E1ABC,
        "gy_odd": False,
        "leading_ones": 359,
        "sqrt_tail": 0x001EE613,
        "sqrt_tail_bits": 23,
        "inv_tail": 0x007B9849,
        "inv_tail_bits": 25,
        "nums_gen_tag": b"secp384k1 generator:2",
        "glv_beta": 0x02AAA395B09700F3928AA57CAB67BE97120365C169D5AD0E8E409141EBE7417A3AE2E1AD5600A3B020D19BA6DDF2793D,
        "glv_lambda": 0x9BE8188DAD3436D74956F329AD0C944F49B112C6432D62D77F98F61E215654BA19124379E9B489C46438BF2EB0950C9E,
        "glv_minus_b1": 0x589296D11419B893CC2A8DF72F0B0F817A1E78F7064386A5,
        "glv_b2": 0x1208634BD5EE0CA0BA56E60A73C5E3BE54A63A941DCFAFD3E,
        "glv_g1_low": 0x208634BD5EE0CA0BA56E60A73C5E3BE54A63A941DCFAFD3FA90195AACA5373A8A7F7A4846CF1B28DB8E2E92E22AEC4B4,
        "glv_g2": 0x589296D11419B893CC2A8DF72F0B0F817A1E78F7064386A58278744590E329A67F37EF7ADC72ED42055B165F78A37A92,
        "field_mod_inv_2pow60": 0x0F2954B7E1117163,
    },
}


def require(condition: bool, message: str) -> None:
    if not condition:
        print(f"ERROR: {message}", file=sys.stderr)
        raise SystemExit(1)


def _miller_rabin_witness(base: int, d: int, s: int, value: int) -> bool:
    x = pow(base, d, value)
    if x == 1 or x == value - 1:
        return True
    for _ in range(s - 1):
        x = (x * x) % value
        if x == value - 1:
            return True
    return False


def is_probable_prime(value: int, rounds: int = 40) -> bool:
    """Deterministic small-prime trial division plus seeded 40-round Miller-Rabin check."""
    if value < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97)
    for sp in small_primes:
        if value == sp:
            return True
        if value % sp == 0:
            return False

    d = value - 1
    s = 0
    while (d & 1) == 0:
        d >>= 1
        s += 1

    rng = random.Random(0x384C0FFEE)
    bases = list(small_primes[:12]) + [rng.randrange(2, value - 2) for _ in range(rounds - 12)]
    return all(_miller_rabin_witness(base, d, s, value) for base in bases)


def ec_add(pt1: tuple[int, int] | None, pt2: tuple[int, int] | None, p: int) -> tuple[int, int] | None:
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


def ec_mul(k: int, point: tuple[int, int], p: int) -> tuple[int, int] | None:
    acc: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k > 0:
        if k & 1:
            acc = ec_add(acc, addend, p)
        addend = ec_add(addend, addend, p)
        k >>= 1
    return acc


def trial_factor_smooth_part(val: int, bound: int = 100_000) -> tuple[int, int]:
    """Factor out every prime <= bound; guarantees every prime divisor of returned `rem` is > bound."""
    rem = val
    d = 2
    while d <= bound and d * d <= rem:
        while rem % d == 0:
            rem //= d
        d += 1 if d == 2 else 2
    if 1 < rem <= bound:
        rem = 1
    return val // rem, rem


def parse_enum_block(source: str, enum_name: str) -> str:
    enum_marker = f"public enum {enum_name}: Secp384k1InternalProfile"
    enum_pos = source.find(enum_marker)
    require(enum_pos >= 0, f"Could not locate `{enum_marker}` in CurveSpec.swift")
    brace_start = source.find("{", enum_pos)
    require(brace_start >= 0, f"Could not locate body for `{enum_name}`")
    depth = 0
    for idx in range(brace_start, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[brace_start:idx + 1]
    require(False, f"Unterminated enum body for `{enum_name}`")
    return ""


def parse_swift_limbs(block: str, field_name: str) -> int:
    pattern = re.compile(rf"{field_name}:\s*UInt384Limbs\((.*?)\)", re.DOTALL)
    match = pattern.search(block)
    require(match is not None, f"Could not locate `{field_name}` in CurveSpec.swift")
    body = match.group(1)
    value = 0
    for idx in range(6):
        limb_match = re.search(rf"l{idx}:\s*(0x[0-9a-fA-F_]+)", body)
        require(limb_match is not None, f"Missing limb l{idx} in `{field_name}`")
        limb = int(limb_match.group(1).replace("_", ""), 16)
        value |= limb << (64 * idx)
    return value


def parse_swift_string(block: str, field_name: str) -> str | None:
    nil_match = re.search(rf"{field_name}:\s*nil\b", block)
    if nil_match:
        return None
    match = re.search(rf'{field_name}:\s*"([^"]*)"', block)
    require(match is not None, f"Could not locate string field `{field_name}` in CurveSpec.swift")
    return match.group(1)


def parse_swift_int(block: str, field_name: str) -> int:
    match = re.search(rf"{field_name}:\s*(0x[0-9a-fA-F_]+|[0-9_]+)", block)
    require(match is not None, f"Could not locate integer field `{field_name}` in CurveSpec.swift")
    raw = match.group(1).replace("_", "")
    return int(raw, 16) if raw.startswith("0x") else int(raw, 10)


def verify_profile(enum_name: str, cfg: dict, spec_source: str) -> None:
    c = cfg["c"]
    p = (1 << 384) - c
    b = cfg["b"]
    n = cfg["n"]
    comp = (1 << 384) - n
    gx = cfg["gx"]
    gy = cfg["gy"]

    require(p.bit_length() == 384, f"{enum_name}: p must be 384 bits")
    require(n.bit_length() == 384, f"{enum_name}: n must be 384 bits")
    require(n < p, f"{enum_name}: expected n < p")
    require(p % 12 == 7, f"{enum_name}: expected p == 7 mod 12")
    require(c.bit_length() == cfg["c_bits"], f"{enum_name}: unexpected c bit length")
    require(c < (1 << 28), f"{enum_name}: fieldFoldConstant must satisfy c < 2^28")
    require(comp.bit_length() == 193, f"{enum_name}: expected 193-bit 2^384 - n")
    require((comp >> 192) == 1, f"{enum_name}: expected scalarComplement l3 == 1 and l4 == l5 == 0")

    # Independent Miller-Rabin primality checks (40 rounds)
    require(is_probable_prime(p, 40), f"{enum_name}: p failed 40-round Miller-Rabin")
    require(is_probable_prime(n, 40), f"{enum_name}: n failed 40-round Miller-Rabin")

    # Trace, Hasse interval uniqueness (proving #E = n and cofactor h = 1), and twist order
    trace = p + 1 - n
    two_sqrt_p = 2 * isqrt(p) + 1
    require(abs(trace) <= two_sqrt_p, f"{enum_name}: n outside Hasse interval")
    require(n > 2 * two_sqrt_p, f"{enum_name}: n is not unique multiple in Hasse interval (cannot infer h=1)")
    require(trace != 0 and trace != 1 and p % trace != 0, f"{enum_name}: supersingular or anomalous curve")

    twist_order = p + 1 + trace
    require(twist_order % 3 == 0, f"{enum_name}: twist order must be divisible by 3")
    q_twist = twist_order // 3
    require(q_twist.bit_length() == 383, f"{enum_name}: expected 383-bit twist prime")
    require(is_probable_prime(q_twist, 40), f"{enum_name}: q_twist failed 40-round Miller-Rabin")
    require(q_twist > 2 * two_sqrt_p, f"{enum_name}: q_twist not unique multiple in Hasse interval")

    # Provable MOV embedding-degree lower bound > 100,000 on both E(Fp) and E'(Fp)
    for mod in (n, q_twist):
        smooth, cof = trial_factor_smooth_part(mod - 1, bound=100_000)
        require(cof > 100_000, f"{enum_name}: cofactor too small after trial factoring")
        require(pow(p, mod - 1, mod) == 1, f"{enum_name}: Fermat check failed")
        require(pow(p, smooth, mod) != 1, f"{enum_name}: small MOV embedding degree detected")

    # Generator checks and unreduced [n]G = infinity
    require(0 <= gx < p and 0 <= gy < p, f"{enum_name}: G coordinates out of range")
    require(pow(gy, 2, p) == (pow(gx, 3, p) + b) % p, f"{enum_name}: G not on y^2 = x^3 + {b}")
    require(bool(gy & 1) == cfg["gy_odd"], f"{enum_name}: unexpected Gy parity")
    if cfg["nums_gen_tag"] is not None:
        expected_gx = int.from_bytes(hashlib.sha384(cfg["nums_gen_tag"]).digest(), "big")
        require(gx == expected_gx, f"{enum_name}: NUMS generator hash mismatch")
    else:
        sqrt8 = pow(8, (p + 1) // 4, p)
        require(gy == min(sqrt8, p - sqrt8), f"{enum_name}: Gy must equal min(sqrt(8), p - sqrt(8))")

    gen = (gx, gy)
    require(ec_mul(n, gen, p) is None, f"{enum_name}: [n]G must equal infinity")
    require(ec_mul(n - 1, gen, p) == (gx, p - gy), f"{enum_name}: [n-1]G must equal -G")

    # Exponent chain identities for sqrt and Fermat inverse (and maximality of leading ones)
    ones = (1 << cfg["leading_ones"]) - 1
    require((p + 1) // 4 == (ones << cfg["sqrt_tail_bits"]) + cfg["sqrt_tail"], f"{enum_name}: sqrt tail mismatch")
    require((p - 2) == (ones << cfg["inv_tail_bits"]) + cfg["inv_tail"], f"{enum_name}: inverse tail mismatch")
    require(cfg["sqrt_tail"] < (1 << cfg["sqrt_tail_bits"]), f"{enum_name}: sqrt tail overflows bit width")
    require(cfg["inv_tail"] < (1 << cfg["inv_tail_bits"]), f"{enum_name}: inverse tail overflows bit width")

    # Confirm x = 4 lifts on this curve (regression proof of why compile-time profile isolation is required)
    rhs4 = (pow(4, 3, p) + b) % p
    y4 = pow(rhs4, (p + 1) // 4, p)
    require(pow(y4, 2, p) == rhs4, f"{enum_name}: expected x=4 cross-curve lift check to hold")

    # Verify Stage 4 GLV endomorphism, short lattice basis, 576-bit Babai constants, and safegcd p^-1 mod 2^60
    beta = cfg["glv_beta"]
    lam = cfg["glv_lambda"]
    minus_b1 = cfg["glv_minus_b1"]
    b2 = cfg["glv_b2"]
    a1 = b2 - minus_b1
    b1 = -minus_b1
    a2 = minus_b1
    require(1 < beta < p and (beta * beta + beta + 1) % p == 0, f"{enum_name}: invalid GLV beta")
    require(1 < lam < n and (lam * lam + lam + 1) % n == 0, f"{enum_name}: invalid GLV lambda")
    require(0 < minus_b1 < (1 << 192), f"{enum_name}: glvMinusB1 out of 192-bit range")
    require(0 < b2 < (1 << 193), f"{enum_name}: glvB2 out of 193-bit range")
    require(ec_mul(lam, gen, p) == ((beta * gx) % p, gy), f"{enum_name}: phi(G) != [lambda]G")
    require((a1 + b1 * lam) % n == 0 and (a2 + b2 * lam) % n == 0, f"{enum_name}: GLV lattice relation failed")
    require(a1 * b2 - b1 * a2 == n, f"{enum_name}: GLV lattice determinant != n")
    # Exact analytical bound including 576-bit Babai rounding error (|eps_i| < 0.5 + 2^-193):
    require((abs(a1) + abs(a2)) // 2 + 2 < (1 << 192), f"{enum_name}: GLV |k1| bound >= 2^192")
    require((abs(b1) + abs(b2)) // 2 + 2 < (1 << 192), f"{enum_name}: GLV |k2| bound >= 2^192")
    expected_g1 = ((b2 << 576) + n // 2) // n
    expected_g2 = ((minus_b1 << 576) + n // 2) // n
    require(expected_g1 == (1 << 384) + cfg["glv_g1_low"], f"{enum_name}: glvG1Low mismatch")
    require(expected_g2 == cfg["glv_g2"], f"{enum_name}: glvG2 mismatch")
    require(0 < cfg["field_mod_inv_2pow60"] < (1 << 60), f"{enum_name}: fieldModInv2Pow60 out of 60-bit range")
    require((p * cfg["field_mod_inv_2pow60"]) & ((1 << 60) - 1) == 1, f"{enum_name}: fieldModInv2Pow60 invalid")
    # Verify Wuille half-delta divsteps2 bound for 384-bit moduli fits within 15 x 60 = 900 divsteps
    wuille_bound_384 = (45907 * 384 + 26313) // 19929
    require(wuille_bound_384 == 885 and 15 * 60 >= wuille_bound_384, f"{enum_name}: safegcd bound mismatch")

    # Verify EVERY field in CurveSpec.swift matches bit-for-bit
    block = parse_enum_block(spec_source, enum_name)
    require(parse_swift_string(block, "upstreamRepository") == cfg["repo"], f"{enum_name}: upstreamRepository mismatch")
    require(parse_swift_string(block, "upstreamCommit") == cfg["commit"], f"{enum_name}: upstreamCommit mismatch")
    require(parse_swift_string(block, "upstreamLicense") == cfg["license"], f"{enum_name}: upstreamLicense mismatch")
    require(parse_swift_string(block, "curveIdentifier") == cfg["curve_id"], f"{enum_name}: curveIdentifier mismatch")
    require(parse_swift_string(block, "encodingProfile") == cfg["encoding_profile"], f"{enum_name}: encodingProfile mismatch")
    require(parse_swift_string(block, "auxTag") == cfg["aux_tag"], f"{enum_name}: auxTag mismatch")
    require(parse_swift_string(block, "nonceTag") == cfg["nonce_tag"], f"{enum_name}: nonceTag mismatch")
    require(parse_swift_string(block, "challengeTag") == cfg["challenge_tag"], f"{enum_name}: challengeTag mismatch")
    require(parse_swift_int(block, "a") == cfg["a"], f"{enum_name}: a mismatch")
    require(parse_swift_int(block, "b") == cfg["b"], f"{enum_name}: b mismatch")
    require(parse_swift_int(block, "cofactor") == cfg["cofactor"], f"{enum_name}: cofactor mismatch")
    require(parse_swift_int(block, "fieldFoldConstant") == c, f"{enum_name}: fieldFoldConstant mismatch")
    require(parse_swift_limbs(block, "fieldModulus") == p, f"{enum_name}: fieldModulus mismatch")
    require(parse_swift_limbs(block, "groupOrder") == n, f"{enum_name}: groupOrder mismatch")
    require(parse_swift_limbs(block, "scalarComplement") == comp, f"{enum_name}: scalarComplement mismatch")
    require(parse_swift_limbs(block, "generatorX") == gx, f"{enum_name}: generatorX mismatch")
    require(parse_swift_limbs(block, "generatorY") == gy, f"{enum_name}: generatorY mismatch")
    require(parse_swift_int(block, "leadingOneBitCount") == cfg["leading_ones"], f"{enum_name}: leadingOneBitCount mismatch")
    require(parse_swift_int(block, "sqrtExponentTail") == cfg["sqrt_tail"], f"{enum_name}: sqrtExponentTail mismatch")
    require(parse_swift_int(block, "sqrtExponentTailBits") == cfg["sqrt_tail_bits"], f"{enum_name}: sqrtExponentTailBits mismatch")
    require(parse_swift_int(block, "inverseExponentTail") == cfg["inv_tail"], f"{enum_name}: inverseExponentTail mismatch")
    require(parse_swift_int(block, "inverseExponentTailBits") == cfg["inv_tail_bits"], f"{enum_name}: inverseExponentTailBits mismatch")
    require(parse_swift_limbs(block, "glvBeta") == beta, f"{enum_name}: glvBeta mismatch")
    require(parse_swift_limbs(block, "glvLambda") == lam, f"{enum_name}: glvLambda mismatch")
    require(parse_swift_limbs(block, "glvMinusB1") == minus_b1, f"{enum_name}: glvMinusB1 mismatch")
    require(parse_swift_limbs(block, "glvB2") == b2, f"{enum_name}: glvB2 mismatch")
    require(parse_swift_limbs(block, "glvG1Low") == cfg["glv_g1_low"], f"{enum_name}: glvG1Low mismatch")
    require(parse_swift_limbs(block, "glvG2") == cfg["glv_g2"], f"{enum_name}: glvG2 mismatch")
    require(parse_swift_int(block, "fieldModInv2Pow60") == cfg["field_mod_inv_2pow60"], f"{enum_name}: fieldModInv2Pow60 mismatch")


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    spec_source = (root / "Sources" / "SwiftSecp384k1" / "CurveSpec.swift").read_text(encoding="utf-8")

    for enum_name, cfg in PROFILES.items():
        verify_profile(enum_name, cfg, spec_source)

    print(
        "Verified RoasbeefSecp384k1 (b=7) and CallebtcSecp384k1 (b=10): "
        "40-round Miller-Rabin, Hasse uniqueness (h=1, h'=3), [n]G=inf, MOV>10^5, "
        "GLV endomorphism/Babai lattice (<2^192), safegcd p^-1 mod 2^60 & 885/900 bound, "
        "and full field-by-field CurveSpec.swift parity."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
