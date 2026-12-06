// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Fixed-size 384-bit unsigned integer stored internally as six little-endian 64-bit limbs.
///
/// Kept `internal` so limb representation and variable-time comparison helpers do not become
/// frozen public ABI while Stage 1-4 arithmetic evolves.
struct UInt384Limbs: Equatable, Hashable, Sendable {
    static let bitWidth = 384

    let l0: UInt64
    let l1: UInt64
    let l2: UInt64
    let l3: UInt64
    let l4: UInt64
    let l5: UInt64

    init(
        l0: UInt64,
        l1: UInt64,
        l2: UInt64,
        l3: UInt64,
        l4: UInt64,
        l5: UInt64
    ) {
        self.l0 = l0
        self.l1 = l1
        self.l2 = l2
        self.l3 = l3
        self.l4 = l4
        self.l5 = l5
    }

    /// Parses an exact 48-byte big-endian unsigned integer into little-endian 64-bit limbs.
    init<Bytes: Collection>(bigEndianBytes bytes: Bytes) throws where Bytes.Element == UInt8 {
        var raw: [UInt8] = []
        raw.reserveCapacity(CurveSpec.fieldByteCount)
        for byte in bytes {
            raw.append(byte)
        }
        guard raw.count == CurveSpec.fieldByteCount else {
            throw SwiftSecp384k1Error.invalidByteLength(expected: CurveSpec.fieldByteCount, actual: raw.count)
        }

        self.init(unchecked48BigEndianBytes: raw)
    }

    init(unchecked48BigEndianBytes raw: [UInt8]) {
        precondition(raw.count == CurveSpec.fieldByteCount)
        self.l5 = Self.loadBigEndianUInt64(raw, offset: 0)
        self.l4 = Self.loadBigEndianUInt64(raw, offset: 8)
        self.l3 = Self.loadBigEndianUInt64(raw, offset: 16)
        self.l2 = Self.loadBigEndianUInt64(raw, offset: 24)
        self.l1 = Self.loadBigEndianUInt64(raw, offset: 32)
        self.l0 = Self.loadBigEndianUInt64(raw, offset: 40)
    }

    /// Serializes the value as 48 big-endian bytes.
    var bigEndianBytes: [UInt8] {
        var output = [UInt8](repeating: 0, count: CurveSpec.fieldByteCount)
        Self.storeBigEndianUInt64(l5, into: &output, offset: 0)
        Self.storeBigEndianUInt64(l4, into: &output, offset: 8)
        Self.storeBigEndianUInt64(l3, into: &output, offset: 16)
        Self.storeBigEndianUInt64(l2, into: &output, offset: 24)
        Self.storeBigEndianUInt64(l1, into: &output, offset: 32)
        Self.storeBigEndianUInt64(l0, into: &output, offset: 40)
        return output
    }

    func isLessThan(_ other: Self) -> Bool {
        if l5 != other.l5 { return l5 < other.l5 }
        if l4 != other.l4 { return l4 < other.l4 }
        if l3 != other.l3 { return l3 < other.l3 }
        if l2 != other.l2 { return l2 < other.l2 }
        if l1 != other.l1 { return l1 < other.l1 }
        return l0 < other.l0
    }

    var isOdd: Bool {
        (l0 & 1) == 1
    }

    var isZero: Bool {
        (l0 | l1 | l2 | l3 | l4 | l5) == 0
    }

    private static func loadBigEndianUInt64(_ bytes: [UInt8], offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for index in 0..<8 {
            value = (value << 8) | UInt64(bytes[offset + index])
        }
        return value
    }

    private static func storeBigEndianUInt64(_ value: UInt64, into bytes: inout [UInt8], offset: Int) {
        bytes[offset] = UInt8(truncatingIfNeeded: value >> 56)
        bytes[offset + 1] = UInt8(truncatingIfNeeded: value >> 48)
        bytes[offset + 2] = UInt8(truncatingIfNeeded: value >> 40)
        bytes[offset + 3] = UInt8(truncatingIfNeeded: value >> 32)
        bytes[offset + 4] = UInt8(truncatingIfNeeded: value >> 24)
        bytes[offset + 5] = UInt8(truncatingIfNeeded: value >> 16)
        bytes[offset + 6] = UInt8(truncatingIfNeeded: value >> 8)
        bytes[offset + 7] = UInt8(truncatingIfNeeded: value)
    }
}

/// Pure value-type arithmetic and addition-chain constants for a 384-bit `j = 0` curve profile.
///
/// Kept free of reference-counted fields (`String`) so hot-path field, scalar, and point
/// arithmetic avoids ARC traffic.
struct CurveArithmeticParameters: Equatable, Hashable, Sendable {
    let a: UInt64
    let b: UInt64
    let cofactor: UInt64
    let fieldFoldConstant: UInt64
    let fieldModulus: UInt384Limbs
    let groupOrder: UInt384Limbs
    let scalarComplement: UInt384Limbs
    let generatorX: UInt384Limbs
    let generatorY: UInt384Limbs
    let leadingOneBitCount: Int
    let sqrtExponentTail: UInt32
    let sqrtExponentTailBits: Int
    let inverseExponentTail: UInt32
    let inverseExponentTailBits: Int
}

/// Internal metadata and arithmetic parameters for a single 384-bit `j = 0` curve profile.
struct CurveParameters: Equatable, Hashable, Sendable {
    let upstreamRepository: String
    let upstreamCommit: String
    let upstreamLicense: String?
    let curveIdentifier: String
    let encodingProfile: String
    let auxTag: String
    let nonceTag: String
    let challengeTag: String
    let arithmetic: CurveArithmeticParameters
}

/// Curve-independent wire widths shared by all 384-bit `secp384k1` profiles.
///
/// Curve-specific constants are intentionally **not** exposed here; callers must select a
/// concrete compile-time ``Secp384k1Profile`` (``RoasbeefSecp384k1`` or ``CallebtcSecp384k1``)
/// so keys and signatures from incompatible curves can never be silently mixed.
public enum CurveSpec: Sendable {
    /// Byte length of a canonical field element (`384 / 8`).
    public static let fieldByteCount = 48

    /// Byte length of a canonical scalar (`384 / 8`).
    public static let scalarByteCount = 48

    /// Byte length of an x-only public key.
    public static let publicKeyByteCount = 48

    /// Byte length of an experimental Schnorr signature (`R.x || s`).
    public static let signatureByteCount = 96

    /// Byte length of a SHA-384 digest.
    public static let digestByteCount = 48

    /// Byte length of the precomputed BIP-340-style SHA-384 tagged prefix (`SHA384(tag) || SHA384(tag)`).
    public static let taggedHashPrefixByteCount = 96
}

/// Internal closed set of verified 384-bit curve profiles.
enum CurveProfileKind: UInt8, Equatable, Hashable, Sendable {
    case roasbeef
    case callebtc
}

/// Opaque compile-time token sealing ``Secp384k1Profile`` arithmetic to verified built-in curves.
///
/// Only library-verified profiles can construct this token, preventing external unverified curves
/// from violating field/scalar reduction invariants (`c < 2^28`, 193-bit `D = 2^384 - n`).
public struct Secp384k1ProfileToken: Sendable {
    let kind: CurveProfileKind
    let arithmetic: CurveArithmeticParameters
}

/// Compile-time curve profile type isolating incompatible 384-bit `secp384k1` curve definitions.
///
/// Raw 48-byte x-only encodings are ambiguous across curves (for example, `x = 4` lifts to a valid
/// point on both `RoasbeefSecp384k1` and `CallebtcSecp384k1`). Parameterizing public keys,
/// verification APIs, and canonical range checks by `Secp384k1Profile` turns cross-profile misuse
/// into a compile-time type error.
public protocol Secp384k1Profile: Sendable {
    /// Opaque internal verification token binding this profile to its proven curve parameters.
    static var profileToken: Secp384k1ProfileToken { get }
    /// Upstream behavioral reference repository URL.
    static var upstreamRepository: String { get }
    /// Exact pinned upstream commit SHA.
    static var upstreamCommit: String { get }
    /// Observed upstream license status (`nil` when no upstream license file exists).
    static var upstreamLicense: String? { get }
    /// Internal non-standard curve identifier (never reuses NIST P-384 / OID 1.3.132.0.34).
    static var curveIdentifier: String { get }
    /// Internal non-standard wire-encoding profile identifier.
    static var encodingProfile: String { get }
    /// Domain-separation tag for auxiliary randomness hashing (`SHA384(tag) || SHA384(tag)`).
    static var auxTag: String { get }
    /// Domain-separation tag for nonce derivation hashing (`SHA384(tag) || SHA384(tag)`).
    static var nonceTag: String { get }
    /// Domain-separation tag for Schnorr challenge hashing (`SHA384(tag) || SHA384(tag)`).
    static var challengeTag: String { get }
    /// Short Weierstrass coefficient `a = 0` in `y^2 = x^3 + a*x + b`.
    static var a: UInt64 { get }
    /// Short Weierstrass coefficient `b` in `y^2 = x^3 + b`.
    static var b: UInt64 { get }
    /// Subgroup cofactor `h = 1`.
    static var cofactor: UInt64 { get }
    /// Single-word pseudo-Mersenne fold constant `c` where `p = 2^384 - c`.
    static var fieldFoldConstant: UInt64 { get }
    /// Canonical 48-byte big-endian encoding of field prime `p`.
    static var fieldModulusBytes: [UInt8] { get }
    /// Canonical 48-byte big-endian encoding of prime group order `n`.
    static var groupOrderBytes: [UInt8] { get }
    /// Canonical 48-byte big-endian encoding of base point `Gx`.
    static var generatorXBytes: [UInt8] { get }
    /// Canonical 48-byte big-endian encoding of base point `Gy`.
    static var generatorYBytes: [UInt8] { get }
    /// Whether the pinned base point `G` has an odd `y`-coordinate.
    static var generatorHasOddY: Bool { get }
}

extension Secp384k1Profile {
    /// Verified pure-POD arithmetic parameters for internal field, scalar, and point operations.
    static var arithmetic: CurveArithmeticParameters {
        profileToken.arithmetic
    }

    /// Verified metadata and domain-separation parameters for this profile.
    static var verifiedParameters: CurveParameters {
        switch profileToken.kind {
        case .roasbeef:
            return RoasbeefSecp384k1.parameters
        case .callebtc:
            return CallebtcSecp384k1.parameters
        }
    }
}

protocol Secp384k1InternalProfile: Secp384k1Profile {
    static var arithmetic: CurveArithmeticParameters { get }
    static var parameters: CurveParameters { get }
}

extension Secp384k1InternalProfile {
    public static var upstreamRepository: String { parameters.upstreamRepository }
    public static var upstreamCommit: String { parameters.upstreamCommit }
    public static var upstreamLicense: String? { parameters.upstreamLicense }
    public static var curveIdentifier: String { parameters.curveIdentifier }
    public static var encodingProfile: String { parameters.encodingProfile }
    public static var auxTag: String { parameters.auxTag }
    public static var nonceTag: String { parameters.nonceTag }
    public static var challengeTag: String { parameters.challengeTag }
    public static var a: UInt64 { arithmetic.a }
    public static var b: UInt64 { arithmetic.b }
    public static var cofactor: UInt64 { arithmetic.cofactor }
    public static var fieldFoldConstant: UInt64 { arithmetic.fieldFoldConstant }
    public static var fieldModulusBytes: [UInt8] { arithmetic.fieldModulus.bigEndianBytes }
    public static var groupOrderBytes: [UInt8] { arithmetic.groupOrder.bigEndianBytes }
    public static var generatorXBytes: [UInt8] { arithmetic.generatorX.bigEndianBytes }
    public static var generatorYBytes: [UInt8] { arithmetic.generatorY.bigEndianBytes }
    public static var generatorHasOddY: Bool { arithmetic.generatorY.isOdd }
}

/// Profile-bound canonical 48-byte big-endian value validated to lie in `[0, p - 1]` for `Profile`.
public struct CanonicalFieldBytes<Profile: Secp384k1Profile>: Equatable, Hashable, Sendable {
    /// Canonical 48-byte big-endian representation.
    public let bytes: [UInt8]

    /// Validates that `bytes` has length 48 and represents an integer strictly less than `Profile`'s `p`.
    public init<Bytes: Collection>(_ bytes: Bytes) throws where Bytes.Element == UInt8 {
        let parsed = try UInt384Limbs(bigEndianBytes: bytes)
        guard parsed.isLessThan(Profile.arithmetic.fieldModulus) else {
            throw SwiftSecp384k1Error.fieldElementOutOfRange
        }
        self.bytes = parsed.bigEndianBytes
    }

    init(uncheckedCanonicalBytes bytes: [UInt8]) {
        precondition(bytes.count == CurveSpec.fieldByteCount)
        assert(UInt384Limbs(unchecked48BigEndianBytes: bytes).isLessThan(Profile.arithmetic.fieldModulus))
        self.bytes = bytes
    }
}

/// Profile-bound canonical 48-byte big-endian value validated to lie in `[0, n - 1]` for `Profile`.
public struct CanonicalScalarBytes<Profile: Secp384k1Profile>: Equatable, Hashable, Sendable {
    /// Canonical 48-byte big-endian representation.
    public let bytes: [UInt8]

    /// Validates that `bytes` has length 48 and represents an integer strictly less than `Profile`'s `n`.
    public init<Bytes: Collection>(_ bytes: Bytes) throws where Bytes.Element == UInt8 {
        let parsed = try UInt384Limbs(bigEndianBytes: bytes)
        guard parsed.isLessThan(Profile.arithmetic.groupOrder) else {
            throw SwiftSecp384k1Error.scalarOutOfRange
        }
        self.bytes = parsed.bigEndianBytes
    }
}

/// Experimental profile matching `Roasbeef/secp384k1@b6cb651` (`y^2 = x^3 + 7`, `p = 2^384 - 225_114_369`).
///
/// - Important: `generatorY` is **odd** (`min(sqrt(8), p - sqrt(8))`). Lifting x-only `x = 1` with
///   the even-`y` rule produces `-G = (1, p - Gy)`, not `G`.
/// - Important: Upstream ships no `LICENSE` file at commit `b6cb651`. Clean-room Swift only; do not
///   vendor upstream code or redistribute upstream-generated vector files without license clearance.
public enum RoasbeefSecp384k1: Secp384k1InternalProfile {
    static let arithmetic = CurveArithmeticParameters(
        a: 0,
        b: 7,
        cofactor: 1,
        fieldFoldConstant: 225_114_369,
        fieldModulus: UInt384Limbs(
            l0: 0xffff_ffff_f295_06ff,
            l1: 0xffff_ffff_ffff_ffff,
            l2: 0xffff_ffff_ffff_ffff,
            l3: 0xffff_ffff_ffff_ffff,
            l4: 0xffff_ffff_ffff_ffff,
            l5: 0xffff_ffff_ffff_ffff
        ),
        groupOrder: UInt384Limbs(
            l0: 0x3643_2c91_592e_0c71,
            l1: 0x0362_ea37_4cbd_1d51,
            l2: 0x267a_d6b9_071c_1733,
            l3: 0xffff_ffff_ffff_fffe,
            l4: 0xffff_ffff_ffff_ffff,
            l5: 0xffff_ffff_ffff_ffff
        ),
        scalarComplement: UInt384Limbs(
            l0: 0xc9bc_d36e_a6d1_f38f,
            l1: 0xfc9d_15c8_b342_e2ae,
            l2: 0xd985_2946_f8e3_e8cc,
            l3: 0x0000_0000_0000_0001,
            l4: 0x0000_0000_0000_0000,
            l5: 0x0000_0000_0000_0000
        ),
        generatorX: UInt384Limbs(
            l0: 0x0000_0000_0000_0001,
            l1: 0x0000_0000_0000_0000,
            l2: 0x0000_0000_0000_0000,
            l3: 0x0000_0000_0000_0000,
            l4: 0x0000_0000_0000_0000,
            l5: 0x0000_0000_0000_0000
        ),
        generatorY: UInt384Limbs(
            l0: 0x69bd_9f8e_6eef_0065,
            l1: 0x2261_4bee_9aec_e325,
            l2: 0x671c_842f_ceea_ed94,
            l3: 0xa808_c90a_692d_f81d,
            l4: 0xb7e2_e110_0ca9_3b9c,
            l5: 0x74ca_6fba_6612_e219
        ),
        leadingOneBitCount: 356,
        sqrtExponentTail: 0x00a5_41c0,
        sqrtExponentTailBits: 26,
        inverseExponentTail: 0x0295_06fd,
        inverseExponentTailBits: 28
    )

    static let parameters = CurveParameters(
        upstreamRepository: "https://github.com/Roasbeef/secp384k1",
        upstreamCommit: "b6cb6510c1d1a0613d27fbaf805a49e9012e4cb8",
        upstreamLicense: nil,
        curveIdentifier: "urn:swift-secp384k1:curve:roasbeef-secp384k1-b6cb651",
        encodingProfile: "roasbeef-secp384k1-schnorr-sha384-xonly-v0",
        auxTag: "secp384k1/aux",
        nonceTag: "secp384k1/nonce",
        challengeTag: "secp384k1/challenge",
        arithmetic: arithmetic
    )

    public static let profileToken = Secp384k1ProfileToken(kind: .roasbeef, arithmetic: arithmetic)
}

/// Experimental profile matching MIT-licensed `callebtc/secp384k1@5ec1579` (`y^2 = x^3 + 10`, `p = 2^384 - 25_454_517`).
///
/// Uses a deterministic NUMS base point (`Gx = SHA384("secp384k1 generator:2")`) with **even** `Gy`,
/// 25-bit Crandall constant (`< 2^26`), independently verifiable ECPP primality certificates, and
/// `"BIP0340-384/{aux,nonce,challenge}"` domain tags. Mutually incompatible with ``RoasbeefSecp384k1``.
public enum CallebtcSecp384k1: Secp384k1InternalProfile {
    static let arithmetic = CurveArithmeticParameters(
        a: 0,
        b: 10,
        cofactor: 1,
        fieldFoldConstant: 25_454_517,
        fieldModulus: UInt384Limbs(
            l0: 0xffff_ffff_fe7b_984b,
            l1: 0xffff_ffff_ffff_ffff,
            l2: 0xffff_ffff_ffff_ffff,
            l3: 0xffff_ffff_ffff_ffff,
            l4: 0xffff_ffff_ffff_ffff,
            l5: 0xffff_ffff_ffff_ffff
        ),
        groupOrder: UInt384Limbs(
            l0: 0x3b7d_ddc7_1b3d_1467,
            l1: 0x8e67_1161_9496_b499,
            l2: 0x86e7_3471_8d05_7d60,
            l3: 0xffff_ffff_ffff_fffe,
            l4: 0xffff_ffff_ffff_ffff,
            l5: 0xffff_ffff_ffff_ffff
        ),
        scalarComplement: UInt384Limbs(
            l0: 0xc482_2238_e4c2_eb99,
            l1: 0x7198_ee9e_6b69_4b66,
            l2: 0x7918_cb8e_72fa_829f,
            l3: 0x0000_0000_0000_0001,
            l4: 0x0000_0000_0000_0000,
            l5: 0x0000_0000_0000_0000
        ),
        generatorX: UInt384Limbs(
            l0: 0xa2ba_9c39_5c21_b3b7,
            l1: 0xe776_34f3_ff4a_d0c4,
            l2: 0x742d_e371_bcbb_a9c4,
            l3: 0x2a68_7720_1701_c7af,
            l4: 0xa4f1_9de3_de57_a669,
            l5: 0xa7b1_e206_f9d3_d7f8
        ),
        generatorY: UInt384Limbs(
            l0: 0x2592_789c_a35e_1abc,
            l1: 0x5998_1879_2cf1_a195,
            l2: 0xfb3b_f837_31a9_ae40,
            l3: 0x01a8_52af_26ff_38e5,
            l4: 0x91be_f698_cf98_c23c,
            l5: 0xb0e8_5182_3f76_6879
        ),
        leadingOneBitCount: 359,
        sqrtExponentTail: 0x001e_e613,
        sqrtExponentTailBits: 23,
        inverseExponentTail: 0x007b_9849,
        inverseExponentTailBits: 25
    )

    static let parameters = CurveParameters(
        upstreamRepository: "https://github.com/callebtc/secp384k1",
        upstreamCommit: "5ec157929d09afa74906572a656eaaa05d9553a0",
        upstreamLicense: "MIT",
        curveIdentifier: "urn:swift-secp384k1:curve:callebtc-secp384k1-5ec1579",
        encodingProfile: "callebtc-secp384k1-bip0340-384-xonly-v0",
        auxTag: "BIP0340-384/aux",
        nonceTag: "BIP0340-384/nonce",
        challengeTag: "BIP0340-384/challenge",
        arithmetic: arithmetic
    )

    public static let profileToken = Secp384k1ProfileToken(kind: .callebtc, arithmetic: arithmetic)
}
