// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Reads an exact fixed byte count in `O(expected)` time and `O(expected)` memory.
///
/// Uses zero-copy length checks only for standard-library contiguous byte types (`[UInt8]`,
/// `ArraySlice<UInt8>`, `ContiguousArray<UInt8>`), never invoking `withContiguousStorageIfAvailable`
/// on arbitrary generic `Collection`s (which could legally materialize an oversized lazy sequence).
/// All other collections iterate directly and stop immediately upon encountering byte `expected + 1`.
enum FixedWidthByteReader {
    static func readExact<Bytes: Collection>(
        _ bytes: Bytes,
        expected: Int
    ) throws -> [UInt8] where Bytes.Element == UInt8 {
        precondition(expected >= 0)
        if let array = bytes as? [UInt8] {
            guard array.count == expected else {
                throw SwiftSecp384k1Error.invalidByteLength(expected: expected, actual: array.count)
            }
            return array
        }
        if let slice = bytes as? ArraySlice<UInt8> {
            guard slice.count == expected else {
                throw SwiftSecp384k1Error.invalidByteLength(expected: expected, actual: slice.count)
            }
            return Array(slice)
        }
        if let contiguous = bytes as? ContiguousArray<UInt8> {
            guard contiguous.count == expected else {
                throw SwiftSecp384k1Error.invalidByteLength(expected: expected, actual: contiguous.count)
            }
            return Array(contiguous)
        }

        var raw: [UInt8] = []
        raw.reserveCapacity(expected)
        for byte in bytes {
            if raw.count == expected {
                throw SwiftSecp384k1Error.invalidByteLength(expected: expected, actual: nil)
            }
            raw.append(byte)
        }
        guard raw.count == expected else {
            throw SwiftSecp384k1Error.invalidByteLength(expected: expected, actual: raw.count)
        }
        return raw
    }

    /// Reads exactly `destination.count` bytes directly into caller-owned storage so callers
    /// handling secrets can install `defer { CTZeroizer.zeroize(&destination) }` before ingesting
    /// any bytes (preventing un-wiped copied prefixes on error paths).
    static func readExactInto<Bytes: Collection>(
        _ bytes: Bytes,
        into destination: inout [UInt8]
    ) throws where Bytes.Element == UInt8 {
        let expected = destination.count
        if let array = bytes as? [UInt8] {
            guard array.count == expected else {
                throw SwiftSecp384k1Error.invalidByteLength(expected: expected, actual: array.count)
            }
            for idx in 0..<expected {
                destination[idx] = array[idx]
            }
            return
        }
        if let slice = bytes as? ArraySlice<UInt8> {
            guard slice.count == expected else {
                throw SwiftSecp384k1Error.invalidByteLength(expected: expected, actual: slice.count)
            }
            var idx = 0
            for byte in slice {
                destination[idx] = byte
                idx += 1
            }
            return
        }
        if let contiguous = bytes as? ContiguousArray<UInt8> {
            guard contiguous.count == expected else {
                throw SwiftSecp384k1Error.invalidByteLength(expected: expected, actual: contiguous.count)
            }
            for idx in 0..<expected {
                destination[idx] = contiguous[idx]
            }
            return
        }

        var count = 0
        for byte in bytes {
            if count == expected {
                throw SwiftSecp384k1Error.invalidByteLength(expected: expected, actual: nil)
            }
            destination[count] = byte
            count += 1
        }
        guard count == expected else {
            throw SwiftSecp384k1Error.invalidByteLength(expected: expected, actual: count)
        }
    }
}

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

    /// Parses an exact 48-byte big-endian unsigned integer into little-endian 64-bit limbs
    /// in bounded `O(1)` time and `O(1)` memory without triggering generic collection materialization.
    init<Bytes: Collection>(bigEndianBytes bytes: Bytes) throws where Bytes.Element == UInt8 {
        if let array = bytes as? [UInt8] {
            guard array.count == CurveSpec.fieldByteCount else {
                throw SwiftSecp384k1Error.invalidByteLength(expected: CurveSpec.fieldByteCount, actual: array.count)
            }
            self.init(unchecked48BigEndianBytes: array)
            return
        }
        if let slice = bytes as? ArraySlice<UInt8> {
            guard slice.count == CurveSpec.fieldByteCount else {
                throw SwiftSecp384k1Error.invalidByteLength(expected: CurveSpec.fieldByteCount, actual: slice.count)
            }
            self = slice.withUnsafeBufferPointer { Self(unchecked48BigEndianBuffer: $0) }
            return
        }
        if let contiguous = bytes as? ContiguousArray<UInt8> {
            guard contiguous.count == CurveSpec.fieldByteCount else {
                throw SwiftSecp384k1Error.invalidByteLength(
                    expected: CurveSpec.fieldByteCount,
                    actual: contiguous.count
                )
            }
            self = contiguous.withUnsafeBufferPointer { Self(unchecked48BigEndianBuffer: $0) }
            return
        }

        let raw = try FixedWidthByteReader.readExact(bytes, expected: CurveSpec.fieldByteCount)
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

    init(unchecked48BigEndianBuffer buffer: UnsafeBufferPointer<UInt8>) {
        precondition(buffer.count == CurveSpec.fieldByteCount)
        self.l5 = Self.loadBigEndianUInt64(buffer, offset: 0)
        self.l4 = Self.loadBigEndianUInt64(buffer, offset: 8)
        self.l3 = Self.loadBigEndianUInt64(buffer, offset: 16)
        self.l2 = Self.loadBigEndianUInt64(buffer, offset: 24)
        self.l1 = Self.loadBigEndianUInt64(buffer, offset: 32)
        self.l0 = Self.loadBigEndianUInt64(buffer, offset: 40)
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

    private static func loadBigEndianUInt64(_ buffer: UnsafeBufferPointer<UInt8>, offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for index in 0..<8 {
            value = (value << 8) | UInt64(buffer[offset + index])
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
    /// Cube root of unity `beta mod p` (`beta^2 + beta + 1 == 0 mod p`, `phi(x, y) = (beta * x, y)`).
    let glvBeta: UInt384Limbs
    /// Corresponding endomorphism eigenvalue `lambda mod n` (`phi(P) == [lambda]P`).
    let glvLambda: UInt384Limbs
    /// Short GLV lattice constant `-b1 == a2 > 0` (`< 2^192`).
    let glvMinusB1: UInt384Limbs
    /// Short GLV lattice constant `b2 == a1 + a2 > 0` (`< 2^193`).
    let glvB2: UInt384Limbs
    /// Low 384 bits of 576-bit Babai constant `g1 = round(2^576 * b2 / n) = 2^384 + glvG1Low`.
    let glvG1Low: UInt384Limbs
    /// 576-bit Babai constant `g2 = round(2^576 * (-b1) / n) < 2^384`.
    let glvG2: UInt384Limbs
    /// Modular inverse `p^-1 mod 2^60` used by 60-step batched Bernstein-Yang `safegcd`.
    let fieldModInv2Pow60: UInt64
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

    /// Byte length of a SEC 1 compressed public key (`0x02`/`0x03 || x48`).
    public static let compressedPublicKeyByteCount = 49

    /// Byte length of a SEC 1 uncompressed public key (`0x04 || x48 || y48`).
    public static let uncompressedPublicKeyByteCount = 97

    /// Byte length of an ECDH SHA-384 shared secret.
    public static let sharedSecretByteCount = 48

    /// Byte length of a 384-bit MuSig2 public or aggregated nonce (`R1 || R2`, two 49-byte encodings).
    public static let muSig2PublicNonceByteCount = 98

    /// Byte length of a 384-bit MuSig2 partial signature scalar.
    public static let muSig2PartialSignatureByteCount = 48

    /// Byte length of an experimental Schnorr signature (`R.x || s`).
    public static let signatureByteCount = 96

    /// Byte length of a SHA-384 digest.
    public static let digestByteCount = 48

    /// Byte length of the precomputed BIP-340-style SHA-384 tagged prefix (`SHA384(tag) || SHA384(tag)`).
    public static let taggedHashPrefixByteCount = 96
}

/// Internal closed set of verified 384-bit curve profiles resolved strictly by exact metatype identity.
enum CurveProfileKind: UInt8, Equatable, Hashable, Sendable {
    case roasbeef
    case callebtc
}

/// Compile-time curve profile type isolating incompatible 384-bit `secp384k1` curve definitions.
///
/// Only the two library-verified built-in profiles (``RoasbeefSecp384k1`` and ``CallebtcSecp384k1``)
/// are supported. All arithmetic, range checks, and domain-separation tags are dispatched strictly by
/// exact metatype identity and cannot be overridden by external conformances; any custom conformer
/// is rejected at public ingress with ``SwiftSecp384k1Error/unsupportedProfile`` (or `false` from
/// signature verification).
public protocol Secp384k1Profile: Sendable {}

extension Secp384k1Profile {
    /// Resolves the library-verified built-in curve strictly from immutable exact metatype identity.
    @inline(__always)
    static var verifiedKind: CurveProfileKind? {
        if Self.self == RoasbeefSecp384k1.self {
            return .roasbeef
        }
        if Self.self == CallebtcSecp384k1.self {
            return .callebtc
        }
        return nil
    }

    /// Returns verified pure-POD arithmetic parameters if `Self` is a built-in profile, else `nil`.
    @inline(__always)
    static var verifiedArithmetic: CurveArithmeticParameters? {
        switch verifiedKind {
        case .roasbeef:
            return RoasbeefSecp384k1.arithmetic
        case .callebtc:
            return CallebtcSecp384k1.arithmetic
        case nil:
            return nil
        }
    }

    /// Returns verified full curve metadata if `Self` is a built-in profile, else `nil`.
    @inline(__always)
    static var verifiedParameters: CurveParameters? {
        switch verifiedKind {
        case .roasbeef:
            return RoasbeefSecp384k1.parameters
        case .callebtc:
            return CallebtcSecp384k1.parameters
        case nil:
            return nil
        }
    }

    /// Internal fast accessor used only after ingress has proven `Self` is a verified built-in profile.
    @inline(__always)
    static var arithmetic: CurveArithmeticParameters {
        guard let arith = verifiedArithmetic else {
            preconditionFailure("Unsupported Secp384k1Profile reached internal arithmetic")
        }
        return arith
    }
}

protocol Secp384k1InternalProfile: Secp384k1Profile {
    static var arithmetic: CurveArithmeticParameters { get }
    static var parameters: CurveParameters { get }
}

extension Secp384k1InternalProfile {
    static var upstreamRepository: String { parameters.upstreamRepository }
    static var upstreamCommit: String { parameters.upstreamCommit }
    static var upstreamLicense: String? { parameters.upstreamLicense }
    static var curveIdentifier: String { parameters.curveIdentifier }
    static var encodingProfile: String { parameters.encodingProfile }
    static var auxTag: String { parameters.auxTag }
    static var nonceTag: String { parameters.nonceTag }
    static var challengeTag: String { parameters.challengeTag }
    static var a: UInt64 { arithmetic.a }
    static var b: UInt64 { arithmetic.b }
    static var cofactor: UInt64 { arithmetic.cofactor }
    static var fieldFoldConstant: UInt64 { arithmetic.fieldFoldConstant }
    static var fieldModulusBytes: [UInt8] { arithmetic.fieldModulus.bigEndianBytes }
    static var groupOrderBytes: [UInt8] { arithmetic.groupOrder.bigEndianBytes }
    static var generatorXBytes: [UInt8] { arithmetic.generatorX.bigEndianBytes }
    static var generatorYBytes: [UInt8] { arithmetic.generatorY.bigEndianBytes }
    static var generatorHasOddY: Bool { arithmetic.generatorY.isOdd }
}

/// Profile-bound canonical 48-byte big-endian value validated to lie in `[0, p - 1]` for `Profile`.
public struct CanonicalFieldBytes<Profile: Secp384k1Profile>: Equatable, Hashable, Sendable {
    /// Canonical 48-byte big-endian representation.
    public let bytes: [UInt8]

    /// Validates that `Profile` is supported and `bytes` has length 48 with value `< p`.
    public init<Bytes: Collection>(_ bytes: Bytes) throws where Bytes.Element == UInt8 {
        guard let arith = Profile.verifiedArithmetic else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let parsed = try UInt384Limbs(bigEndianBytes: bytes)
        guard parsed.isLessThan(arith.fieldModulus) else {
            throw SwiftSecp384k1Error.fieldElementOutOfRange
        }
        self.bytes = parsed.bigEndianBytes
    }

    init(uncheckedCanonicalBytes bytes: [UInt8]) {
        precondition(Profile.verifiedKind != nil)
        precondition(bytes.count == CurveSpec.fieldByteCount)
        assert(UInt384Limbs(unchecked48BigEndianBytes: bytes).isLessThan(Profile.arithmetic.fieldModulus))
        self.bytes = bytes
    }
}

/// Profile-bound canonical 48-byte big-endian value validated to lie in `[0, n - 1]` for `Profile`.
public struct CanonicalScalarBytes<Profile: Secp384k1Profile>: Equatable, Hashable, Sendable {
    /// Canonical 48-byte big-endian representation.
    public let bytes: [UInt8]

    /// Validates that `Profile` is supported and `bytes` has length 48 with value `< n`.
    public init<Bytes: Collection>(_ bytes: Bytes) throws where Bytes.Element == UInt8 {
        guard let arith = Profile.verifiedArithmetic else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let parsed = try UInt384Limbs(bigEndianBytes: bytes)
        guard parsed.isLessThan(arith.groupOrder) else {
            throw SwiftSecp384k1Error.scalarOutOfRange
        }
        self.bytes = parsed.bigEndianBytes
    }

    init(uncheckedCanonicalBytes bytes: [UInt8]) {
        precondition(Profile.verifiedKind != nil)
        precondition(bytes.count == CurveSpec.scalarByteCount)
        assert(UInt384Limbs(unchecked48BigEndianBytes: bytes).isLessThan(Profile.arithmetic.groupOrder))
        self.bytes = bytes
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
        inverseExponentTailBits: 28,
        glvBeta: UInt384Limbs(
            l0: 0x47a1_cf30_efa7_8cfc,
            l1: 0x4b1a_c1a1_7616_e576,
            l2: 0x44a1_78f2_7282_f01b,
            l3: 0x82ba_2e5a_7fa3_ed0d,
            l4: 0x5292_100c_f31e_330d,
            l5: 0x7096_ecce_fa20_57c8
        ),
        glvLambda: UInt384Limbs(
            l0: 0xc5c7_f45b_b95b_0608,
            l1: 0x9d3a_4d5b_d879_c1d4,
            l2: 0x92fc_fbfe_630b_5851,
            l3: 0x8688_231f_f136_6283,
            l4: 0x7502_0eea_10ba_b47a,
            l5: 0x1ed8_c9e3_ee45_b848
        ),
        glvMinusB1: UInt384Limbs(
            l0: 0x689e_c0fe_a9ef_bffd,
            l1: 0x513e_e92d_f418_8392,
            l2: 0x706e_8375_6048_d046,
            l3: 0x0000_0000_0000_0000,
            l4: 0x0000_0000_0000_0000,
            l5: 0x0000_0000_0000_0000
        ),
        glvB2: UInt384Limbs(
            l0: 0x992d_ca36_a1ab_5d45,
            l1: 0xa6ed_ff7b_53ad_b320,
            l2: 0x24f9_d65e_2c96_5c89,
            l3: 0x0000_0000_0000_0001,
            l4: 0x0000_0000_0000_0000,
            l5: 0x0000_0000_0000_0000
        ),
        glvG1Low: UInt384Limbs(
            l0: 0xd7f0_2ecc_d22a_d27f,
            l1: 0x0209_e3a8_e9b2_e219,
            l2: 0x1dea_021d_9bcb_899e,
            l3: 0x992d_ca36_a1ab_5d47,
            l4: 0xa6ed_ff7b_53ad_b320,
            l5: 0x24f9_d65e_2c96_5c89
        ),
        glvG2: UInt384Limbs(
            l0: 0x033b_6603_e77d_3bd8,
            l1: 0x9269_7aa1_3adf_9d13,
            l2: 0xcff6_ac6f_0976_74c0,
            l3: 0x689e_c0fe_a9ef_bffd,
            l4: 0x513e_e92d_f418_8392,
            l5: 0x706e_8375_6048_d046
        ),
        fieldModInv2Pow60: 0x061d_4111_9039_f8ff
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
        inverseExponentTailBits: 25,
        glvBeta: UInt384Limbs(
            l0: 0x20d1_9ba6_ddf2_793d,
            l1: 0x3ae2_e1ad_5600_a3b0,
            l2: 0x8e40_9141_ebe7_417a,
            l3: 0x1203_65c1_69d5_ad0e,
            l4: 0x928a_a57c_ab67_be97,
            l5: 0x02aa_a395_b097_00f3
        ),
        glvLambda: UInt384Limbs(
            l0: 0x6438_bf2e_b095_0c9e,
            l1: 0x1912_4379_e9b4_89c4,
            l2: 0x7f98_f61e_2156_54ba,
            l3: 0x49b1_12c6_432d_62d7,
            l4: 0x4956_f329_ad0c_944f,
            l5: 0x9be8_188d_ad34_36d7
        ),
        glvMinusB1: UInt384Limbs(
            l0: 0x7a1e_78f7_0643_86a5,
            l1: 0xcc2a_8df7_2f0b_0f81,
            l2: 0x5892_96d1_1419_b893,
            l3: 0x0000_0000_0000_0000,
            l4: 0x0000_0000_0000_0000,
            l5: 0x0000_0000_0000_0000
        ),
        glvB2: UInt384Limbs(
            l0: 0x4a63_a941_dcfa_fd3e,
            l1: 0xa56e_60a7_3c5e_3be5,
            l2: 0x2086_34bd_5ee0_ca0b,
            l3: 0x0000_0000_0000_0001,
            l4: 0x0000_0000_0000_0000,
            l5: 0x0000_0000_0000_0000
        ),
        glvG1Low: UInt384Limbs(
            l0: 0xb8e2_e92e_22ae_c4b4,
            l1: 0xa7f7_a484_6cf1_b28d,
            l2: 0xa901_95aa_ca53_73a8,
            l3: 0x4a63_a941_dcfa_fd3f,
            l4: 0xa56e_60a7_3c5e_3be5,
            l5: 0x2086_34bd_5ee0_ca0b
        ),
        glvG2: UInt384Limbs(
            l0: 0x055b_165f_78a3_7a92,
            l1: 0x7f37_ef7a_dc72_ed42,
            l2: 0x8278_7445_90e3_29a6,
            l3: 0x7a1e_78f7_0643_86a5,
            l4: 0xcc2a_8df7_2f0b_0f81,
            l5: 0x5892_96d1_1419_b893
        ),
        fieldModInv2Pow60: 0x0f29_54b7_e111_7163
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
