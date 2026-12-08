// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Pure Swift standard-library implementation of FIPS 180-4 SHA-384.
///
/// Uses a 128-byte (1024-bit) message block, exact 128-bit big-endian bit-length framing
/// (valid across the full FIPS 180-4 domain `< 2^125` bytes / `< 2^128` bits), and supports
/// zero-compression 96-byte BIP-340-style tagged-hash prefix preloading (`buffer[0..<96]`,
/// `byteCount = 96`).
///
/// `finalize()` is non-mutating (operates on a value snapshot), so repeated `finalize()` calls
/// are idempotent and subsequent `update(_:)` calls continue cleanly from the unpadded state.
struct SHA384: Sendable {
    static let blockByteCount = 128
    static let digestByteCount = CurveSpec.digestByteCount
    private static let lengthFieldByteCount = 16
    private static let paddingLimit = blockByteCount - lengthFieldByteCount

    // FIPS 180-4 Section 5.3.4 initial hash values H^(0) for SHA-384.
    private var h0: UInt64 = 0xcbbb_9d5d_c105_9ed8
    private var h1: UInt64 = 0x629a_292a_367c_d507
    private var h2: UInt64 = 0x9159_015a_3070_dd17
    private var h3: UInt64 = 0x152f_ecd8_f70e_5939
    private var h4: UInt64 = 0x6733_2667_ffc0_0b31
    private var h5: UInt64 = 0x8eb4_4a87_6858_1511
    private var h6: UInt64 = 0xdb0c_2e0d_64f9_8fa7
    private var h7: UInt64 = 0x47b5_481d_befa_4fa4

    private var buffer = [UInt8](repeating: 0, count: SHA384.blockByteCount)
    private var bufferCount = 0
    private var totalBytesLow: UInt64 = 0
    private var totalBytesHigh: UInt64 = 0
    private let wipeWorkingState: Bool

    // FIPS 180-4 Section 4.2.3 SHA-384 / SHA-512 round constants K[0..<80].
    private static let roundConstants: [UInt64] = [
        0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
        0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
        0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
        0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
        0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
        0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
        0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
        0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
        0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
        0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
        0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
        0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
        0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
        0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
        0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
        0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
        0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
        0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
        0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
        0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
    ]

    init(wipeWorkingState: Bool = false) {
        self.wipeWorkingState = wipeWorkingState
    }

    /// Initializes SHA-384 with a precomputed 96-byte BIP-340-style prefix (`SHA384(tag) || SHA384(tag)`).
    ///
    /// Because `96 < 128`, the prefix sits directly in `buffer[0..<96]` with `byteCount = 96`
    /// and requires zero block compressions at initialization.
    init(preloadedPrefix96 prefix96: [UInt8], wipeWorkingState: Bool = false) {
        precondition(prefix96.count == CurveSpec.taggedHashPrefixByteCount)
        self.wipeWorkingState = wipeWorkingState
        for index in 0..<CurveSpec.taggedHashPrefixByteCount {
            buffer[index] = prefix96[index]
        }
        bufferCount = CurveSpec.taggedHashPrefixByteCount
        totalBytesLow = UInt64(CurveSpec.taggedHashPrefixByteCount)
    }

    /// Computes `SHA384(tag) || SHA384(tag)` (96 bytes) for UTF-8 domain-separation tag `tag`.
    static func taggedPrefix96(forTag tag: String) -> [UInt8] {
        let tagDigest = hash(Array(tag.utf8))
        var prefix = [UInt8]()
        prefix.reserveCapacity(CurveSpec.taggedHashPrefixByteCount)
        prefix.append(contentsOf: tagDigest)
        prefix.append(contentsOf: tagDigest)
        return prefix
    }

    /// One-shot SHA-384 digest over any `Collection` of bytes.
    static func hash<Bytes: Collection>(_ bytes: Bytes) -> [UInt8] where Bytes.Element == UInt8 {
        var hasher = Self()
        hasher.update(bytes)
        return hasher.finalize()
    }

    /// Converts an exact 128-bit byte count `(bytesHigh, bytesLow)` within the FIPS 180-4 domain
    /// (`bytesHigh < 2^61`, i.e., `< 2^125` total bytes) into a 128-bit bit count.
    static func encodeBitLength128(bytesLow: UInt64, bytesHigh: UInt64) -> (hi: UInt64, lo: UInt64) {
        let bitLo = bytesLow << 3
        let bitHi = (bytesHigh << 3) | (bytesLow >> 61)
        return (bitHi, bitLo)
    }

    /// Streams arbitrary-length bytes into the SHA-384 state in `O(1)` memory.
    ///
    /// Uses direct contiguous buffer access only for known stdlib contiguous types (`[UInt8]`,
    /// `ArraySlice<UInt8>`, `ContiguousArray<UInt8>`), never requesting materialization via
    /// `withContiguousStorageIfAvailable` on arbitrary generic `Collection`s.
    mutating func update<Bytes: Collection>(_ bytes: Bytes) where Bytes.Element == UInt8 {
        if let array = bytes as? [UInt8] {
            array.withUnsafeBufferPointer { updateContiguous($0) }
            return
        }
        if let slice = bytes as? ArraySlice<UInt8> {
            slice.withUnsafeBufferPointer { updateContiguous($0) }
            return
        }
        if let contiguous = bytes as? ContiguousArray<UInt8> {
            contiguous.withUnsafeBufferPointer { updateContiguous($0) }
            return
        }

        for byte in bytes {
            buffer[bufferCount] = byte
            bufferCount += 1
            addByteCount(1)
            if bufferCount == Self.blockByteCount {
                compressBufferedBlock()
                bufferCount = 0
            }
        }
    }

    /// Streams a contiguous byte buffer directly into the SHA-384 state without allocating a copy.
    mutating func update(_ storage: UnsafeBufferPointer<UInt8>) {
        updateContiguous(storage)
    }

    /// Returns the 48-byte big-endian SHA-384 digest from an immutable snapshot of the current state.
    func finalize() -> [UInt8] {
        var snapshot = self
        return snapshot.finalizeInPlace()
    }

    /// Finalizes the digest in place and explicitly wipes all hash chaining state and buffered bytes.
    ///
    /// Used by Stage 5 constant-time signing (`aux` and `nonce` tagged hashes) so secret key material
    /// hashed into the SHA-384 state is not left in memory. Leaves the hasher in an all-zero terminal
    /// state (not reinitialized to SHA-384 IVs); do not reuse the instance after calling this method.
    mutating func finalizeAndWipe() -> [UInt8] {
        let digest = finalizeInPlace()
        wipe()
        return digest
    }

    /// Explicitly zeroes all SHA-384 chaining variables, counters, and internal block buffer in place.
    ///
    /// Leaves the instance in an all-zero terminal state; do not call `update` or `finalize` afterward.
    mutating func wipe() {
        CTZeroizer.zeroize(&h0)
        CTZeroizer.zeroize(&h1)
        CTZeroizer.zeroize(&h2)
        CTZeroizer.zeroize(&h3)
        CTZeroizer.zeroize(&h4)
        CTZeroizer.zeroize(&h5)
        CTZeroizer.zeroize(&h6)
        CTZeroizer.zeroize(&h7)
        CTZeroizer.zeroize(&buffer)
        CTZeroizer.zeroize(&bufferCount)
        CTZeroizer.zeroize(&totalBytesLow)
        CTZeroizer.zeroize(&totalBytesHigh)
    }

    /// Returns `true` iff every chaining register, counter, and byte of the internal block buffer is zero.
    var isZeroedState: Bool {
        let regs = h0 | h1 | h2 | h3 | h4 | h5 | h6 | h7 | totalBytesLow | totalBytesHigh
        return regs == 0 && bufferCount == 0 && buffer.allSatisfy { $0 == 0 }
    }

    private mutating func finalizeInPlace() -> [UInt8] {
        let (bitLengthHigh, bitLengthLow) = Self.encodeBitLength128(
            bytesLow: totalBytesLow,
            bytesHigh: totalBytesHigh
        )

        buffer[bufferCount] = 0x80
        bufferCount += 1

        if bufferCount > Self.paddingLimit {
            for index in bufferCount..<Self.blockByteCount {
                buffer[index] = 0
            }
            compressBufferedBlock()
            bufferCount = 0
        }

        for index in bufferCount..<Self.paddingLimit {
            buffer[index] = 0
        }

        Self.storeBigEndianUInt64(bitLengthHigh, into: &buffer, offset: Self.paddingLimit)
        Self.storeBigEndianUInt64(bitLengthLow, into: &buffer, offset: Self.paddingLimit + 8)
        compressBufferedBlock()
        bufferCount = 0

        var digest = [UInt8](repeating: 0, count: Self.digestByteCount)
        Self.storeBigEndianUInt64(h0, into: &digest, offset: 0)
        Self.storeBigEndianUInt64(h1, into: &digest, offset: 8)
        Self.storeBigEndianUInt64(h2, into: &digest, offset: 16)
        Self.storeBigEndianUInt64(h3, into: &digest, offset: 24)
        Self.storeBigEndianUInt64(h4, into: &digest, offset: 32)
        Self.storeBigEndianUInt64(h5, into: &digest, offset: 40)
        return digest
    }

    private mutating func addByteCount(_ count: UInt64) {
        let (newLow, overflow) = totalBytesLow.addingReportingOverflow(count)
        totalBytesLow = newLow
        if overflow {
            totalBytesHigh &+= 1
        }
    }

    private mutating func updateContiguous(_ storage: UnsafeBufferPointer<UInt8>) {
        let total = storage.count
        guard total > 0 else {
            return
        }
        addByteCount(UInt64(total))

        var offset = 0
        if bufferCount > 0 {
            let needed = Self.blockByteCount - bufferCount
            let toCopy = total < needed ? total : needed
            for index in 0..<toCopy {
                buffer[bufferCount + index] = storage[index]
            }
            bufferCount += toCopy
            offset += toCopy
            if bufferCount == Self.blockByteCount {
                compressBufferedBlock()
                bufferCount = 0
            }
        }

        while total - offset >= Self.blockByteCount {
            compressBlock(from: storage, offset: offset)
            offset += Self.blockByteCount
        }

        while offset < total {
            buffer[bufferCount] = storage[offset]
            bufferCount += 1
            offset += 1
        }
    }

    private mutating func compressBufferedBlock() {
        buffer.withUnsafeBufferPointer { storage in
            compressBlock(from: storage, offset: 0)
        }
    }

    /// Compresses one 128-byte block using a stack-allocated 16-word rolling message schedule
    /// (zero per-block heap allocation).
    private mutating func compressBlock(from storage: UnsafeBufferPointer<UInt8>, offset: Int) {
        withUnsafeTemporaryAllocation(of: UInt64.self, capacity: 16) { w in
            for index in 0..<16 {
                w[index] = Self.loadBigEndianUInt64(storage, offset: offset + index * 8)
            }

            var a = h0
            var b = h1
            var c = h2
            var d = h3
            var e = h4
            var f = h5
            var g = h6
            var h = h7

            let constants = Self.roundConstants
            for index in 0..<80 {
                let word: UInt64
                if index < 16 {
                    word = w[index]
                } else {
                    let s0 = Self.sigma0(w[(index + 1) & 15])
                    let s1 = Self.sigma1(w[(index + 14) & 15])
                    let next = w[index & 15] &+ s0 &+ w[(index + 9) & 15] &+ s1
                    w[index & 15] = next
                    word = next
                }
                let t1 = h &+ Self.bigSigma1(e) &+ Self.choose(e, f, g) &+ constants[index] &+ word
                let t2 = Self.bigSigma0(a) &+ Self.majority(a, b, c)
                h = g
                g = f
                f = e
                e = d &+ t1
                d = c
                c = b
                b = a
                a = t1 &+ t2
            }

            h0 &+= a
            h1 &+= b
            h2 &+= c
            h3 &+= d
            h4 &+= e
            h5 &+= f
            h6 &+= g
            h7 &+= h

            if wipeWorkingState, let base = w.baseAddress {
                CTZeroizer.zeroize(UnsafeMutableRawPointer(base), count: 16 * MemoryLayout<UInt64>.stride)
            }
        }
    }

    @inline(__always)
    private static func rotr(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x >> n) | (x << (64 &- n))
    }

    @inline(__always)
    private static func choose(_ x: UInt64, _ y: UInt64, _ z: UInt64) -> UInt64 {
        (x & y) ^ (~x & z)
    }

    @inline(__always)
    private static func majority(_ x: UInt64, _ y: UInt64, _ z: UInt64) -> UInt64 {
        (x & y) ^ (x & z) ^ (y & z)
    }

    @inline(__always)
    private static func bigSigma0(_ x: UInt64) -> UInt64 {
        rotr(x, 28) ^ rotr(x, 34) ^ rotr(x, 39)
    }

    @inline(__always)
    private static func bigSigma1(_ x: UInt64) -> UInt64 {
        rotr(x, 14) ^ rotr(x, 18) ^ rotr(x, 41)
    }

    @inline(__always)
    private static func sigma0(_ x: UInt64) -> UInt64 {
        rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7)
    }

    @inline(__always)
    private static func sigma1(_ x: UInt64) -> UInt64 {
        rotr(x, 19) ^ rotr(x, 61) ^ (x >> 6)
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
