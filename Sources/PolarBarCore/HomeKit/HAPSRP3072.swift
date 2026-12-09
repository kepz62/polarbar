// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HAPSRP3072.swift — Pure-Swift RFC 5054 3072-bit SRP-6a for HAP-IP R2
//
// Implements HomeKit Pair-Setup SRP-6a over RFC 5054 3072-bit safe prime `N`
// and generator `g = 5` using strictly Apple system frameworks (`Foundation` +
// `CryptoKit.SHA512` + `Security.SecRandomCopyBytes`):
//   - Verified against the embedded Apple `HomeKitADK` `HAPCryptoTest.c` vector
//     (`v`, `B`, `u`, `K`, `M1`, `M2`).
//   - Enforces ``: `b` sampled so `B != 0` and `PAD384(B)[0] != 0x00`;
//     `A` validated `1...384` bytes and `A mod N != 0`; `u != 0`; constant-time
//     64-byte XOR comparison for client proof `M1`.
//   - Uses `[UInt32]` little-endian limbs with CIOS Montgomery modular
//     exponentiation for fast (< 5 ms) 3072-bit arithmetic.
// ============================================================================

import CryptoKit
import Foundation
import Security

/// Errors thrown during SRP-6a validation (`A mod N == 0`, `u == 0`, etc.).
public enum HAPSRP3072Error: Error, LocalizedError, Equatable, Sendable {
    case invalidPublicKey
    case invalidRandomGeneration
    case invalidProof

    public var errorDescription: String? {
        switch self {
        case .invalidPublicKey:
            return "Invalid SRP-3072 public key."
        case .invalidRandomGeneration:
            return "Failed generating CSPRNG SRP bytes."
        case .invalidProof:
            return "SRP-3072 proof verification failed."
        }
    }
}

/// Output of server-side SRP-6a session evaluation (`M3` verification & `M4` proof).
public struct HAPSRP3072ServerSessionResult: Equatable, Sendable {
    public let u: Data
    public let sessionKeyK: Data
    public let expectedM1: Data
    public let serverM2: Data
}

/// Output of client-side SRP-6a calculation (used by tests and loopback verification).
public struct HAPSRP3072ClientSessionResult: Equatable, Sendable {
    public let sessionKeyK: Data
    public let m1: Data
    public let expectedM2: Data
}

/// Pure-Swift RFC 5054 3072-bit SRP-6a primitives.
public enum HAPSRP3072 {
    /// Byte length of RFC 5054 3072-bit prime `N`.
    public static let modulusBytes = 384

    /// RFC 5054 3072-bit safe prime `N` (`384` bytes, big-endian).
    public static let primeNHex =
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64" +
        "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
        "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B" +
        "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C" +
        "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31" +
        "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"

    public static let primeNBytes: Data = dataFromHex(primeNHex)
    private static let primeN = BigUInt32(bigEndianData: primeNBytes)
    private static let generatorG = BigUInt32(uInt32: 5)
    private static let n0Prime: UInt32 = computeMontgomeryN0Prime(primeN.limbs[0])
    private static let rSquaredPadded: [UInt32] = {
        let k = primeN.limbs.count
        var r2Limbs = [UInt32](repeating: 0, count: 2 * k + 1)
        r2Limbs[2 * k] = 1
        let r2 = BigUInt32(limbs: r2Limbs).mod(primeN)
        return paddedLimbs(r2, count: k)
    }()

    /// Left-pads big-endian bytes to 384 bytes (`PAD384`).
    public static func pad384(_ data: Data) -> Data {
        if data.count >= modulusBytes {
            return Data(data.suffix(modulusBytes))
        }
        return Data(repeating: 0, count: modulusBytes - data.count) + data
    }

    /// Strips leading `0x00` bytes (`strip0`, returning single `[0]` if all zeros).
    public static func stripLeadingZeros(_ data: Data) -> Data {
        if let firstNonZero = data.firstIndex(where: { $0 != 0 }) {
            return Data(data[firstNonZero...])
        }
        return Data([0])
    }

    /// Constant-time 64-byte equality check for SRP proof `M1` (``).
    public static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) {
            diff |= (a ^ b)
        }
        return diff == 0
    }

    /// Computes SRP private key `x = SHA512(salt || SHA512(username:password))`.
    public static func computeX(username: String, password: String, salt: Data) -> Data {
        let userPass = Data("\(username):\(password)".utf8)
        let inner = Data(SHA512.hash(data: userPass))
        var outerInput = Data(salt)
        outerInput.append(inner)
        return Data(SHA512.hash(data: outerInput))
    }

    /// Computes SRP multiplier `k = SHA512(PAD384(N) || PAD384(g))`.
    public static func computeK() -> Data {
        var input = pad384(primeNBytes)
        input.append(pad384(Data([0x05])))
        return Data(SHA512.hash(data: input))
    }

    /// Computes `H_Ng = SHA512(PAD384(N)) XOR SHA512(Data([0x05]))`.
    public static func computeHNg() -> Data {
        let hN = Data(SHA512.hash(data: pad384(primeNBytes)))
        let hG = Data(SHA512.hash(data: Data([0x05])))
        return Data(zip(hN, hG).map { $0 ^ $1 })
    }

    /// Client-side ephemeral public key `A = g^a mod N`.
    public static func clientPublicKey(privateKeyA: Data) -> Data {
        let aBig = BigUInt32(bigEndianData: privateKeyA)
        return pad384(modPowPrimeN(generatorG, aBig).toBigEndianData())
    }

    /// Client-side SRP session computation (`K`, `M1`, `expectedM2`).
    public static func clientComputeSession(
        username: String = "Pair-Setup",
        setupCode: String,
        salt: Data,
        clientPrivateA: Data,
        clientPublicA: Data,
        serverPublicB: Data
    ) throws -> HAPSRP3072ClientSessionResult {
        guard !serverPublicB.isEmpty, serverPublicB.count <= modulusBytes else {
            throw HAPSRP3072Error.invalidPublicKey
        }
        let rawB = BigUInt32(bigEndianData: serverPublicB)
        guard !rawB.isZero, rawB < primeN else {
            throw HAPSRP3072Error.invalidPublicKey
        }
        let bBig = rawB
        let padA = pad384(clientPublicA)
        let padB = pad384(serverPublicB)
        var uIn = padA
        uIn.append(padB)
        let uData = Data(SHA512.hash(data: uIn))
        let uBig = BigUInt32(bigEndianData: uData)
        guard !uBig.isZero else {
            throw HAPSRP3072Error.invalidPublicKey
        }

        let xData = computeX(username: username, password: setupCode, salt: salt)
        let xBig = BigUInt32(bigEndianData: xData)
        let aBig = BigUInt32(bigEndianData: clientPrivateA)
        let kBig = BigUInt32(bigEndianData: computeK()).mod(primeN)

        let gx = modPowPrimeN(generatorG, xBig, fixedBitWidth: 512)
        let kgx = kBig.mul(gx).mod(primeN)
        let base = bBig.subMod(kgx, modulus: primeN)
        let ux = uBig.mul(xBig)
        let exp = aBig.add(ux)
        let sBig = modPowPrimeN(base, exp, fixedBitWidth: 1025)
        let sStripped = stripLeadingZeros(pad384(sBig.toBigEndianData()))
        let keyK = Data(SHA512.hash(data: sStripped))

        var m1Input = computeHNg()
        m1Input.append(contentsOf: SHA512.hash(data: Data(username.utf8)))
        m1Input.append(salt)
        m1Input.append(stripLeadingZeros(padA))
        m1Input.append(stripLeadingZeros(padB))
        m1Input.append(keyK)
        let m1 = Data(SHA512.hash(data: m1Input))

        var m2Input = padA
        m2Input.append(m1)
        m2Input.append(keyK)
        let expectedM2 = Data(SHA512.hash(data: m2Input))

        return HAPSRP3072ClientSessionResult(sessionKeyK: keyK, m1: m1, expectedM2: expectedM2)
    }

    fileprivate static func computeVerifierV(username: String, password: String, salt: Data) -> BigUInt32 {
        let x = BigUInt32(bigEndianData: computeX(username: username, password: password, salt: salt))
        return modPowPrimeN(generatorG, x, fixedBitWidth: 512)
    }

    fileprivate static func computePublicKeyB(verifierV: BigUInt32, privateB: BigUInt32) -> Data {
        let kBig = BigUInt32(bigEndianData: computeK()).mod(primeN)
        let kv = kBig.mul(verifierV).mod(primeN)
        let gb = modPowPrimeN(generatorG, privateB, fixedBitWidth: 256)
        let b = kv.add(gb).mod(primeN)
        return pad384(b.toBigEndianData())
    }

    fileprivate static func evaluateServerSession(
        username: String,
        salt: Data,
        verifierV: BigUInt32,
        privateB: BigUInt32,
        publicKeyB: Data,
        clientPublicKeyA: Data
    ) throws -> HAPSRP3072ServerSessionResult {
        guard !clientPublicKeyA.isEmpty, clientPublicKeyA.count <= modulusBytes else {
            throw HAPSRP3072Error.invalidPublicKey
        }
        let rawA = BigUInt32(bigEndianData: clientPublicKeyA)
        // RFC 5054 §2.5.4 + : reject A == 0 or A >= N (`0 < A < N`).
        guard !rawA.isZero, rawA < primeN else {
            throw HAPSRP3072Error.invalidPublicKey
        }
        let aBig = rawA

        let padA = pad384(clientPublicKeyA)
        let padB = pad384(publicKeyB)
        var uInput = padA
        uInput.append(padB)
        let uData = Data(SHA512.hash(data: uInput))
        let uBig = BigUInt32(bigEndianData: uData)
        guard !uBig.isZero else {
            throw HAPSRP3072Error.invalidPublicKey
        }

        let vu = modPowPrimeN(verifierV, uBig, fixedBitWidth: 512)
        let avu = aBig.mul(vu).mod(primeN)
        let sBig = modPowPrimeN(avu, privateB, fixedBitWidth: 256)
        let sStripped = stripLeadingZeros(pad384(sBig.toBigEndianData()))
        let keyK = Data(SHA512.hash(data: sStripped))

        var m1Input = computeHNg()
        m1Input.append(contentsOf: SHA512.hash(data: Data(username.utf8)))
        m1Input.append(salt)
        m1Input.append(stripLeadingZeros(padA))
        m1Input.append(stripLeadingZeros(padB))
        m1Input.append(keyK)
        let expectedM1 = Data(SHA512.hash(data: m1Input))

        var m2Input = padA
        m2Input.append(expectedM1)
        m2Input.append(keyK)
        let serverM2 = Data(SHA512.hash(data: m2Input))

        return HAPSRP3072ServerSessionResult(
            u: uData,
            sessionKeyK: keyK,
            expectedM1: expectedM1,
            serverM2: serverM2
        )
    }

    // MARK: - Montgomery 3072-Bit Arithmetic

    private static func computeMontgomeryN0Prime(_ n0: UInt32) -> UInt32 {
        // Newton's method for n0^(-1) mod 2^32, then negate to get -n0^(-1) mod 2^32.
        var inv: UInt32 = 1
        for _ in 0..<5 {
            inv = inv &* (2 &- n0 &* inv)
        }
        return 0 &- inv
    }

    private static func modPowPrimeN(
        _ base: BigUInt32,
        _ exp: BigUInt32,
        fixedBitWidth: Int? = nil
    ) -> BigUInt32 {
        let k = primeN.limbs.count // 96 limbs for 3072-bit primeN
        let reducedBase = base.mod(primeN)
        if reducedBase.isZero && exp.isZero {
            return BigUInt32(uInt32: 1)
        }

        let onePadded = paddedLimbs(BigUInt32(uInt32: 1), count: k)
        let basePadded = paddedLimbs(reducedBase, count: k)

        var acc = montgomeryMul(onePadded, rSquaredPadded, mod: primeN.limbs, n0Prime: n0Prime)
        var cur = montgomeryMul(basePadded, rSquaredPadded, mod: primeN.limbs, n0Prime: n0Prime)

        let totalBits = max(fixedBitWidth ?? (k * 32), exp.bitLength)
        let expLimbCount = max(1, (totalBits + 31) / 32)
        let expLimbs = paddedLimbs(exp, count: expLimbCount)

        for bitIndex in 0..<totalBits {
            let candidate = montgomeryMul(acc, cur, mod: primeN.limbs, n0Prime: n0Prime)
            let bitVal = (expLimbs[bitIndex >> 5] >> (bitIndex & 31)) & 1
            let mask: UInt32 = 0 &- bitVal
            let invMask: UInt32 = ~mask
            for i in 0..<k {
                acc[i] = (candidate[i] & mask) | (acc[i] & invMask)
            }
            if bitIndex + 1 < totalBits {
                cur = montgomeryMul(cur, cur, mod: primeN.limbs, n0Prime: n0Prime)
            }
        }

        let res = montgomeryMul(acc, onePadded, mod: primeN.limbs, n0Prime: n0Prime)
        return BigUInt32(limbs: res)
    }

    private static func paddedLimbs(_ value: BigUInt32, count: Int) -> [UInt32] {
        var out = value.limbs
        if out.count < count {
            out.append(contentsOf: repeatElement(0, count: count - out.count))
        }
        return out
    }

    /// CIOS Montgomery multiplication: returns `(a * b * R^-1) mod mod` as `k` limbs.
    private static func montgomeryMul(
        _ a: [UInt32],
        _ b: [UInt32],
        mod: [UInt32],
        n0Prime: UInt32
    ) -> [UInt32] {
        let k = mod.count
        var t = [UInt32](repeating: 0, count: k + 2)

        for i in 0..<k {
            var carry: UInt64 = 0
            let ai = UInt64(a[i])
            for j in 0..<k {
                let prod = ai &* UInt64(b[j]) &+ UInt64(t[j]) &+ carry
                t[j] = UInt32(truncatingIfNeeded: prod)
                carry = prod >> 32
            }
            let sumTop = UInt64(t[k]) &+ carry
            t[k] = UInt32(truncatingIfNeeded: sumTop)
            t[k + 1] = UInt32(truncatingIfNeeded: sumTop >> 32)

            let m = t[0] &* n0Prime
            let m0 = UInt64(m) &* UInt64(mod[0]) &+ UInt64(t[0])
            var mCarry = m0 >> 32
            for j in 1..<k {
                let prod = UInt64(m) &* UInt64(mod[j]) &+ UInt64(t[j]) &+ mCarry
                t[j - 1] = UInt32(truncatingIfNeeded: prod)
                mCarry = prod >> 32
            }
            let mSum = UInt64(t[k]) &+ mCarry
            t[k - 1] = UInt32(truncatingIfNeeded: mSum)
            t[k] = t[k + 1] &+ UInt32(truncatingIfNeeded: mSum >> 32)
        }

        // Constant-time branchless final subtraction (`t - mod`, select via borrow mask).
        var sub = [UInt32](repeating: 0, count: k)
        var borrow: Int64 = 0
        for idx in 0..<k {
            let diff = Int64(t[idx]) - Int64(mod[idx]) - borrow
            sub[idx] = UInt32(truncatingIfNeeded: diff)
            borrow = (diff >> 63) & 1
        }
        let finalBorrow = Int64(t[k]) - borrow
        let useSubMask = UInt32(truncatingIfNeeded: ~(finalBorrow >> 63))
        let keepMask = ~useSubMask
        var out = [UInt32](repeating: 0, count: k)
        for idx in 0..<k {
            out[idx] = (sub[idx] & useSubMask) | (t[idx] & keepMask)
        }
        return out
    }

    private static func dataFromHex(_ hex: String) -> Data {
        let bytes = Array(hex.utf8)
        var out = Data()
        out.reserveCapacity(bytes.count / 2)
        var i = 0
        while i + 1 < bytes.count {
            let hi = hexNibble(bytes[i])
            let lo = hexNibble(bytes[i + 1])
            out.append((hi << 4) | lo)
            i += 2
        }
        return out
    }

    private static func hexNibble(_ ascii: UInt8) -> UInt8 {
        switch ascii {
        case 0x30...0x39: return ascii - 0x30
        case 0x41...0x46: return ascii - 0x41 + 10
        case 0x61...0x66: return ascii - 0x61 + 10
        default: return 0
        }
    }
}

/// Server-side SRP-6a handshake session (`Pair-Setup M1 -> M4`).
public final class HAPSRP3072ServerSession: Sendable {
    public let username: String
    public let salt: Data
    public let verifierV: Data
    public let publicKeyB: Data

    private let verifierBig: BigUInt32
    private let privateB: BigUInt32

    /// Production initializer generating CSPRNG `salt` (16 B) and `b` (32 B) until `B != 0` & `PAD384(B)[0] != 0x00` (``).
    public init(username: String = "Pair-Setup", setupCode: String) throws {
        var saltBytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, 16, &saltBytes) == errSecSuccess else {
            throw HAPSRP3072Error.invalidRandomGeneration
        }
        let saltData = Data(saltBytes)
        let vBig = HAPSRP3072.computeVerifierV(username: username, password: setupCode, salt: saltData)

        var chosenB: BigUInt32?
        var chosenPubB: Data?
        for _ in 0..<64 {
            var bBytes = [UInt8](repeating: 0, count: 32)
            guard SecRandomCopyBytes(kSecRandomDefault, 32, &bBytes) == errSecSuccess else {
                throw HAPSRP3072Error.invalidRandomGeneration
            }
            let bBig = BigUInt32(bigEndianData: Data(bBytes))
            guard !bBig.isZero else { continue }
            let pubB = HAPSRP3072.computePublicKeyB(verifierV: vBig, privateB: bBig)
            // Guarantee full 384-byte non-zero leading byte width per HomeKitADK / .
            if pubB.count == HAPSRP3072.modulusBytes, pubB[pubB.startIndex] != 0x00, pubB.contains(where: { $0 != 0 }) {
                chosenB = bBig
                chosenPubB = pubB
                break
            }
        }
        guard let finalB = chosenB, let finalPubB = chosenPubB else {
            throw HAPSRP3072Error.invalidRandomGeneration
        }

        self.username = username
        self.salt = saltData
        self.verifierBig = vBig
        self.verifierV = HAPSRP3072.pad384(vBig.toBigEndianData())
        self.privateB = finalB
        self.publicKeyB = finalPubB
    }

    private init(username: String, salt: Data, verifierBig: BigUInt32, privateB: BigUInt32, publicKeyB: Data) {
        self.username = username
        self.salt = salt
        self.verifierBig = verifierBig
        self.verifierV = HAPSRP3072.pad384(verifierBig.toBigEndianData())
        self.privateB = privateB
        self.publicKeyB = publicKeyB
    }

    /// Deterministic test initializer for validating against the Apple `HomeKitADK` vector.
    public static func forTesting(
        username: String,
        password: String,
        salt: Data,
        privateB: Data
    ) throws -> HAPSRP3072ServerSession {
        let vBig = HAPSRP3072.computeVerifierV(username: username, password: password, salt: salt)
        let bBig = BigUInt32(bigEndianData: privateB)
        let pubB = HAPSRP3072.computePublicKeyB(verifierV: vBig, privateB: bBig)
        return HAPSRP3072ServerSession(
            username: username,
            salt: salt,
            verifierBig: vBig,
            privateB: bBig,
            publicKeyB: pubB
        )
    }

    public func computeSession(clientPublicKeyA: Data) throws -> HAPSRP3072ServerSessionResult {
        try HAPSRP3072.evaluateServerSession(
            username: username,
            salt: salt,
            verifierV: verifierBig,
            privateB: privateB,
            publicKeyB: publicKeyB,
            clientPublicKeyA: clientPublicKeyA
        )
    }

    public func verifyClientProof(_ m1: Data, against result: HAPSRP3072ServerSessionResult) -> Bool {
        HAPSRP3072.constantTimeEqual(m1, result.expectedM1)
    }
}

// MARK: - Minimal Arbitrary-Precision Unsigned Integer (`[UInt32]` Little-Endian Limbs)

private struct BigUInt32: Equatable, Sendable {
    var limbs: [UInt32]

    init(limbs: [UInt32]) {
        var copy = limbs
        while copy.last == 0 {
            copy.removeLast()
        }
        self.limbs = copy
    }

    init(uInt32: UInt32) {
        self.limbs = uInt32 == 0 ? [] : [uInt32]
    }

    init(bigEndianData data: Data) {
        var bytes = [UInt8](data)
        while bytes.first == 0 {
            bytes.removeFirst()
        }
        guard !bytes.isEmpty else {
            self.init(limbs: [])
            return
        }
        var out: [UInt32] = []
        var idx = bytes.count
        while idx > 0 {
            let start = max(0, idx - 4)
            var limb: UInt32 = 0
            for b in bytes[start..<idx] {
                limb = (limb << 8) | UInt32(b)
            }
            out.append(limb)
            idx = start
        }
        self.init(limbs: out)
    }

    var isZero: Bool { limbs.isEmpty }

    var bitLength: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }

    func bit(at index: Int) -> Bool {
        let limbIdx = index / 32
        guard limbIdx < limbs.count else { return false }
        return ((limbs[limbIdx] >> (index % 32)) & 1) != 0
    }

    func toBigEndianData() -> Data {
        guard !limbs.isEmpty else { return Data([0]) }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(limbs.count * 4)
        for limb in limbs.reversed() {
            bytes.append(UInt8((limb >> 24) & 0xFF))
            bytes.append(UInt8((limb >> 16) & 0xFF))
            bytes.append(UInt8((limb >> 8) & 0xFF))
            bytes.append(UInt8(limb & 0xFF))
        }
        while bytes.count > 1 && bytes.first == 0 {
            bytes.removeFirst()
        }
        return Data(bytes)
    }

    static func < (lhs: BigUInt32, rhs: BigUInt32) -> Bool {
        if lhs.limbs.count != rhs.limbs.count {
            return lhs.limbs.count < rhs.limbs.count
        }
        for idx in stride(from: lhs.limbs.count - 1, through: 0, by: -1) {
            if lhs.limbs[idx] != rhs.limbs[idx] {
                return lhs.limbs[idx] < rhs.limbs[idx]
            }
        }
        return false
    }

    static func >= (lhs: BigUInt32, rhs: BigUInt32) -> Bool {
        !(lhs < rhs)
    }

    func add(_ other: BigUInt32) -> BigUInt32 {
        let maxCount = max(limbs.count, other.limbs.count)
        var out = [UInt32](repeating: 0, count: maxCount)
        var carry: UInt64 = 0
        for i in 0..<maxCount {
            let a = i < limbs.count ? UInt64(limbs[i]) : 0
            let b = i < other.limbs.count ? UInt64(other.limbs[i]) : 0
            let sum = a + b + carry
            out[i] = UInt32(truncatingIfNeeded: sum)
            carry = sum >> 32
        }
        if carry != 0 {
            out.append(UInt32(truncatingIfNeeded: carry))
        }
        return BigUInt32(limbs: out)
    }

    func sub(_ other: BigUInt32) -> BigUInt32 {
        var out = [UInt32](repeating: 0, count: limbs.count)
        var borrow: Int64 = 0
        for i in 0..<limbs.count {
            let a = Int64(limbs[i])
            let b = i < other.limbs.count ? Int64(other.limbs[i]) : 0
            let diff = a - b - borrow
            if diff < 0 {
                out[i] = UInt32(truncatingIfNeeded: diff + (Int64(1) << 32))
                borrow = 1
            } else {
                out[i] = UInt32(truncatingIfNeeded: diff)
                borrow = 0
            }
        }
        return BigUInt32(limbs: out)
    }

    func subMod(_ other: BigUInt32, modulus: BigUInt32) -> BigUInt32 {
        let a = self.mod(modulus)
        let b = other.mod(modulus)
        if a >= b {
            return a.sub(b)
        }
        return a.add(modulus).sub(b)
    }

    func mul(_ other: BigUInt32) -> BigUInt32 {
        guard !isZero, !other.isZero else { return BigUInt32(uInt32: 0) }
        var out = [UInt32](repeating: 0, count: limbs.count + other.limbs.count)
        for i in 0..<limbs.count {
            var carry: UInt64 = 0
            let ai = UInt64(limbs[i])
            for j in 0..<other.limbs.count {
                let prod = ai &* UInt64(other.limbs[j]) &+ UInt64(out[i + j]) &+ carry
                out[i + j] = UInt32(truncatingIfNeeded: prod)
                carry = prod >> 32
            }
            out[i + other.limbs.count] &+= UInt32(truncatingIfNeeded: carry)
        }
        return BigUInt32(limbs: out)
    }

    private func shiftLeftOneAndSetBit(_ bitValue: Bool) -> BigUInt32 {
        var out = [UInt32](repeating: 0, count: limbs.count)
        var carry: UInt32 = bitValue ? 1 : 0
        for i in 0..<limbs.count {
            let nextCarry = limbs[i] >> 31
            out[i] = (limbs[i] << 1) | carry
            carry = nextCarry
        }
        if carry != 0 {
            out.append(carry)
        }
        return BigUInt32(limbs: out)
    }

    func mod(_ modulus: BigUInt32) -> BigUInt32 {
        guard !(self < modulus) else { return self }
        var rem = BigUInt32(uInt32: 0)
        for bitIndex in stride(from: bitLength - 1, through: 0, by: -1) {
            rem = rem.shiftLeftOneAndSetBit(bit(at: bitIndex))
            if rem >= modulus {
                rem = rem.sub(modulus)
            }
        }
        return rem
    }
}
