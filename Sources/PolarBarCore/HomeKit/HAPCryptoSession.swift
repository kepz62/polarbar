// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HAPCryptoSession.swift — HAP-IP R2 Pair-Setup, Pair-Verify, /pairings & AEAD
//
// Implements complete HAP-IP R2 security session state machines (specification,
// specification , `):
//   - `Pair-Setup` (`M1 -> M3 -> M5`): Exact M1 gate ordering (`Unavailable` ->
//     `MaxTries >= 100` -> `10 s Backoff` -> `Method/Flags 0x13` -> `Busy`),
//     immediate slot release on any error / M6 / disconnect, and Ed25519 identity
//     exchange.
//   - `Pair-Verify` (`M1 -> M3`): Curve25519 ECDH with constant-time all-zero
//     low-order point check (`RFC 7748 §6.1`), case-preserving raw byte
//     `kTLVType_Identifier` matching, and directional ChaCha20-Poly1305 AEAD keys.
//   - `/pairings` (`Add = 0x03`, `Remove = 0x04`, `List = 0x05`): Admin-only,
//     last-admin demotion protection, max 16 peers, non-admin purge when last
//     admin is removed.
//   - `HAPAEADSessionCipher`: `[2B LE len][ciphertext][16B Poly1305 tag]` stream
//     reassembly rejecting `length == 0` or `> 1024`, nonce wrap guard, and
//     zeroization on Poly1305 failure (``).
// ============================================================================

import CryptoKit
import Foundation

/// Errors thrown by HAP-IP AEAD framing and session state machines.
public enum HAPCryptoError: Error, LocalizedError, Equatable, Sendable {
    case invalidFrameLength(Int)
    case authenticationFailed
    case nonceExhausted
    case malformedCryptoState

    public var errorDescription: String? {
        switch self {
        case .invalidFrameLength(let len):
            return "Invalid HAP AEAD frame length \(len)."
        case .authenticationFailed:
            return "HAP AEAD Poly1305 authentication failed."
        case .nonceExhausted:
            return "HAP AEAD nonce counter exhausted."
        case .malformedCryptoState:
            return "Malformed HAP cryptographic state."
        }
    }
}

/// Directional ChaCha20-Poly1305 AEAD cipher for one upgraded HAP-IP TCP session (``).
public final class HAPAEADSessionCipher: @unchecked Sendable {
    public static let maxChunkBytes = 1_024

    private let lock = NSLock()
    private var decryptKey: SymmetricKey?
    private var encryptKey: SymmetricKey?
    private var decryptNonceCounter: UInt64 = 0
    private var encryptNonceCounter: UInt64 = 0
    private var receiveBuffer = Data()
    private var invalidated = false

    public init(decryptKey: SymmetricKey, encryptKey: SymmetricKey) {
        self.decryptKey = decryptKey
        self.encryptKey = encryptKey
    }

    public func zeroize() {
        lock.withLock {
            invalidated = true
            decryptKey = nil
            encryptKey = nil
            receiveBuffer.removeAll(keepingCapacity: false)
        }
    }

    /// Feeds incoming TCP bytes and returns zero or more decrypted plaintext chunks (`1...1024 B` each).
    /// Immediately rejects `length == 0` or `length > 1024` or Poly1305 failure and zeroes keys (``).
    public func decryptIncoming(_ chunk: Data) throws -> [Data] {
        try lock.withLock {
            guard !invalidated, let decryptKey else {
                throw HAPCryptoError.authenticationFailed
            }
            receiveBuffer.append(chunk)
            var out: [Data] = []

            while receiveBuffer.count >= 2 {
                let b0 = UInt16(receiveBuffer[receiveBuffer.startIndex])
                let b1 = UInt16(receiveBuffer[receiveBuffer.index(after: receiveBuffer.startIndex)])
                let plaintextLen = Int(b0 | (b1 << 8))

                // Security invariant (``): reject 0-length or > 1024 B AEAD frames immediately.
                guard plaintextLen >= 1 && plaintextLen <= Self.maxChunkBytes else {
                    invalidated = true
                    self.decryptKey = nil
                    self.encryptKey = nil
                    receiveBuffer.removeAll(keepingCapacity: false)
                    throw HAPCryptoError.invalidFrameLength(plaintextLen)
                }

                let frameLen = 2 + plaintextLen + 16
                guard receiveBuffer.count >= frameLen else {
                    break
                }

                guard decryptNonceCounter < UInt64.max - 1 else {
                    invalidated = true
                    self.decryptKey = nil
                    self.encryptKey = nil
                    throw HAPCryptoError.nonceExhausted
                }

                let aadStart = receiveBuffer.startIndex
                let aadEnd = receiveBuffer.index(aadStart, offsetBy: 2)
                let ctEnd = receiveBuffer.index(aadEnd, offsetBy: plaintextLen)
                let tagEnd = receiveBuffer.index(ctEnd, offsetBy: 16)

                let aad = Data(receiveBuffer[aadStart..<aadEnd])
                let ciphertext = Data(receiveBuffer[aadEnd..<ctEnd])
                let tag = Data(receiveBuffer[ctEnd..<tagEnd])
                let nonce = Self.makeHAPNonce(counter: decryptNonceCounter)
                decryptNonceCounter += 1

                do {
                    let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
                    let plain = try ChaChaPoly.open(box, using: decryptKey, authenticating: aad)
                    out.append(plain)
                } catch {
                    invalidated = true
                    self.decryptKey = nil
                    self.encryptKey = nil
                    receiveBuffer.removeAll(keepingCapacity: false)
                    throw HAPCryptoError.authenticationFailed
                }

                receiveBuffer.removeSubrange(aadStart..<tagEnd)
            }
            return out
        }
    }

    /// Encrypts an arbitrary-sized plaintext payload into `<= 1024 B` HAP AEAD frames.
    public func encrypt(plaintext: Data) throws -> Data {
        try lock.withLock {
            guard !invalidated, let encryptKey else {
                throw HAPCryptoError.authenticationFailed
            }
            guard !plaintext.isEmpty else {
                return Data()
            }
            var framed = Data()
            var offset = plaintext.startIndex
            while offset < plaintext.endIndex {
                guard encryptNonceCounter < UInt64.max - 1 else {
                    invalidated = true
                    self.decryptKey = nil
                    self.encryptKey = nil
                    throw HAPCryptoError.nonceExhausted
                }
                let remaining = plaintext.distance(from: offset, to: plaintext.endIndex)
                let chunkLen = min(Self.maxChunkBytes, remaining)
                let nextOffset = plaintext.index(offset, offsetBy: chunkLen)
                let chunk = Data(plaintext[offset..<nextOffset])

                let lenLE = Data([UInt8(chunkLen & 0xFF), UInt8((chunkLen >> 8) & 0xFF)])
                let nonce = Self.makeHAPNonce(counter: encryptNonceCounter)
                encryptNonceCounter += 1

                let sealed = try ChaChaPoly.seal(chunk, using: encryptKey, nonce: nonce, authenticating: lenLE)
                framed.append(lenLE)
                framed.append(sealed.ciphertext)
                framed.append(sealed.tag)
                offset = nextOffset
            }
            return framed
        }
    }

    public static func makeHAPNonce(counter: UInt64) -> ChaChaPoly.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        var le = counter.littleEndian
        withUnsafeBytes(of: &le) { src in
            for i in 0..<8 {
                bytes[4 + i] = src[i]
            }
        }
        return try! ChaChaPoly.Nonce(data: bytes)
    }

    public static func makeHAPFixedNonce(_ ascii8: String) -> ChaChaPoly.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        let ascii = Array(ascii8.utf8)
        for i in 0..<min(8, ascii.count) {
            bytes[4 + i] = ascii[i]
        }
        return try! ChaChaPoly.Nonce(data: bytes)
    }
}

/// Per-TCP-connection cryptographic session state (`Pair-Setup`, `Pair-Verify`, AEAD).
public final class HAPSessionCryptoContext: @unchecked Sendable {
    public let sessionID = UUID()
    private let lock = NSLock()

    public var isEncrypted: Bool { lock.withLock { _aeadCipher != nil } }
    public var controllerIsAdmin: Bool { lock.withLock { _controllerIsAdmin } }
    public var controllerIdentifier: Data? { lock.withLock { _controllerIdentifier } }

    fileprivate enum PairSetupStage {
        case idle
        case awaitingM3(srp: HAPSRP3072ServerSession, expectedBridgeDeviceID: String, expectedSetupCode: String)
        case awaitingM5(sessionKeyK: Data, expectedBridgeDeviceID: String, expectedSetupCode: String)
    }

    fileprivate struct PairVerifyPending {
        let serverEphemeral: Curve25519.KeyAgreement.PrivateKey
        let clientPublicKeyRaw: Data
        let sharedSecret: SharedSecret
    }

    fileprivate var pairSetupStage: PairSetupStage = .idle
    fileprivate var pairVerifyPending: PairVerifyPending?
    private var _aeadCipher: HAPAEADSessionCipher?
    private var _controllerIsAdmin: Bool = false
    private var _controllerIdentifier: Data?

    public init() {}

    public func decryptIncomingAEAD(_ chunk: Data) throws -> [Data] {
        guard let cipher = lock.withLock({ _aeadCipher }) else {
            throw HAPCryptoError.malformedCryptoState
        }
        return try cipher.decryptIncoming(chunk)
    }

    public func encryptOutgoingAEAD(_ plaintext: Data) throws -> Data {
        guard let cipher = lock.withLock({ _aeadCipher }) else {
            throw HAPCryptoError.malformedCryptoState
        }
        return try cipher.encrypt(plaintext: plaintext)
    }

    public func closeAndZeroize() {
        let cipher = lock.withLock { () -> HAPAEADSessionCipher? in
            let c = _aeadCipher
            _aeadCipher = nil
            pairSetupStage = .idle
            pairVerifyPending = nil
            _controllerIsAdmin = false
            return c
        }
        cipher?.zeroize()
    }

    public func revokeAdminPrivilege() {
        lock.withLock {
            _controllerIsAdmin = false
        }
    }

    fileprivate func activateAEAD(
        cipher: HAPAEADSessionCipher,
        identifier: Data,
        isAdmin: Bool
    ) {
        lock.withLock {
            _aeadCipher = cipher
            _controllerIdentifier = identifier
            _controllerIsAdmin = isAdmin
            pairVerifyPending = nil
        }
    }

    fileprivate func withStateLock<T>(_ body: () throws -> T) rethrows -> T {
        try lock.withLock(body)
    }
}

/// Outcome of a `/pairings` operation indicating whether active controller sessions must close.
public struct HAPPairingsOutcome: Equatable, Sendable {
    public let responseTLV: Data
    public let removedControllerIdentifier: Data?
    public let purgedAllPairings: Bool
    public let demotedControllerIdentifier: Data?

    public init(
        responseTLV: Data,
        removedControllerIdentifier: Data?,
        purgedAllPairings: Bool,
        demotedControllerIdentifier: Data? = nil
    ) {
        self.responseTLV = responseTLV
        self.removedControllerIdentifier = removedControllerIdentifier
        self.purgedAllPairings = purgedAllPairings
        self.demotedControllerIdentifier = demotedControllerIdentifier
    }
}

/// Thread-safe HAP-IP R2 cryptographic coordinator backed by `HAPPairingStore`.
public final class HAPCryptoCoordinator: @unchecked Sendable {
    private let pairingStore: HAPPairingStore
    private let nowProvider: @Sendable () -> Date
    private let lock = NSLock()

    private var activePairSetupSessionID: UUID?
    private var activePairSetupStartedAt: Date?
    private static let pairSetupSlotTimeoutSeconds: TimeInterval = 30.0

    public init(
        pairingStore: HAPPairingStore,
        nowProvider: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.pairingStore = pairingStore
        self.nowProvider = nowProvider
    }

    /// Returns `true` if `sessionID` currently holds the single-flight Pair-Setup slot (``).
    public func isActivePairSetupSession(_ sessionID: UUID) -> Bool {
        lock.withLock { activePairSetupSessionID == sessionID }
    }

    /// Releases the single-flight Pair-Setup slot immediately if `session` held it (``).
    public func sessionDisconnected(_ session: HAPSessionCryptoContext) {
        lock.withLock {
            if activePairSetupSessionID == session.sessionID {
                activePairSetupSessionID = nil
                activePairSetupStartedAt = nil
            }
        }
        session.closeAndZeroize()
    }

    /// Clears any active single-flight Pair-Setup slot across a full pairing reset.
    public func resetSessionState() {
        lock.withLock {
            activePairSetupSessionID = nil
            activePairSetupStartedAt = nil
        }
    }

    // MARK: - Pair-Setup (`M1 -> M3 -> M5`, ``)

    public func handlePairSetup(tlvData: Data, session: HAPSessionCryptoContext) throws -> Data {
        let items: [HAPTLV8Item]
        do {
            items = try HAPTLV8.decode(tlvData)
        } catch {
            releasePairSetupSlot(for: session)
            throw error
        }
        guard let stateByte = items.uInt8(forTag: HAPTLV8Tag.state.rawValue) else {
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x02, error: .unknown)
        }

        switch stateByte {
        case 0x01:
            return try handlePairSetupM1(items: items, session: session)
        case 0x03:
            return try handlePairSetupM3(items: items, session: session)
        case 0x05:
            return try handlePairSetupM5(items: items, session: session)
        default:
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: stateByte &+ 1, error: .unknown)
        }
    }

    private func handlePairSetupM1(items: [HAPTLV8Item], session: HAPSessionCryptoContext) throws -> Data {
        releasePairSetupSlot(for: session)
        let now = nowProvider()
        let bridgeState = try pairingStore.loadOrCreate()

        // Exact M1 gate ordering:
        //   1. Already admin-paired -> 0x06 Unavailable (do NOT increment attempts!)
        if bridgeState.pairings.contains(where: \.isAdmin) {
            return Self.errorTLV(state: 0x02, error: .unavailable)
        }
        //   2. Persistent MaxTries (>= 100) -> 0x05 MaxTries
        if bridgeState.failedPairSetupAttempts >= 100 {
            return Self.errorTLV(state: 0x02, error: .maxTries)
        }
        //   3. Active 10 s backoff cooldown -> 0x03 Backoff
        if let backoffUntil = bridgeState.pairSetupBackoffUntil, now < backoffUntil {
            let remaining = max(1, Int(backoffUntil.timeIntervalSince(now).rounded(.up)))
            var leDelay = UInt32(remaining).littleEndian
            let delayData = withUnsafeBytes(of: &leDelay) { Data($0) }
            return HAPTLV8.encode([
                HAPTLV8Item(.state, byte: 0x02),
                HAPTLV8Item(.error, byte: HAPTLV8Error.backoff.rawValue),
                HAPTLV8Item(.retryDelay, value: delayData)
            ])
        }
        //   4. Method must be 0x00 or 0x01, and optional Flags (0x13) must be 0
        guard let method = items.uInt8(forTag: HAPTLV8Tag.method.rawValue),
              method == 0x00 || method == 0x01 else {
            return Self.errorTLV(state: 0x02, error: .unavailable)
        }
        if let flagsData = items.firstValue(forTag: HAPTLV8Tag.flags.rawValue) {
            let anyNonZero = flagsData.contains(where: { $0 != 0 })
            if anyNonZero {
                return Self.errorTLV(state: 0x02, error: .unavailable)
            }
        }
        //   5. Single-flight < 30 s Pair-Setup slot -> 0x07 Busy
        let acquired: Bool = lock.withLock {
            if let activeID = activePairSetupSessionID,
               activeID != session.sessionID,
               let started = activePairSetupStartedAt,
               now.timeIntervalSince(started) < Self.pairSetupSlotTimeoutSeconds {
                return false
            }
            activePairSetupSessionID = session.sessionID
            activePairSetupStartedAt = now
            return true
        }
        guard acquired else {
            return Self.errorTLV(state: 0x02, error: .busy)
        }

        let srp: HAPSRP3072ServerSession
        do {
            srp = try HAPSRP3072ServerSession(username: "Pair-Setup", setupCode: bridgeState.setupCode)
        } catch {
            releasePairSetupSlot(for: session)
            throw error
        }
        session.withStateLock {
            session.pairSetupStage = .awaitingM3(
                srp: srp,
                expectedBridgeDeviceID: bridgeState.bridgeDeviceID,
                expectedSetupCode: bridgeState.setupCode
            )
        }
        return HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x02),
            HAPTLV8Item(.publicKey, value: srp.publicKeyB),
            HAPTLV8Item(.salt, value: srp.salt)
        ])
    }

    private func handlePairSetupM3(items: [HAPTLV8Item], session: HAPSessionCryptoContext) throws -> Data {
        let stage = session.withStateLock { session.pairSetupStage }
        guard case .awaitingM3(let srp, let expectedBridgeDeviceID, let expectedSetupCode) = stage else {
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x04, error: .unknown)
        }
        let now = nowProvider()
        let ownsSlot = lock.withLock { () -> Bool in
            guard activePairSetupSessionID == session.sessionID else { return false }
            activePairSetupStartedAt = now
            return true
        }
        guard ownsSlot else {
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x04, error: .unknown)
        }

        guard let clientA = items.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue),
              let clientM1 = items.firstValue(forTag: HAPTLV8Tag.proof.rawValue),
              clientM1.count == 64 else {
            recordPairSetupFailure()
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x04, error: .authentication)
        }

        guard let srpResult = try? srp.computeSession(clientPublicKeyA: clientA),
              srp.verifyClientProof(clientM1, against: srpResult) else {
            recordPairSetupFailure()
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x04, error: .authentication)
        }

        session.withStateLock {
            session.pairSetupStage = .awaitingM5(
                sessionKeyK: srpResult.sessionKeyK,
                expectedBridgeDeviceID: expectedBridgeDeviceID,
                expectedSetupCode: expectedSetupCode
            )
        }
        return HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x04),
            HAPTLV8Item(.proof, value: srpResult.serverM2)
        ])
    }

    private func handlePairSetupM5(items: [HAPTLV8Item], session: HAPSessionCryptoContext) throws -> Data {
        let stage = session.withStateLock { session.pairSetupStage }
        guard case .awaitingM5(let sessionKeyK, let expectedBridgeDeviceID, let expectedSetupCode) = stage else {
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x06, error: .unknown)
        }
        let now = nowProvider()
        let ownsSlot = lock.withLock { () -> Bool in
            guard activePairSetupSessionID == session.sessionID else { return false }
            activePairSetupStartedAt = now
            return true
        }
        guard ownsSlot else {
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x06, error: .unknown)
        }
        guard let encrypted = items.firstValue(forTag: HAPTLV8Tag.encryptedData.rawValue),
              encrypted.count > 16 else {
            recordPairSetupFailure()
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x06, error: .authentication)
        }

        let encKey = Self.hkdfKey(
            ikm: sessionKeyK,
            salt: "Pair-Setup-Encrypt-Salt",
            info: "Pair-Setup-Encrypt-Info"
        )
        let ciphertext = encrypted.prefix(encrypted.count - 16)
        let tag = encrypted.suffix(16)

        let plainInner: Data
        do {
            let box = try ChaChaPoly.SealedBox(
                nonce: HAPAEADSessionCipher.makeHAPFixedNonce("PS-Msg05"),
                ciphertext: ciphertext,
                tag: tag
            )
            plainInner = try ChaChaPoly.open(box, using: encKey)
        } catch {
            recordPairSetupFailure()
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x06, error: .authentication)
        }

        guard let innerItems = try? HAPTLV8.decode(plainInner),
              let controllerID = innerItems.firstValue(forTag: HAPTLV8Tag.identifier.rawValue),
              (1...64).contains(controllerID.count),
              let controllerLTPK = innerItems.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue),
              controllerLTPK.count == 32,
              let signature = innerItems.firstValue(forTag: HAPTLV8Tag.signature.rawValue),
              let controllerSignPub = try? Curve25519.Signing.PublicKey(rawRepresentation: controllerLTPK) else {
            recordPairSetupFailure()
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x06, error: .authentication)
        }

        let controllerX = Self.hkdfBytes(
            ikm: sessionKeyK,
            salt: "Pair-Setup-Controller-Sign-Salt",
            info: "Pair-Setup-Controller-Sign-Info"
        )
        var signedData = controllerX
        signedData.append(controllerID)
        signedData.append(controllerLTPK)
        guard controllerSignPub.isValidSignature(signature, for: signedData) else {
            recordPairSetupFailure()
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x06, error: .authentication)
        }

        // Persist admin pairing (exact raw identifier bytes!) & reset attempt counters (``).
        let updatedState: HAPBridgeState
        do {
            updatedState = try pairingStore.update { state in
                guard state.bridgeDeviceID == expectedBridgeDeviceID,
                      state.setupCode == expectedSetupCode,
                      !state.pairings.contains(where: \.isAdmin) else {
                    throw HAPCryptoError.authenticationFailed
                }
                let pairing = HAPControllerPairing(
                    identifier: controllerID,
                    publicKey: controllerLTPK,
                    isAdmin: true
                )
                state.pairings.removeAll { $0.identifierData == controllerID }
                guard state.pairings.count < HAPBridgeState.maxPairings else {
                    throw HAPCryptoError.authenticationFailed
                }
                state.pairings.append(pairing)
                state.failedPairSetupAttempts = 0
                state.pairSetupBackoffUntil = nil
            }
        } catch {
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x06, error: .unavailable)
        }

        guard let accLTSKData = Data(base64Encoded: updatedState.accessoryLTSKBase64),
              let accLTPKData = Data(base64Encoded: updatedState.accessoryLTPKBase64),
              let accSigningKey = try? Curve25519.Signing.PrivateKey(rawRepresentation: accLTSKData) else {
            releasePairSetupSlot(for: session)
            return Self.errorTLV(state: 0x06, error: .unknown)
        }

        let accX = Self.hkdfBytes(
            ikm: sessionKeyK,
            salt: "Pair-Setup-Accessory-Sign-Salt",
            info: "Pair-Setup-Accessory-Sign-Info"
        )
        let accID = Data(updatedState.bridgeDeviceID.utf8)
        var accInfo = accX
        accInfo.append(accID)
        accInfo.append(accLTPKData)
        let accSignature = try accSigningKey.signature(for: accInfo)

        let m6Inner = HAPTLV8.encode([
            HAPTLV8Item(.identifier, value: accID),
            HAPTLV8Item(.publicKey, value: accLTPKData),
            HAPTLV8Item(.signature, value: accSignature)
        ])
        let m6Sealed = try ChaChaPoly.seal(
            m6Inner,
            using: encKey,
            nonce: HAPAEADSessionCipher.makeHAPFixedNonce("PS-Msg06")
        )
        var m6Encrypted = Data(m6Sealed.ciphertext)
        m6Encrypted.append(m6Sealed.tag)

        releasePairSetupSlot(for: session)
        return HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x06),
            HAPTLV8Item(.encryptedData, value: m6Encrypted)
        ])
    }

    private func recordPairSetupFailure() {
        let now = nowProvider()
        _ = try? pairingStore.update { state in
            state.failedPairSetupAttempts = min(100, state.failedPairSetupAttempts + 1)
            if state.failedPairSetupAttempts >= 3 {
                state.pairSetupBackoffUntil = now.addingTimeInterval(10.0)
            }
        }
    }

    private func releasePairSetupSlot(for session: HAPSessionCryptoContext) {
        session.withStateLock {
            session.pairSetupStage = .idle
        }
        lock.withLock {
            if activePairSetupSessionID == session.sessionID {
                activePairSetupSessionID = nil
                activePairSetupStartedAt = nil
            }
        }
    }

    // MARK: - Pair-Verify (`M1 -> M3`, ``, ``)

    public func handlePairVerify(tlvData: Data, session: HAPSessionCryptoContext) throws -> Data {
        let items = try HAPTLV8.decode(tlvData)
        guard let stateByte = items.uInt8(forTag: HAPTLV8Tag.state.rawValue) else {
            return Self.errorTLV(state: 0x02, error: .unknown)
        }

        switch stateByte {
        case 0x01:
            return try handlePairVerifyM1(items: items, session: session)
        case 0x03:
            return try handlePairVerifyM3(items: items, session: session)
        default:
            return Self.errorTLV(state: stateByte &+ 1, error: .unknown)
        }
    }

    private func handlePairVerifyM1(items: [HAPTLV8Item], session: HAPSessionCryptoContext) throws -> Data {
        session.withStateLock {
            session.pairVerifyPending = nil
        }
        let bridgeState = try pairingStore.loadOrCreate()
        guard !bridgeState.pairings.isEmpty else {
            return Self.errorTLV(state: 0x02, error: .authentication)
        }

        guard let clientPubRaw = items.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue),
              clientPubRaw.count == 32,
              let clientPub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: clientPubRaw) else {
            return Self.errorTLV(state: 0x02, error: .authentication)
        }

        let serverEphemeral = Curve25519.KeyAgreement.PrivateKey()
        guard let sharedSecret = try? serverEphemeral.sharedSecretFromKeyAgreement(with: clientPub),
              Self.isNonZeroSharedSecret(sharedSecret) else {
            // RFC 7748 §6.1 low-order point guard (``).
            return Self.errorTLV(state: 0x02, error: .authentication)
        }

        guard let accLTSKData = Data(base64Encoded: bridgeState.accessoryLTSKBase64),
              let accSigningKey = try? Curve25519.Signing.PrivateKey(rawRepresentation: accLTSKData) else {
            return Self.errorTLV(state: 0x02, error: .unknown)
        }

        let serverPubRaw = serverEphemeral.publicKey.rawRepresentation
        let accID = Data(bridgeState.bridgeDeviceID.utf8)
        var accInfo = Data(serverPubRaw)
        accInfo.append(accID)
        accInfo.append(clientPubRaw)
        let accSignature = try accSigningKey.signature(for: accInfo)

        let innerTLV = HAPTLV8.encode([
            HAPTLV8Item(.identifier, value: accID),
            HAPTLV8Item(.signature, value: accSignature)
        ])

        let sessionKey = Self.hkdfKey(
            sharedSecret: sharedSecret,
            salt: "Pair-Verify-Encrypt-Salt",
            info: "Pair-Verify-Encrypt-Info"
        )
        let sealed = try ChaChaPoly.seal(
            innerTLV,
            using: sessionKey,
            nonce: HAPAEADSessionCipher.makeHAPFixedNonce("PV-Msg02")
        )
        var encrypted = Data(sealed.ciphertext)
        encrypted.append(sealed.tag)

        // Fresh M1 resets mid-verify state cleanly on an unencrypted session.
        session.withStateLock {
            session.pairVerifyPending = HAPSessionCryptoContext.PairVerifyPending(
                serverEphemeral: serverEphemeral,
                clientPublicKeyRaw: clientPubRaw,
                sharedSecret: sharedSecret
            )
        }

        return HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x02),
            HAPTLV8Item(.publicKey, value: serverPubRaw),
            HAPTLV8Item(.encryptedData, value: encrypted)
        ])
    }

    private func handlePairVerifyM3(items: [HAPTLV8Item], session: HAPSessionCryptoContext) throws -> Data {
        // Single-use Pair-Verify pending state (``): wipe immediately on entry so failed M3
        // cannot reuse the ephemeral Curve25519 shared secret.
        let pendingOpt = session.withStateLock { () -> HAPSessionCryptoContext.PairVerifyPending? in
            let p = session.pairVerifyPending
            session.pairVerifyPending = nil
            return p
        }
        guard let pending = pendingOpt,
              let encrypted = items.firstValue(forTag: HAPTLV8Tag.encryptedData.rawValue),
              encrypted.count > 16 else {
            return Self.errorTLV(state: 0x04, error: .authentication)
        }

        let verifyKey = Self.hkdfKey(
            sharedSecret: pending.sharedSecret,
            salt: "Pair-Verify-Encrypt-Salt",
            info: "Pair-Verify-Encrypt-Info"
        )
        let ciphertext = encrypted.prefix(encrypted.count - 16)
        let tag = encrypted.suffix(16)

        let plainInner: Data
        do {
            let box = try ChaChaPoly.SealedBox(
                nonce: HAPAEADSessionCipher.makeHAPFixedNonce("PV-Msg03"),
                ciphertext: ciphertext,
                tag: tag
            )
            plainInner = try ChaChaPoly.open(box, using: verifyKey)
        } catch {
            return Self.errorTLV(state: 0x04, error: .authentication)
        }

        guard let innerItems = try? HAPTLV8.decode(plainInner),
              let controllerID = innerItems.firstValue(forTag: HAPTLV8Tag.identifier.rawValue),
              let signature = innerItems.firstValue(forTag: HAPTLV8Tag.signature.rawValue) else {
            return Self.errorTLV(state: 0x04, error: .authentication)
        }

        let bridgeState = try pairingStore.loadOrCreate()
        // Case-preserving exact raw byte match against stored controller identifiers (``).
        guard let matchingPairing = bridgeState.pairings.first(where: { $0.identifierData == controllerID }),
              let pkData = matchingPairing.publicKeyData,
              let pubKey = try? Curve25519.Signing.PublicKey(rawRepresentation: pkData) else {
            return Self.errorTLV(state: 0x04, error: .authentication)
        }

        var controllerInfo = Data(pending.clientPublicKeyRaw)
        controllerInfo.append(controllerID)
        controllerInfo.append(pending.serverEphemeral.publicKey.rawRepresentation)
        guard pubKey.isValidSignature(signature, for: controllerInfo) else {
            return Self.errorTLV(state: 0x04, error: .authentication)
        }

        // Derive directional HAP transport keys:
        //   - C -> A decrypt: "Control-Write-Encryption-Key"
        //   - A -> C encrypt: "Control-Read-Encryption-Key"
        let decryptKey = Self.hkdfKey(
            sharedSecret: pending.sharedSecret,
            salt: "Control-Salt",
            info: "Control-Write-Encryption-Key"
        )
        let encryptKey = Self.hkdfKey(
            sharedSecret: pending.sharedSecret,
            salt: "Control-Salt",
            info: "Control-Read-Encryption-Key"
        )
        let cipher = HAPAEADSessionCipher(decryptKey: decryptKey, encryptKey: encryptKey)
        session.activateAEAD(
            cipher: cipher,
            identifier: controllerID,
            isAdmin: matchingPairing.isAdmin
        )

        return HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x04)
        ])
    }

    // MARK: - `/pairings` (`Add = 0x03`, `Remove = 0x04`, `List = 0x05`)

    public func handlePairings(
        tlvData: Data,
        isAdminSession: Bool,
        callerIdentifier: Data? = nil
    ) throws -> HAPPairingsOutcome {
        guard isAdminSession else {
            return HAPPairingsOutcome(
                responseTLV: Self.errorTLV(state: 0x02, error: .authentication),
                removedControllerIdentifier: nil,
                purgedAllPairings: false
            )
        }

        let items = try HAPTLV8.decode(tlvData)
        guard items.uInt8(forTag: HAPTLV8Tag.state.rawValue) == 0x01,
              let method = items.uInt8(forTag: HAPTLV8Tag.method.rawValue) else {
            return HAPPairingsOutcome(
                responseTLV: Self.errorTLV(state: 0x02, error: .unknown),
                removedControllerIdentifier: nil,
                purgedAllPairings: false
            )
        }

        switch method {
        case 0x03: // Add Pairing
            guard let identifier = items.firstValue(forTag: HAPTLV8Tag.identifier.rawValue),
                  (1...64).contains(identifier.count),
                  let publicKey = items.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue),
                  publicKey.count == 32,
                  let permByte = items.uInt8(forTag: HAPTLV8Tag.permissions.rawValue),
                  permByte == 0x00 || permByte == 0x01 else {
                return HAPPairingsOutcome(
                    responseTLV: Self.errorTLV(state: 0x02, error: .unknown),
                    removedControllerIdentifier: nil,
                    purgedAllPairings: false
                )
            }
            let makeAdmin = (permByte == 0x01)
            var resultError: HAPTLV8Error?
            var demotedControllerID: Data?
            _ = try pairingStore.update { state in
                if let callerIdentifier {
                    guard state.pairings.contains(where: { $0.identifierData == callerIdentifier && $0.isAdmin }) else {
                        resultError = .authentication
                        return
                    }
                }
                if let existingIdx = state.pairings.firstIndex(where: { $0.identifierData == identifier }) {
                    guard state.pairings[existingIdx].publicKeyData == publicKey else {
                        resultError = .unknown
                        return
                    }
                    // Forbid demoting the last Admin controller.
                    if state.pairings[existingIdx].isAdmin && !makeAdmin {
                        let adminCount = state.pairings.filter(\.isAdmin).count
                        if adminCount <= 1 {
                            resultError = .authentication
                            return
                        }
                        demotedControllerID = identifier
                    }
                    state.pairings[existingIdx].isAdmin = makeAdmin
                } else {
                    guard state.pairings.count < HAPBridgeState.maxPairings else {
                        resultError = .maxPeers
                        return
                    }
                    state.pairings.append(HAPControllerPairing(identifier: identifier, publicKey: publicKey, isAdmin: makeAdmin))
                }
            }
            if let resultError {
                return HAPPairingsOutcome(
                    responseTLV: Self.errorTLV(state: 0x02, error: resultError),
                    removedControllerIdentifier: nil,
                    purgedAllPairings: false
                )
            }
            return HAPPairingsOutcome(
                responseTLV: HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x02)]),
                removedControllerIdentifier: nil,
                purgedAllPairings: false,
                demotedControllerIdentifier: demotedControllerID
            )

        case 0x04: // Remove Pairing
            guard let identifier = items.firstValue(forTag: HAPTLV8Tag.identifier.rawValue),
                  !identifier.isEmpty else {
                return HAPPairingsOutcome(
                    responseTLV: Self.errorTLV(state: 0x02, error: .unknown),
                    removedControllerIdentifier: nil,
                    purgedAllPairings: false
                )
            }
            var purgedAll = false
            var authError: HAPTLV8Error?
            _ = try pairingStore.update { state in
                if let callerIdentifier {
                    guard state.pairings.contains(where: { $0.identifierData == callerIdentifier && $0.isAdmin }) else {
                        authError = .authentication
                        return
                    }
                }
                state.pairings.removeAll { $0.identifierData == identifier }
                if !state.pairings.contains(where: \.isAdmin) {
                    state.pairings.removeAll()
                    purgedAll = true
                }
            }
            if let authError {
                return HAPPairingsOutcome(
                    responseTLV: Self.errorTLV(state: 0x02, error: authError),
                    removedControllerIdentifier: nil,
                    purgedAllPairings: false
                )
            }
            return HAPPairingsOutcome(
                responseTLV: HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x02)]),
                removedControllerIdentifier: identifier,
                purgedAllPairings: purgedAll
            )

        case 0x05: // List Pairings
            let state = try pairingStore.loadOrCreate()
            if let callerIdentifier {
                guard state.pairings.contains(where: { $0.identifierData == callerIdentifier && $0.isAdmin }) else {
                    return HAPPairingsOutcome(
                        responseTLV: Self.errorTLV(state: 0x02, error: .authentication),
                        removedControllerIdentifier: nil,
                        purgedAllPairings: false
                    )
                }
            }
            var responseItems: [HAPTLV8Item] = [HAPTLV8Item(.state, byte: 0x02)]
            for (idx, pairing) in state.pairings.enumerated() {
                guard let idData = pairing.identifierData, let pkData = pairing.publicKeyData else { continue }
                if idx > 0 {
                    responseItems.append(HAPTLV8Item(.separator))
                }
                responseItems.append(HAPTLV8Item(.identifier, value: idData))
                responseItems.append(HAPTLV8Item(.publicKey, value: pkData))
                responseItems.append(HAPTLV8Item(.permissions, byte: pairing.isAdmin ? 0x01 : 0x00))
            }
            return HAPPairingsOutcome(
                responseTLV: HAPTLV8.encode(responseItems),
                removedControllerIdentifier: nil,
                purgedAllPairings: false
            )

        default:
            return HAPPairingsOutcome(
                responseTLV: Self.errorTLV(state: 0x02, error: .unknown),
                removedControllerIdentifier: nil,
                purgedAllPairings: false
            )
        }
    }

    // MARK: - Client Helpers for Loopback Verification Tests

    public static func buildClientPairSetupM5InnerTLV(
        identifier: Data,
        signingKey: Curve25519.Signing.PrivateKey,
        srpSessionKeyK: Data
    ) throws -> Data {
        let controllerX = hkdfBytes(
            ikm: srpSessionKeyK,
            salt: "Pair-Setup-Controller-Sign-Salt",
            info: "Pair-Setup-Controller-Sign-Info"
        )
        var signedPayload = controllerX
        signedPayload.append(identifier)
        signedPayload.append(signingKey.publicKey.rawRepresentation)
        let signature = try signingKey.signature(for: signedPayload)

        let inner = HAPTLV8.encode([
            HAPTLV8Item(.identifier, value: identifier),
            HAPTLV8Item(.publicKey, value: signingKey.publicKey.rawRepresentation),
            HAPTLV8Item(.signature, value: signature)
        ])
        let encKey = hkdfKey(
            ikm: srpSessionKeyK,
            salt: "Pair-Setup-Encrypt-Salt",
            info: "Pair-Setup-Encrypt-Info"
        )
        let sealed = try ChaChaPoly.seal(
            inner,
            using: encKey,
            nonce: HAPAEADSessionCipher.makeHAPFixedNonce("PS-Msg05")
        )
        var out = Data(sealed.ciphertext)
        out.append(sealed.tag)
        return out
    }

    public static func buildClientPairVerifyM3(
        clientEphemeral: Curve25519.KeyAgreement.PrivateKey,
        serverPublicKeyRaw: Data,
        controllerIdentifier: Data,
        controllerSigningKey: Curve25519.Signing.PrivateKey
    ) throws -> Data {
        let serverPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverPublicKeyRaw)
        let shared = try clientEphemeral.sharedSecretFromKeyAgreement(with: serverPub)
        let verifyKey = hkdfKey(
            sharedSecret: shared,
            salt: "Pair-Verify-Encrypt-Salt",
            info: "Pair-Verify-Encrypt-Info"
        )

        var signedInfo = Data(clientEphemeral.publicKey.rawRepresentation)
        signedInfo.append(controllerIdentifier)
        signedInfo.append(serverPublicKeyRaw)
        let signature = try controllerSigningKey.signature(for: signedInfo)

        let inner = HAPTLV8.encode([
            HAPTLV8Item(.identifier, value: controllerIdentifier),
            HAPTLV8Item(.signature, value: signature)
        ])
        let sealed = try ChaChaPoly.seal(
            inner,
            using: verifyKey,
            nonce: HAPAEADSessionCipher.makeHAPFixedNonce("PV-Msg03")
        )
        var encrypted = Data(sealed.ciphertext)
        encrypted.append(sealed.tag)

        return HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x03),
            HAPTLV8Item(.encryptedData, value: encrypted)
        ])
    }

    public static func buildClientAEADSessionCipher(
        clientEphemeral: Curve25519.KeyAgreement.PrivateKey,
        serverPublicKeyRaw: Data
    ) throws -> HAPAEADSessionCipher {
        let serverPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverPublicKeyRaw)
        let shared = try clientEphemeral.sharedSecretFromKeyAgreement(with: serverPub)
        // Client encrypts with Write key, decrypts with Read key (inverse of Accessory).
        let clientEncryptKey = hkdfKey(
            sharedSecret: shared,
            salt: "Control-Salt",
            info: "Control-Write-Encryption-Key"
        )
        let clientDecryptKey = hkdfKey(
            sharedSecret: shared,
            salt: "Control-Salt",
            info: "Control-Read-Encryption-Key"
        )
        return HAPAEADSessionCipher(decryptKey: clientDecryptKey, encryptKey: clientEncryptKey)
    }

    // MARK: - Crypto Utilities

    private static func errorTLV(state: UInt8, error: HAPTLV8Error) -> Data {
        HAPTLV8.encode([
            HAPTLV8Item(.state, byte: state),
            HAPTLV8Item(.error, byte: error.rawValue)
        ])
    }

    private static func hkdfKey(ikm: Data, salt: String, info: String) -> SymmetricKey {
        HKDF<SHA512>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: Data(salt.utf8),
            info: Data(info.utf8),
            outputByteCount: 32
        )
    }

    private static func hkdfKey(sharedSecret: SharedSecret, salt: String, info: String) -> SymmetricKey {
        sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA512.self,
            salt: Data(salt.utf8),
            sharedInfo: Data(info.utf8),
            outputByteCount: 32
        )
    }

    private static func hkdfBytes(ikm: Data, salt: String, info: String) -> Data {
        let key = hkdfKey(ikm: ikm, salt: salt, info: info)
        return key.withUnsafeBytes { Data($0) }
    }

    /// Constant-time check verifying all 32 bytes of `SharedSecret` are non-zero (`RFC 7748 §6.1`, ``).
    private static func isNonZeroSharedSecret(_ secret: SharedSecret) -> Bool {
        secret.withUnsafeBytes { raw in
            var acc: UInt8 = 0
            for b in raw {
                acc |= b
            }
            return acc != 0
        }
    }
}
