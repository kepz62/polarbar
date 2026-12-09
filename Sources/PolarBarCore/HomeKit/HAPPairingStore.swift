// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HAPPairingStore.swift — 0600 HomeKit Bridge Identity, Pairings & AID Store
//
// Persists all persistent HomeKit state inside `<stateDirectory>/homekit-state.json`
// (+ `.bak` with missing-primary recovery per ``):
//   - `bridgeDeviceID`: CSPRNG locally-administered unicast MAC `"XX:XX:XX:XX:XX:XX"`.
//   - `bridgeSerial` & `bridgeSecretBase64`: 32B HMAC key for non-MAC-leaking
//     12-hex `SerialNumber`s on indoor/outdoor bridged accessories (``).
//   - `accessoryLTSKBase64` / `accessoryLTPKBase64`: Ed25519 signing identity.
//   - `setupCode` / `setupID`: CSPRNG HAP PIN + 4-char Setup ID (``).
//   - `failedPairSetupAttempts` & `pairSetupBackoffUntil`: Persistent `MaxTries`
//     (100) lockout & 10 s cooldown across restarts (``).
//   - `nextAccessoryID` & `assignedAccessoryIDs`: Monotonic never-reused `aid`
//     allocator (`>= 2`, keeping retired IDs so 8 s Undo restores the same `aid`).
//   - `pairings`: Up to 16 `HAPControllerPairing` records storing exact
//     case-preserving raw `kTLVType_Identifier` bytes (`identifierBase64`, ``).
// ============================================================================

import CryptoKit
import Darwin
import Foundation
import Security

/// One paired Apple Home controller (`identifierBase64` stores exact raw bytes, ``).
public struct HAPControllerPairing: Codable, Equatable, Sendable {
    public var identifierBase64: String
    public var publicKeyBase64: String
    public var isAdmin: Bool

    public init(identifier: Data, publicKey: Data, isAdmin: Bool) {
        self.identifierBase64 = identifier.base64EncodedString()
        self.publicKeyBase64 = publicKey.base64EncodedString()
        self.isAdmin = isAdmin
    }

    public var identifierData: Data? {
        Data(base64Encoded: identifierBase64)
    }

    public var publicKeyData: Data? {
        Data(base64Encoded: publicKeyBase64)
    }
}

/// Complete persisted state of the native HAP-IP bridge (`homekit-state.json`).
public struct HAPBridgeState: Codable, Equatable, Sendable {
    public static let maxPairings = 16

    public var bridgeDeviceID: String
    public var bridgeSerial: String
    public var bridgeSecretBase64: String
    public var accessoryLTSKBase64: String
    public var accessoryLTPKBase64: String
    public var setupCode: String
    public var setupID: String
    public var configurationNumber: UInt16
    public var lastAssignedPort: Int
    public var failedPairSetupAttempts: Int
    public var pairSetupBackoffUntil: Date?
    public var nextAccessoryID: UInt64
    public var assignedAccessoryIDs: [String: UInt64]
    public var outdoorDisplayNamesByKey: [String: String]
    public var lastExportedTopologyHash: String
    public var temperatureDisplayUnitsByAID: [String: Int]
    public var pairings: [HAPControllerPairing]

    public var isPaired: Bool { !pairings.isEmpty }

    public init(
        bridgeDeviceID: String,
        bridgeSerial: String,
        bridgeSecretBase64: String,
        accessoryLTSKBase64: String,
        accessoryLTPKBase64: String,
        setupCode: String,
        setupID: String,
        configurationNumber: UInt16 = 1,
        lastAssignedPort: Int = 0,
        failedPairSetupAttempts: Int = 0,
        pairSetupBackoffUntil: Date? = nil,
        nextAccessoryID: UInt64 = 2,
        assignedAccessoryIDs: [String: UInt64] = [:],
        outdoorDisplayNamesByKey: [String: String] = [:],
        lastExportedTopologyHash: String = "",
        temperatureDisplayUnitsByAID: [String: Int] = [:],
        pairings: [HAPControllerPairing] = []
    ) {
        self.bridgeDeviceID = bridgeDeviceID
        self.bridgeSerial = bridgeSerial
        self.bridgeSecretBase64 = bridgeSecretBase64
        self.accessoryLTSKBase64 = accessoryLTSKBase64
        self.accessoryLTPKBase64 = accessoryLTPKBase64
        self.setupCode = setupCode
        self.setupID = setupID
        self.configurationNumber = max(1, configurationNumber)
        self.lastAssignedPort = lastAssignedPort
        self.failedPairSetupAttempts = failedPairSetupAttempts
        self.pairSetupBackoffUntil = pairSetupBackoffUntil
        self.nextAccessoryID = max(2, nextAccessoryID)
        self.assignedAccessoryIDs = assignedAccessoryIDs
        self.outdoorDisplayNamesByKey = outdoorDisplayNamesByKey
        self.lastExportedTopologyHash = lastExportedTopologyHash
        self.temperatureDisplayUnitsByAID = temperatureDisplayUnitsByAID
        self.pairings = pairings
    }
}

/// Thread-safe `0600` persistence store for `HAPBridgeState` (`homekit-state.json`).
public final class HAPPairingStore: @unchecked Sendable {
    public let fileURL: URL
    public let backupFileURL: URL
    private let fileManager: FileManager
    private let logger: DiagnosticLogger
    private let lock = NSLock()
    private var cachedState: HAPBridgeState?

    public init(fileURL: URL, logger: DiagnosticLogger = .shared, fileManager: FileManager = .default) {
        self.fileURL = fileURL
        self.backupFileURL = fileURL
            .deletingLastPathComponent()
            .appendingPathComponent("\(fileURL.lastPathComponent).bak", isDirectory: false)
        self.logger = logger
        self.fileManager = fileManager
    }

    public convenience init(stateDirectoryURL: URL, logger: DiagnosticLogger = .shared, fileManager: FileManager = .default) {
        self.init(
            fileURL: stateDirectoryURL.appendingPathComponent("homekit-state.json", isDirectory: false),
            logger: logger,
            fileManager: fileManager
        )
    }

    /// Clears in-memory cache so the next read reloads `homekit-state.json` from disk (``).
    public func invalidateCache() {
        lock.withLock {
            cachedState = nil
        }
    }

    public var pairingsCount: Int {
        lock.withLock {
            (try? loadOrCreateLocked().pairings.count) ?? 0
        }
    }

    public var hasAdminPairing: Bool {
        lock.withLock {
            (try? loadOrCreateLocked().pairings.contains(where: \.isAdmin)) ?? false
        }
    }

    /// Loads and validates `homekit-state.json` (recovering from `.bak` on missing/corrupt primary, ``),
    /// or generates a fresh CSPRNG identity on first run.
    @discardableResult
    public func loadOrCreate() throws -> HAPBridgeState {
        try lock.withLock {
            try loadOrCreateLocked()
        }
    }

    /// Atomically reads, mutates, validates, and persists `HAPBridgeState`.
    @discardableResult
    public func update(_ mutate: (inout HAPBridgeState) throws -> Void) throws -> HAPBridgeState {
        try lock.withLock {
            var state = try loadOrCreateLocked()
            try mutate(&state)
            guard Self.isValidBridgeState(state) else {
                throw NSError(
                    domain: "HAPPairingStore",
                    code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Refused persisting invalid HAPBridgeState."]
                )
            }
            try saveLocked(state)
            registerSecrets(state)
            return state
        }
    }

    /// Allocates or retrieves the stable monotonic `aid` (`>= 2`) for an indoor unit.
    public func aid(forUnitID unitID: UUID) throws -> UInt64 {
        try aid(forKey: "unit:\(unitID.uuidString.lowercased())")
    }

    /// Allocates or retrieves the stable monotonic `aid` (`>= 2`) for an outdoor condenser sensor.
    public func aid(forOutdoorGroupKey groupKey: String) throws -> UInt64 {
        try aid(forKey: "outdoor:\(groupKey.lowercased())")
    }

    private func aid(forKey key: String) throws -> UInt64 {
        try lock.withLock {
            var state = try loadOrCreateLocked()
            if let existing = state.assignedAccessoryIDs[key], existing >= 2 {
                return existing
            }
            let allocated = max(2, state.nextAccessoryID)
            guard allocated < UInt64.max else {
                throw NSError(
                    domain: "HAPPairingStore",
                    code: 2,
                    userInfo: [NSLocalizedDescriptionKey: "Accessory ID space exhausted."]
                )
            }
            state.assignedAccessoryIDs[key] = allocated
            state.nextAccessoryID = allocated + 1
            try saveLocked(state)
            return allocated
        }
    }

    /// Derives a deterministic, non-MAC-leaking 12-hex `SerialNumber` via `HMAC<SHA256>` (``).
    public func serialNumber(forKey key: String, rawMacToAvoid: String? = nil) -> String {
        lock.withLock {
            guard let state = try? loadOrCreateLocked(),
                  let secretData = Data(base64Encoded: state.bridgeSecretBase64) else {
                return "000000000000"
            }
            let macKey = SymmetricKey(data: secretData)
            var input = key
            for attempt in 0..<4 {
                let tag = HMAC<SHA256>.authenticationCode(for: Data(input.utf8), using: macKey)
                let hex12 = Data(tag.prefix(6)).map { String(format: "%02X", $0) }.joined()
                if let avoid = rawMacToAvoid?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
                   !avoid.isEmpty,
                   hex12 == avoid {
                    input = "\(key)#\(attempt + 1)"
                    continue
                }
                return hex12
            }
            return "A1B2C3D4E5F6"
        }
    }

    /// Non-mutating read of an existing valid `homekit-state.json` (or `.bak`), never creating, quarantining, or writing on disk.
    public func loadExistingIfPresent() -> HAPBridgeState? {
        lock.withLock {
            if let cachedState {
                return cachedState
            }
            guard (try? POSIXSafeFileIO.validateNoSymlinkAncestors(for: fileURL)) != nil else {
                return nil
            }
            if let decoded = decodeValidState(at: fileURL) ?? decodeValidState(at: backupFileURL) {
                registerSecrets(decoded)
                return decoded
            }
            return nil
        }
    }

    /// Increments `configurationNumber` (`1...65535`, wrapping `65535 -> 1`).
    @discardableResult
    public func bumpConfigurationNumber() throws -> UInt16 {
        let updated = try update { state in
            state.configurationNumber = (state.configurationNumber == UInt16.max) ? 1 : (state.configurationNumber + 1)
        }
        return updated.configurationNumber
    }

    /// Rotates bridge MAC, Ed25519 identity keypair, `setupID`, and `setupCode`, clears pairings,
    /// resets brute-force counters, and bumps `configurationNumber`.
    @discardableResult
    public func resetHomeKitPairings() throws -> HAPBridgeState {
        try update { state in
            let signingKey = Curve25519.Signing.PrivateKey()
            state.bridgeDeviceID = Self.generateLocallyAdministeredMAC()
            state.accessoryLTSKBase64 = signingKey.rawRepresentation.base64EncodedString()
            state.accessoryLTPKBase64 = signingKey.publicKey.rawRepresentation.base64EncodedString()
            state.setupID = HAPSetupPayload.generateSetupID()
            state.setupCode = HAPSetupPayload.generateSetupCode()
            state.pairings = []
            state.failedPairSetupAttempts = 0
            state.pairSetupBackoffUntil = nil
            state.configurationNumber = (state.configurationNumber == UInt16.max) ? 1 : (state.configurationNumber + 1)
        }
    }

    // MARK: - Internals & Validation (``, ``)

    private func loadOrCreateLocked() throws -> HAPBridgeState {
        if let cachedState {
            return cachedState
        }

        try POSIXSafeFileIO.validateNoSymlinkAncestors(for: fileURL)

        if POSIXSafeFileIO.lexists(at: fileURL) {
            if let decoded = decodeValidState(at: fileURL) {
                cachedState = decoded
                registerSecrets(decoded)
                return decoded
            }
            _ = POSIXSafeFileIO.quarantineCorruptFile(at: fileURL)

            if let backup = decodeValidState(at: backupFileURL) {
                try saveLocked(backup)
                registerSecrets(backup)
                return backup
            }
        } else if let backup = decodeValidState(at: backupFileURL) {
            // Missing-primary `.bak` recovery (``).
            try saveLocked(backup)
            registerSecrets(backup)
            return backup
        }

        let fresh = Self.generateFreshState()
        try saveLocked(fresh)
        registerSecrets(fresh)
        return fresh
    }

    private func decodeValidState(at url: URL) -> HAPBridgeState? {
        guard POSIXSafeFileIO.lexists(at: url),
              let data = try? POSIXSafeFileIO.readRegularFileData(at: url, enforceMode0600: true) else {
            return nil
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let decoded = try? decoder.decode(HAPBridgeState.self, from: data),
              Self.isValidBridgeState(decoded) else {
            return nil
        }
        return decoded
    }

    private func saveLocked(_ state: HAPBridgeState) throws {
        if POSIXSafeFileIO.lexists(at: fileURL),
           (try? POSIXSafeFileIO.validateRegularNonSymlinkFile(at: fileURL, allowMissing: true)) == nil {
            _ = POSIXSafeFileIO.quarantineCorruptFile(at: fileURL)
        }
        if POSIXSafeFileIO.lexists(at: backupFileURL),
           (try? POSIXSafeFileIO.validateRegularNonSymlinkFile(at: backupFileURL, allowMissing: true)) == nil {
            _ = POSIXSafeFileIO.quarantineCorruptFile(at: backupFileURL)
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .iso8601
        var data = try encoder.encode(state)
        data.append(0x0A)
        try POSIXSafeFileIO.writeAtomicFile0600(data, to: fileURL, fileManager: fileManager)
        cachedState = state
        do {
            try POSIXSafeFileIO.writeAtomicFile0600(data, to: backupFileURL, fileManager: fileManager)
        } catch {
            _ = Darwin.unlink(backupFileURL.path)
        }
    }

    private func registerSecrets(_ state: HAPBridgeState) {
        logger.registerOpaqueSecretLiteral(state.setupCode)
        logger.registerOpaqueSecretLiteral(HAPSetupPayload.setupURI(setupCode: state.setupCode, setupID: state.setupID))
        logger.registerOpaqueSecretLiteral(state.bridgeSecretBase64)
        logger.registerOpaqueSecretLiteral(state.accessoryLTSKBase64)
    }

    public static func generateFreshState() -> HAPBridgeState {
        let signingKey = Curve25519.Signing.PrivateKey()
        var secretBytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, 32, &secretBytes)
        var serialBytes = [UInt8](repeating: 0, count: 6)
        _ = SecRandomCopyBytes(kSecRandomDefault, 6, &serialBytes)

        return HAPBridgeState(
            bridgeDeviceID: generateLocallyAdministeredMAC(),
            bridgeSerial: serialBytes.map { String(format: "%02X", $0) }.joined(),
            bridgeSecretBase64: Data(secretBytes).base64EncodedString(),
            accessoryLTSKBase64: signingKey.rawRepresentation.base64EncodedString(),
            accessoryLTPKBase64: signingKey.publicKey.rawRepresentation.base64EncodedString(),
            setupCode: HAPSetupPayload.generateSetupCode(),
            setupID: HAPSetupPayload.generateSetupID()
        )
    }

    /// Generates an uppercase locally-administered unicast 48-bit MAC `"XX:XX:XX:XX:XX:XX"`.
    public static func generateLocallyAdministeredMAC() -> String {
        var bytes = [UInt8](repeating: 0, count: 6)
        _ = SecRandomCopyBytes(kSecRandomDefault, 6, &bytes)
        bytes[0] = (bytes[0] & 0xFE) | 0x02
        return bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    public static func isValidBridgeState(_ state: HAPBridgeState) -> Bool {
        let validSerialScalars = state.bridgeSerial.unicodeScalars.allSatisfy { (0x20...0x7E).contains($0.value) }
        guard isValidMAC(state.bridgeDeviceID),
              !state.bridgeSerial.isEmpty,
              state.bridgeSerial.count <= 64,
              validSerialScalars,
              (0...100).contains(state.failedPairSetupAttempts),
              HAPSetupPayload.isValidSetupCode(state.setupCode),
              HAPSetupPayload.isValidSetupID(state.setupID),
              state.configurationNumber >= 1,
              state.nextAccessoryID >= 2,
              state.nextAccessoryID < UInt64.max,
              state.pairings.count <= HAPBridgeState.maxPairings,
              state.pairings.isEmpty || state.pairings.contains(where: \.isAdmin),
              let secret = Data(base64Encoded: state.bridgeSecretBase64), secret.count == 32,
              let ltsk = Data(base64Encoded: state.accessoryLTSKBase64),
              let ltpk = Data(base64Encoded: state.accessoryLTPKBase64),
              let signingKey = try? Curve25519.Signing.PrivateKey(rawRepresentation: ltsk),
              signingKey.publicKey.rawRepresentation == ltpk else {
            return false
        }
        var seenAIDs = Set<UInt64>()
        for (key, aid) in state.assignedAccessoryIDs {
            guard !key.isEmpty,
                  aid >= 2,
                  aid < state.nextAccessoryID,
                  seenAIDs.insert(aid).inserted else {
                return false
            }
        }
        var seenPairingIDs = Set<Data>()
        for pairing in state.pairings {
            guard let idData = pairing.identifierData,
                  (1...64).contains(idData.count),
                  let pkData = pairing.publicKeyData, pkData.count == 32,
                  seenPairingIDs.insert(idData).inserted else {
                return false
            }
        }
        return true
    }

    private static func isValidMAC(_ value: String) -> Bool {
        let parts = value.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 6 else { return false }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(6)
        for part in parts {
            guard part.count == 2,
                  part.unicodeScalars.allSatisfy({ s in
                      (0x30...0x39).contains(s.value) || (0x41...0x46).contains(s.value) || (0x61...0x66).contains(s.value)
                  }),
                  let b = UInt8(part, radix: 16) else {
                return false
            }
            bytes.append(b)
        }
        guard (bytes[0] & 0x01) == 0, bytes.contains(where: { $0 != 0 }) else {
            return false
        }
        return true
    }
}
