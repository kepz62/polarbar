// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// SharedHVACRuntimeStore.swift — Cross-Process 0600 HVAC Timing & Lease Store
//
// Persists hardware safety timing state inside `<stateDirectory>/hvac-runtime.json`
// (`0600` atomic write inside `0700` dir via `POSIXSafeFileIO`) so both the GUI
// app (`PolarBar.app`) and standalone `polarbar` CLI runs share:
//   - `ownLockUntilByKey`: Confirmed WF-RAC `setAirconStat` write-lease Unix
//     timestamps keyed by lowercased `airconId` (or `"endpoint:<host>:<port>"`
//     prior to discovery), preventing sequential CLI invocations or app launches
//     from falsely locking themselves out for 60 s (``).
//   - `lastCompressorStopAtByGroup`: 180 s anti-short-cycle stop timestamps.
//   - `lastCycleReleaseByGroup`: Confirmed last-active -> OFF transition records
//     enforcing the 4.0 s SCM-ZS condenser reversal dwell across processes.
//
// Security & Clock-Skew Guarantee (``):
//   Negative elapsed intervals (`now < timestamp` due to NTP step/clock skew)
//   are clamped to `0` so dwells never exceed `4.0 s` and lockouts never
//   exceed `180.0 s`.
// ============================================================================

import Foundation

/// Confirmed transition to all-OFF on a shared Multi-Split condenser group.
public struct CycleReleaseRecord: Codable, Equatable, Sendable {
    public var cycleGroup: CycleGroup
    public var releasedAt: Date

    public init(cycleGroup: CycleGroup, releasedAt: Date) {
        self.cycleGroup = cycleGroup
        self.releasedAt = releasedAt
    }
}

/// Persisted cross-process HVAC timing and lease state (`hvac-runtime.json`).
public struct SharedHVACRuntimeState: Codable, Equatable, Sendable {
    public static let maxTrackedUnitEntries = 128

    public var ownLockUntilByKey: [String: Int]
    public var lastCompressorStopAtByGroup: [String: Date]
    public var lastCycleReleaseByGroup: [String: CycleReleaseRecord]
    public var lastKnownPowerByKey: [String: Bool]
    public var lastKnownCompressorRunningByKey: [String: Bool]

    public init(
        ownLockUntilByKey: [String: Int] = [:],
        lastCompressorStopAtByGroup: [String: Date] = [:],
        lastCycleReleaseByGroup: [String: CycleReleaseRecord] = [:],
        lastKnownPowerByKey: [String: Bool] = [:],
        lastKnownCompressorRunningByKey: [String: Bool] = [:]
    ) {
        self.ownLockUntilByKey = ownLockUntilByKey
        self.lastCompressorStopAtByGroup = lastCompressorStopAtByGroup
        self.lastCycleReleaseByGroup = lastCycleReleaseByGroup
        self.lastKnownPowerByKey = lastKnownPowerByKey
        self.lastKnownCompressorRunningByKey = lastKnownCompressorRunningByKey
        self.normalizeLegacyGroupKeys()
    }

    private enum CodingKeys: String, CodingKey {
        case ownLockUntilByKey
        case lastCompressorStopAtByGroup
        case lastCycleReleaseByGroup
        case lastKnownPowerByKey
        case lastKnownCompressorRunningByKey
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.ownLockUntilByKey = try container.decodeIfPresent([String: Int].self, forKey: .ownLockUntilByKey) ?? [:]
        self.lastCompressorStopAtByGroup = try container.decodeIfPresent([String: Date].self, forKey: .lastCompressorStopAtByGroup) ?? [:]
        self.lastCycleReleaseByGroup = try container.decodeIfPresent([String: CycleReleaseRecord].self, forKey: .lastCycleReleaseByGroup) ?? [:]
        self.lastKnownPowerByKey = try container.decodeIfPresent([String: Bool].self, forKey: .lastKnownPowerByKey) ?? [:]
        self.lastKnownCompressorRunningByKey = try container.decodeIfPresent([String: Bool].self, forKey: .lastKnownCompressorRunningByKey) ?? [:]
        self.normalizeLegacyGroupKeys()
    }

    /// Migrates legacy `"group:<id>"` runtime keys into bare `"<id>"` keeping the newer timestamp (``).
    public mutating func normalizeLegacyGroupKeys() {
        for key in Array(lastCompressorStopAtByGroup.keys) where key.hasPrefix("group:") {
            let bare = String(key.dropFirst("group:".count))
            if let oldDate = lastCompressorStopAtByGroup.removeValue(forKey: key), !bare.isEmpty {
                if let existing = lastCompressorStopAtByGroup[bare] {
                    lastCompressorStopAtByGroup[bare] = max(existing, oldDate)
                } else {
                    lastCompressorStopAtByGroup[bare] = oldDate
                }
            }
        }
        for key in Array(lastCycleReleaseByGroup.keys) where key.hasPrefix("group:") {
            let bare = String(key.dropFirst("group:".count))
            if let oldRec = lastCycleReleaseByGroup.removeValue(forKey: key), !bare.isEmpty {
                if let existing = lastCycleReleaseByGroup[bare] {
                    if oldRec.releasedAt >= existing.releasedAt {
                        lastCycleReleaseByGroup[bare] = oldRec
                    }
                } else {
                    lastCycleReleaseByGroup[bare] = oldRec
                }
            }
        }
    }

    /// Canonical unit key (`lowercased(airconId)` when non-empty, else `"endpoint:<host>:<port>"`, ``).
    public static func canonicalUnitKey(airconId: String, host: String, port: Int) -> String {
        let trimmed = airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !trimmed.isEmpty {
            return trimmed
        }
        return "endpoint:\(host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()):\(port)"
    }

    /// Single canonical runtime group key across both GUI (`AppModel`) and standalone CLI (``).
    public static func canonicalRuntimeGroupKey(for unit: ACUnitConfig) -> String {
        if !unit.isStandaloneGroup {
            return unit.normalizedOutdoorGroupID
        }
        return "unit:\(canonicalUnitKey(airconId: unit.airconId, host: unit.host, port: unit.port))"
    }

    /// Returns the `ownLockUntil` lookup key for a unit (`airconId` when known, else `"endpoint:<host>:<port>"`).
    public static func leaseKey(airconId: String, host: String, port: Int) -> String {
        canonicalUnitKey(airconId: airconId, host: host, port: port)
    }

    public func lastKnownPower(for unit: ACUnitConfig) -> Bool? {
        let airconKey = unit.airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !airconKey.isEmpty, let v = lastKnownPowerByKey[airconKey] {
            return v
        }
        let endpointKey = Self.canonicalUnitKey(airconId: "", host: unit.host, port: unit.port)
        return lastKnownPowerByKey[endpointKey]
    }

    public func lastKnownCompressorRunning(for unit: ACUnitConfig) -> Bool? {
        let airconKey = unit.airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !airconKey.isEmpty, let v = lastKnownCompressorRunningByKey[airconKey] {
            return v
        }
        let endpointKey = Self.canonicalUnitKey(airconId: "", host: unit.host, port: unit.port)
        return lastKnownCompressorRunningByKey[endpointKey]
    }

    public mutating func recordConfirmedState(_ state: ACState, for unit: ACUnitConfig, airconIdOverride: String? = nil) {
        let effectiveAircon = (airconIdOverride ?? unit.airconId).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let key = Self.canonicalUnitKey(airconId: effectiveAircon, host: unit.host, port: unit.port)
        let endpointKey = Self.canonicalUnitKey(airconId: "", host: unit.host, port: unit.port)
        if !effectiveAircon.isEmpty {
            lastKnownPowerByKey.removeValue(forKey: endpointKey)
            lastKnownCompressorRunningByKey.removeValue(forKey: endpointKey)
        }
        lastKnownPowerByKey[key] = state.power
        lastKnownCompressorRunningByKey[key] = state.compressorRunning
    }

    /// Looks up a still-relevant `ownLockUntil` timestamp for `unit` (migrating endpoint fallback if needed).
    public func ownLockUntil(for unit: ACUnitConfig, now: Date = Date()) -> Int? {
        let nowUnix = Int(now.timeIntervalSince1970)
        let candidates = [
            unit.airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
            Self.leaseKey(airconId: "", host: unit.host, port: unit.port)
        ].filter { !$0.isEmpty }
        for key in candidates {
            if let exp = ownLockUntilByKey[key], exp >= nowUnix - 10, exp <= nowUnix + 120 {
                return exp
            }
        }
        return nil
    }

    /// Computes remaining 4.0 s condenser reversal dwell when switching into `targetCycle`,
    /// clamping negative NTP clock skew so dwell never exceeds `dwellDuration` (``, ``).
    public func remainingReversalDwell(
        forGroup groupKey: String,
        targetCycle: CycleGroup,
        dwellDuration: TimeInterval = 4.0,
        now: Date = Date()
    ) -> Duration {
        guard dwellDuration > 0,
              let record = lastCycleReleaseByGroup[groupKey] ?? lastCycleReleaseByGroup["group:\(groupKey)"],
              record.cycleGroup != targetCycle else {
            return .zero
        }
        let elapsed = max(0.0, now.timeIntervalSince(record.releasedAt))
        let remaining = dwellDuration - elapsed
        guard remaining > 0 else {
            return .zero
        }
        return .milliseconds(Int((min(dwellDuration, remaining) * 1000.0).rounded(.up)))
    }

    /// Returns a clock-skew-clamped compressor stop timestamp (`<= now`) so `180 s`
    /// protection timers never exceed `180 s` across NTP steps (``).
    public func clampedCompressorStopDate(forGroup groupKey: String, now: Date = Date()) -> Date? {
        guard let stopAt = lastCompressorStopAtByGroup[groupKey] ?? lastCompressorStopAtByGroup["group:\(groupKey)"] else {
            return nil
        }
        return stopAt > now ? now : stopAt
    }
}

/// Thread-safe `0600` persistence store for `SharedHVACRuntimeState`.
public final class SharedHVACRuntimeStore: @unchecked Sendable {
    public let fileURL: URL
    public let backupFileURL: URL
    private let fileManager: FileManager
    private let lock = NSLock()

    public init(fileURL: URL, fileManager: FileManager = .default) {
        self.fileURL = fileURL
        self.backupFileURL = fileURL
            .deletingLastPathComponent()
            .appendingPathComponent("\(fileURL.lastPathComponent).bak", isDirectory: false)
        self.fileManager = fileManager
    }

    /// Convenience initializer anchored inside `configStore.fileURL.deletingLastPathComponent` (``).
    public convenience init(stateDirectoryURL: URL, fileManager: FileManager = .default) {
        self.init(
            fileURL: stateDirectoryURL.appendingPathComponent("hvac-runtime.json", isDirectory: false),
            fileManager: fileManager
        )
    }

    /// Loads `hvac-runtime.json` if present, or returns an empty `SharedHVACRuntimeState`.
    public func load() throws -> SharedHVACRuntimeState {
        try lock.withLock {
            try loadLocked()
        }
    }

    /// Saves `state` atomically to `hvac-runtime.json` with `0600` permissions.
    public func save(_ state: SharedHVACRuntimeState) throws {
        try lock.withLock {
            try saveLocked(state)
        }
    }

    /// Atomically loads, mutates, prunes expired `ownLockUntilByKey` entries, and persists.
    @discardableResult
    public func update(now: Date = Date(), _ mutate: (inout SharedHVACRuntimeState) -> Void) throws -> SharedHVACRuntimeState {
        try lock.withLock {
            var state = (try? loadLocked()) ?? SharedHVACRuntimeState()
            mutate(&state)
            state.normalizeLegacyGroupKeys()
            let nowUnix = Int(now.timeIntervalSince1970)
            let cutoff = nowUnix - 300
            let upperCap = nowUnix + 120
            state.ownLockUntilByKey = state.ownLockUntilByKey.filter { $0.value >= cutoff && $0.value <= upperCap }
            Self.capEntries(&state.lastKnownPowerByKey)
            Self.capEntries(&state.lastKnownCompressorRunningByKey)
            Self.pruneAndCapGroupDates(&state.lastCompressorStopAtByGroup, now: now)
            Self.pruneAndCapCycleReleases(&state.lastCycleReleaseByGroup, now: now)
            try saveLocked(state)
            return state
        }
    }

    private static func pruneAndCapGroupDates(_ dict: inout [String: Date], now: Date) {
        let minDate = now.addingTimeInterval(-86_400)
        dict = dict.filter { $0.value >= minDate }
        guard dict.count > SharedHVACRuntimeState.maxTrackedUnitEntries else { return }
        let kept = dict.sorted { $0.value > $1.value }.prefix(SharedHVACRuntimeState.maxTrackedUnitEntries)
        dict = Dictionary(uniqueKeysWithValues: kept.map { ($0.key, $0.value) })
    }

    private static func pruneAndCapCycleReleases(_ dict: inout [String: CycleReleaseRecord], now: Date) {
        let minDate = now.addingTimeInterval(-86_400)
        dict = dict.filter { $0.value.releasedAt >= minDate }
        guard dict.count > SharedHVACRuntimeState.maxTrackedUnitEntries else { return }
        let kept = dict.sorted { $0.value.releasedAt > $1.value.releasedAt }.prefix(SharedHVACRuntimeState.maxTrackedUnitEntries)
        dict = Dictionary(uniqueKeysWithValues: kept.map { ($0.key, $0.value) })
    }

    private static func capEntries(_ dict: inout [String: Bool]) {
        guard dict.count > SharedHVACRuntimeState.maxTrackedUnitEntries else { return }
        let keysToKeep = dict.keys.sorted().suffix(SharedHVACRuntimeState.maxTrackedUnitEntries)
        var trimmed: [String: Bool] = [:]
        for k in keysToKeep {
            trimmed[k] = dict[k]
        }
        dict = trimmed
    }

    private func loadLocked() throws -> SharedHVACRuntimeState {
        try POSIXSafeFileIO.validateNoSymlinkAncestors(for: fileURL)

        if POSIXSafeFileIO.lexists(at: fileURL) {
            if let decoded = decodeValidState(at: fileURL) {
                return decoded
            }
            _ = POSIXSafeFileIO.quarantineCorruptFile(at: fileURL)
            if let backup = decodeValidState(at: backupFileURL) {
                try? saveLocked(backup)
                return backup
            }
            return SharedHVACRuntimeState()
        } else if let backup = decodeValidState(at: backupFileURL) {
            try? saveLocked(backup)
            return backup
        }

        return SharedHVACRuntimeState()
    }

    private func decodeValidState(at url: URL) -> SharedHVACRuntimeState? {
        guard POSIXSafeFileIO.lexists(at: url),
              let data = try? POSIXSafeFileIO.readRegularFileData(at: url, enforceMode0600: true) else {
            return nil
        }
        return try? Self.makeDecoder().decode(SharedHVACRuntimeState.self, from: data)
    }

    private func saveLocked(_ state: SharedHVACRuntimeState) throws {
        try POSIXSafeFileIO.validateNoSymlinkAncestors(for: fileURL)
        if POSIXSafeFileIO.lexists(at: fileURL) {
            do {
                try POSIXSafeFileIO.validateRegularNonSymlinkFile(at: fileURL, allowMissing: false)
            } catch {
                _ = POSIXSafeFileIO.quarantineCorruptFile(at: fileURL)
            }
        }
        if POSIXSafeFileIO.lexists(at: backupFileURL) {
            do {
                try POSIXSafeFileIO.validateRegularNonSymlinkFile(at: backupFileURL, allowMissing: false)
            } catch {
                _ = POSIXSafeFileIO.quarantineCorruptFile(at: backupFileURL)
            }
        }
        var data = try Self.makeEncoder().encode(state)
        data.append(0x0A)
        try POSIXSafeFileIO.writeAtomicFile0600(data, to: fileURL, fileManager: fileManager)
        try? POSIXSafeFileIO.writeAtomicFile0600(data, to: backupFileURL, fileManager: fileManager)
    }

    private static func makeEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .custom { date, encoder in
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            var container = encoder.singleValueContainer()
            try container.encode(formatter.string(from: date))
        }
        return encoder
    }

    private static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let str = try container.decode(String.self)
            let frac = ISO8601DateFormatter()
            frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            frac.timeZone = TimeZone(secondsFromGMT: 0)
            if let d = frac.date(from: str) {
                return d
            }
            let plain = ISO8601DateFormatter()
            plain.formatOptions = [.withInternetDateTime]
            plain.timeZone = TimeZone(secondsFromGMT: 0)
            if let d = plain.date(from: str) {
                return d
            }
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid ISO8601 date: \(str)")
        }
        return decoder
    }
}
