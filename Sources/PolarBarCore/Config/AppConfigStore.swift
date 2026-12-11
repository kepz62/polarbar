// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// AppConfigStore.swift — Hardened Human-Editable JSON Config Persistence
//
// Manages loading, validating, and atomically saving `config.json` at
// `~/Library/Application Support/PolarBar/config.json` (or validated
// `POLARBAR_CONFIG_PATH`).
//
// Security & Safety Guarantees (``, ``, ``):
//   1. Non-Destructive Malformed-JSON Guard: Invalid JSON or invalid endpoint
//      definitions throw `AppConfigError.malformedConfiguration` and NEVER
//      overwrite the user's file on disk.
//   2. Path, Extension & Symlink Validation: Rejects non-`.json` paths,
//      symlinks (`O_NOFOLLOW`), and special files before reading or writing.
//   3. Zero Silent CWD / Downloads Seeding: `seedFileURLs` defaults to `[]`
//      so arbitrary `config.json` files in working dirs are never auto-loaded.
//   4. POSIX `0700` / `0600` Permissions: Parent directory is locked to `0700`
//      and `config.json` is written atomically with mode `0600`.
//   5. Duplicate Endpoint Deduplication: Collapses duplicate `(host, port)`
//      entries on load so two `UnitClient` actors never hammer one socket.
// ============================================================================

import Foundation

/// User-selectable display style for the macOS menu bar item.
public enum MenuBarDisplayStyle: String, Codable, CaseIterable, Sendable, Identifiable {
    /// Quiet icon when idle; mode icon + current→target (or active count) when running, and alert badge on faults.
    case smart
    /// Two-line compact room stack (`WZ ❄ 23°` / `SZ —`) rendered as a template menu bar image.
    case roomStack
    /// Minimal mode icon + count of active units (`1`, `2`, ...) when running; icon-only when idle.
    case compactCount
    /// Always icon-only, switching symbol dynamically for active mode, protective phases, Self-Clean, or faults.
    case iconOnly

    public var id: String { rawValue }
}

/// Root schema persisted in `config.json`.
public struct AppConfig: Codable, Equatable, Sendable {
    /// Allowed polling intervals in seconds; arbitrary values normalize to `15`.
    public static let allowedPollingIntervals: Set<Int> = [10, 15, 30]

    /// Current configuration schema version.
    public var schemaVersion: Int

    /// Active UI language (`de`, `en`, `ja`, or `system`).
    public var language: AppLanguage

    /// Display style for the macOS menu bar extra item (`.smart` by default).
    public var menuBarStyle: MenuBarDisplayStyle

    /// Background polling interval in seconds (`10`, `15`, or `30`).
    public var pollingIntervalSeconds: Int

    /// Whether the app stays visible in the macOS Dock even with all windows closed.
    public var alwaysShowInDock: Bool

    /// Whether full HTTP/JSON wire payloads are recorded (`false` by default per ``).
    public var verboseWireLogging: Bool

    /// Whether the native local Apple HomeKit Bridge (`HAP-IP R2`) is enabled (`false` by default).
    public var homeKitEnabled: Bool

    /// Configured TCP port for the HomeKit Bridge (`0` = persisted ephemeral auto-port, or `1024...65535`).
    public var homeKitPort: Int

    /// Whether idle system sleep is prevented while HomeKit Bridge is enabled (`true` by default).
    public var preventSleepWhenHomeKitActive: Bool

    /// Whether per-condenser outdoor temperature sensors are exported as bridged HomeKit accessories (`false` by default).
    public var homeKitExposeOutdoorSensors: Bool

    /// Preferred temperature display unit (`celsius`, `fahrenheit`, or `system`).
    public var temperatureUnit: TemperatureDisplayUnit

    /// Whether the user has explicitly accepted the No-Warranty / Hardware-Risk & Non-Affiliation Disclaimer (`false` until accepted).
    public var riskDisclaimerAccepted: Bool

    /// Configured indoor AC units (empty on clean first run).
    public var units: [ACUnitConfig]

    /// Creates an `AppConfig` with hardened defaults.
    public init(
        schemaVersion: Int = 2,
        language: AppLanguage = .system,
        menuBarStyle: MenuBarDisplayStyle = .smart,
        pollingIntervalSeconds: Int = 15,
        alwaysShowInDock: Bool = false,
        verboseWireLogging: Bool = false,
        homeKitEnabled: Bool = false,
        homeKitPort: Int = 0,
        preventSleepWhenHomeKitActive: Bool = true,
        homeKitExposeOutdoorSensors: Bool = false,
        temperatureUnit: TemperatureDisplayUnit = .celsius,
        riskDisclaimerAccepted: Bool = false,
        units: [ACUnitConfig] = []
    ) {
        self.schemaVersion = schemaVersion
        self.language = language
        self.menuBarStyle = menuBarStyle
        self.pollingIntervalSeconds = Self.normalizedPollingInterval(pollingIntervalSeconds)
        self.alwaysShowInDock = alwaysShowInDock
        self.verboseWireLogging = verboseWireLogging
        self.homeKitEnabled = homeKitEnabled
        self.homeKitPort = Self.normalizedHomeKitPort(homeKitPort)
        self.preventSleepWhenHomeKitActive = preventSleepWhenHomeKitActive
        self.homeKitExposeOutdoorSensors = homeKitExposeOutdoorSensors
        self.temperatureUnit = temperatureUnit
        self.riskDisclaimerAccepted = riskDisclaimerAccepted
        self.units = units
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion
        case language
        case menuBarStyle
        case showTempsInMenuBar
        case pollingIntervalSeconds
        case alwaysShowInDock
        case verboseWireLogging
        case homeKitEnabled
        case homeKitPort
        case preventSleepWhenHomeKitActive
        case homeKitExposeOutdoorSensors
        case temperatureUnit
        case riskDisclaimerAccepted
        case units
    }

    /// Decodes `AppConfig`, falling back to hardened defaults and migrating legacy `showTempsInMenuBar`.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.schemaVersion = try container.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 2
        self.language = try container.decodeIfPresent(AppLanguage.self, forKey: .language) ?? .system
        if let explicitStyle = try container.decodeIfPresent(MenuBarDisplayStyle.self, forKey: .menuBarStyle) {
            self.menuBarStyle = explicitStyle
        } else if let legacyShowTemps = try container.decodeIfPresent(Bool.self, forKey: .showTempsInMenuBar) {
            self.menuBarStyle = legacyShowTemps ? .smart : .iconOnly
        } else {
            self.menuBarStyle = .smart
        }
        let rawInterval = try container.decodeIfPresent(Int.self, forKey: .pollingIntervalSeconds) ?? 15
        self.pollingIntervalSeconds = Self.normalizedPollingInterval(rawInterval)
        self.alwaysShowInDock = try container.decodeIfPresent(Bool.self, forKey: .alwaysShowInDock) ?? false
        self.verboseWireLogging = try container.decodeIfPresent(Bool.self, forKey: .verboseWireLogging) ?? false
        self.homeKitEnabled = try container.decodeIfPresent(Bool.self, forKey: .homeKitEnabled) ?? false
        let rawHomeKitPort = try container.decodeIfPresent(Int.self, forKey: .homeKitPort) ?? 0
        self.homeKitPort = Self.normalizedHomeKitPort(rawHomeKitPort)
        self.preventSleepWhenHomeKitActive = try container.decodeIfPresent(Bool.self, forKey: .preventSleepWhenHomeKitActive) ?? true
        self.homeKitExposeOutdoorSensors = try container.decodeIfPresent(Bool.self, forKey: .homeKitExposeOutdoorSensors) ?? false
        self.temperatureUnit = try container.decodeIfPresent(TemperatureDisplayUnit.self, forKey: .temperatureUnit) ?? .celsius
        self.riskDisclaimerAccepted = try container.decodeIfPresent(Bool.self, forKey: .riskDisclaimerAccepted) ?? false
        self.units = try container.decodeIfPresent([ACUnitConfig].self, forKey: .units) ?? []
    }

    /// Encodes `AppConfig` persisting `menuBarStyle` cleanly without re-emitting deprecated `showTempsInMenuBar`.
    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(schemaVersion, forKey: .schemaVersion)
        try container.encode(language, forKey: .language)
        try container.encode(menuBarStyle, forKey: .menuBarStyle)
        try container.encode(pollingIntervalSeconds, forKey: .pollingIntervalSeconds)
        try container.encode(alwaysShowInDock, forKey: .alwaysShowInDock)
        try container.encode(verboseWireLogging, forKey: .verboseWireLogging)
        try container.encode(homeKitEnabled, forKey: .homeKitEnabled)
        try container.encode(homeKitPort, forKey: .homeKitPort)
        try container.encode(preventSleepWhenHomeKitActive, forKey: .preventSleepWhenHomeKitActive)
        try container.encode(homeKitExposeOutdoorSensors, forKey: .homeKitExposeOutdoorSensors)
        try container.encode(temperatureUnit, forKey: .temperatureUnit)
        try container.encode(riskDisclaimerAccepted, forKey: .riskDisclaimerAccepted)
        try container.encode(units, forKey: .units)
    }

    /// Clamps arbitrary intervals to `{10, 15, 30}`, defaulting to `15`.
    public static func normalizedPollingInterval(_ seconds: Int) -> Int {
        allowedPollingIntervals.contains(seconds) ? seconds : 15
    }

    /// Accepts `0` (ephemeral auto-port) or unprivileged `1024...65535`, falling back to `0`.
    public static func normalizedHomeKitPort(_ port: Int) -> Int {
        (port == 0 || (1024...65535).contains(port)) ? port : 0
    }
}

/// Errors thrown while loading or saving `config.json`.
public enum AppConfigError: Error, LocalizedError {
    /// Required existing `config.json` does not exist on disk (`loadExisting`).
    case missingConfiguration(url: URL)
    /// Existing `config.json` could not be decoded and was intentionally left untouched on disk.
    case malformedConfiguration(url: URL, underlyingError: Error)
    /// Two units share the exact same `(host, port)` endpoint; fail non-destructively rather than deleting one.
    case duplicateEndpoint(host: String, port: Int)
    /// Two units share the same non-empty hardware `airconId` (``).
    case duplicateAirconId(String)
    /// Target path failed extension, symlink, or regular-file validation.
    case unsafeConfigurationPath(url: URL, reason: String)

    public var errorDescription: String? {
        switch self {
        case .missingConfiguration(let url):
            return "Missing configuration file at \(url.path)."
        case .malformedConfiguration(let url, let underlyingError):
            return L10n.malformedConfigError(path: url.path, reason: underlyingError.localizedDescription)
        case .duplicateEndpoint(let host, let port):
            return L10n.format("config.duplicate_endpoint", host, port)
        case .duplicateAirconId(let airconId):
            return L10n.format("config.duplicate_aircon_id", airconId)
        case .unsafeConfigurationPath(let url, let reason):
            return L10n.malformedConfigError(path: url.path, reason: reason)
        }
    }

    /// Invariant English CLI message ignoring process-global `L10n.currentLanguage` (``).
    public var cliMessage: String {
        switch self {
        case .missingConfiguration(let url):
            return "Missing configuration file at \(url.path)."
        case .malformedConfiguration(let url, let underlyingError):
            return L10n.format("config.malformed_message", language: .en, url.path, underlyingError.localizedDescription)
        case .duplicateEndpoint(let host, let port):
            return L10n.format("config.duplicate_endpoint", language: .en, host, port)
        case .duplicateAirconId(let airconId):
            return L10n.format("config.duplicate_aircon_id", language: .en, airconId)
        case .unsafeConfigurationPath(let url, let reason):
            return L10n.format("config.malformed_message", language: .en, url.path, reason)
        }
    }
}

/// Thread-safe file store for `AppConfig`.
public final class AppConfigStore: @unchecked Sendable {
    /// Resolved target URL of the active `config.json` file.
    public let fileURL: URL

    /// Backup file (`config.json.bak`) created before destructive `importConfig` overwrites.
    public let backupFileURL: URL

    /// Explicit seed file URLs passed in tests (empty in production per ``).
    public let seedFileURLs: [URL]

    private let fileManager: FileManager
    private let usesCustomEnvPath: Bool
    private let lock = NSLock()

    /// Creates a store targeting `fileURL` (or `POLARBAR_CONFIG_PATH` / Application Support default).
    public init(
        fileURL: URL? = nil,
        seedFileURLs: [URL] = [],
        fileManager: FileManager = .default
    ) {
        self.fileManager = fileManager
        self.seedFileURLs = seedFileURLs

        if let explicitURL = fileURL {
            let canonicalPath = POSIXSafeFileIO.canonicalizingSystemRootFirmlinks(
                explicitURL.path,
                relativeTo: fileManager.currentDirectoryPath
            )
            self.fileURL = URL(fileURLWithPath: canonicalPath, isDirectory: false)
            self.usesCustomEnvPath = false
        } else if let envPath = ProcessInfo.processInfo.environment["POLARBAR_CONFIG_PATH"]?
            .trimmingCharacters(in: .whitespacesAndNewlines),
                  !envPath.isEmpty {
            let canonicalPath = POSIXSafeFileIO.canonicalizingSystemRootFirmlinks(
                envPath,
                relativeTo: fileManager.currentDirectoryPath
            )
            self.fileURL = URL(fileURLWithPath: canonicalPath, isDirectory: false)
            self.usesCustomEnvPath = true
        } else {
            let appSupport = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? fileManager.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
            self.fileURL = appSupport
                .appendingPathComponent("PolarBar", isDirectory: true)
                .appendingPathComponent("config.json", isDirectory: false)
            self.usesCustomEnvPath = false
        }
        self.backupFileURL = self.fileURL
            .deletingLastPathComponent()
            .appendingPathComponent("config.json.bak", isDirectory: false)
    }

    /// `true` when an import backup (`config.json.bak`) is a valid regular non-symlink file available for 1-click undo.
    public var hasImportBackup: Bool {
        (try? POSIXSafeFileIO.validateRegularNonSymlinkFile(at: backupFileURL, allowMissing: false)) != nil
    }

    /// Loads existing `AppConfig` strictly for `polarbar` CLI (`loadExisting`); NEVER creates an empty `config.json`.
    public func loadExisting() throws -> AppConfig {
        try lock.withLock {
            guard POSIXSafeFileIO.lexists(at: fileURL) else {
                throw AppConfigError.missingConfiguration(url: fileURL)
            }
            try validateTargetPathLocked(allowMissing: false)
            let data: Data
            do {
                data = try POSIXSafeFileIO.readRegularFileData(at: fileURL, enforceMode0600: true)
            } catch {
                throw AppConfigError.unsafeConfigurationPath(url: fileURL, reason: error.localizedDescription)
            }

            var config: AppConfig
            do {
                config = try JSONDecoder().decode(AppConfig.self, from: data)
            } catch {
                throw AppConfigError.malformedConfiguration(url: fileURL, underlyingError: error)
            }

            config.pollingIntervalSeconds = AppConfig.normalizedPollingInterval(config.pollingIntervalSeconds)
            try Self.validateUniqueEndpoints(config.units)
            try Self.validateUniqueAirconIds(config.units)
            config.units = Self.regeneratingDuplicateUUIDs(config.units).units
            return config
        }
    }

    /// Loads `AppConfig` from disk, or initializes an empty `config.json` on first run.
    ///
    /// - Throws: `AppConfigError` if `fileURL` fails path/symlink checks, duplicate
    ///   endpoint checks, or JSON decoding. Broken files are NEVER overwritten.
    public func load() throws -> AppConfig {
        try lock.withLock {
            try validateTargetPathLocked(allowMissing: true)

            if POSIXSafeFileIO.lexists(at: fileURL) {
                let data: Data
                do {
                    data = try POSIXSafeFileIO.readRegularFileData(at: fileURL, enforceMode0600: true)
                } catch {
                    throw AppConfigError.unsafeConfigurationPath(url: fileURL, reason: error.localizedDescription)
                }

                var config: AppConfig
                do {
                    config = try JSONDecoder().decode(AppConfig.self, from: data)
                } catch {
                    throw AppConfigError.malformedConfiguration(url: fileURL, underlyingError: error)
                }

                config.pollingIntervalSeconds = AppConfig.normalizedPollingInterval(config.pollingIntervalSeconds)
                try Self.validateUniqueEndpoints(config.units)
                try Self.validateUniqueAirconIds(config.units)
                let (uniqueIDUnits, hadDuplicateUUID) = Self.regeneratingDuplicateUUIDs(config.units)
                config.units = uniqueIDUnits

                // Stabilize generated UUIDs cleanly once while never silently deleting units.
                if try rawConfigLacksAnyUnitID(data: data) || hadDuplicateUUID {
                    try writeAtomicallyLocked(config, to: fileURL)
                }
                return config
            }

            // Explicit test-only seed support (`seedFileURLs` defaults to `[]` in production).
            for seedURL in seedFileURLs where seedURL.standardizedFileURL != fileURL.standardizedFileURL {
                guard seedURL.pathExtension.lowercased() == "json",
                      POSIXSafeFileIO.lexists(at: seedURL),
                      let seedData = try? POSIXSafeFileIO.readRegularFileData(at: seedURL, enforceMode0600: false),
                      var seeded = try? JSONDecoder().decode(AppConfig.self, from: seedData) else {
                    continue
                }
                seeded.pollingIntervalSeconds = AppConfig.normalizedPollingInterval(seeded.pollingIntervalSeconds)
                try Self.validateUniqueEndpoints(seeded.units)
                try Self.validateUniqueAirconIds(seeded.units)
                seeded.units = Self.regeneratingDuplicateUUIDs(seeded.units).units
                try writeAtomicallyLocked(seeded, to: fileURL)
                return seeded
            }

            let initial = AppConfig()
            try writeAtomicallyLocked(initial, to: fileURL)
            return initial
        }
    }

    /// Atomically persists `config` to `fileURL` with `0600` permissions.
    public func save(_ config: AppConfig) throws {
        try lock.withLock {
            try validateTargetPathLocked(allowMissing: true)
            var normalized = config
            normalized.pollingIntervalSeconds = AppConfig.normalizedPollingInterval(config.pollingIntervalSeconds)
            try Self.validateUniqueEndpoints(normalized.units)
            try Self.validateUniqueAirconIds(normalized.units)
            normalized.units = Self.regeneratingDuplicateUUIDs(normalized.units).units
            try writeAtomicallyLocked(normalized, to: fileURL)
        }
    }

    /// Imports an explicit user-selected JSON config file, backing up any valid
    /// existing `config.json` to `config.json.bak` (`0600`) for reversible Undo.
    public func importConfig(from sourceURL: URL) throws -> AppConfig {
        guard sourceURL.pathExtension.lowercased() == "json" else {
            throw AppConfigError.unsafeConfigurationPath(url: sourceURL, reason: "Expected a .json file.")
        }
        let data: Data
        do {
            // Reject symlink ancestors (``) without fchmod-ing external user-selected files (`§6.1 #5`).
            try POSIXSafeFileIO.validateNoSymlinkAncestors(for: sourceURL)
            data = try POSIXSafeFileIO.readRegularFileData(at: sourceURL, enforceMode0600: false)
        } catch {
            throw AppConfigError.unsafeConfigurationPath(url: sourceURL, reason: error.localizedDescription)
        }

        var imported: AppConfig
        do {
            imported = try JSONDecoder().decode(AppConfig.self, from: data)
        } catch {
            throw AppConfigError.malformedConfiguration(url: sourceURL, underlyingError: error)
        }

        imported.pollingIntervalSeconds = AppConfig.normalizedPollingInterval(imported.pollingIntervalSeconds)
        try Self.validateUniqueEndpoints(imported.units)
        try Self.validateUniqueAirconIds(imported.units)
        imported.units = Self.regeneratingDuplicateUUIDs(imported.units).units

        try lock.withLock {
            try validateTargetPathLocked(allowMissing: true)
            if POSIXSafeFileIO.lexists(at: fileURL),
               let existingData = try? POSIXSafeFileIO.readRegularFileData(at: fileURL, enforceMode0600: true),
               let existingConfig = try? JSONDecoder().decode(AppConfig.self, from: existingData) {
                if POSIXSafeFileIO.lexists(at: backupFileURL),
                   (try? POSIXSafeFileIO.validateRegularNonSymlinkFile(at: backupFileURL, allowMissing: true)) == nil {
                    _ = POSIXSafeFileIO.quarantineCorruptFile(at: backupFileURL)
                }
                try writeAtomicallyLocked(existingConfig, to: backupFileURL)
            }
            try writeAtomicallyLocked(imported, to: fileURL)
        }
        return imported
    }

    /// Restores the pre-import `config.json.bak` snapshot and removes the backup marker.
    public func restoreImportBackup() throws -> AppConfig {
        try lock.withLock {
            try validateTargetPathLocked(allowMissing: true)
            let data = try POSIXSafeFileIO.readRegularFileData(at: backupFileURL, enforceMode0600: true)
            var restored = try JSONDecoder().decode(AppConfig.self, from: data)
            restored.pollingIntervalSeconds = AppConfig.normalizedPollingInterval(restored.pollingIntervalSeconds)
            try Self.validateUniqueEndpoints(restored.units)
            try Self.validateUniqueAirconIds(restored.units)
            restored.units = Self.regeneratingDuplicateUUIDs(restored.units).units
            try writeAtomicallyLocked(restored, to: fileURL)
            _ = Darwin.unlink(backupFileURL.path)
            return restored
        }
    }

    private func validateTargetPathLocked(allowMissing: Bool) throws {
        guard fileURL.pathExtension.lowercased() == "json" else {
            throw AppConfigError.unsafeConfigurationPath(
                url: fileURL,
                reason: "Configuration path must end with .json"
            )
        }
        do {
            // Unconditionally enforce symlink-ancestor safety across default, custom, and test paths (``).
            try POSIXSafeFileIO.validateNoSymlinkAncestors(for: fileURL)
            try POSIXSafeFileIO.validateRegularNonSymlinkFile(at: fileURL, allowMissing: allowMissing)
        } catch {
            throw AppConfigError.unsafeConfigurationPath(url: fileURL, reason: error.localizedDescription)
        }
    }

    private func writeAtomicallyLocked(_ config: AppConfig, to targetURL: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        var data = try encoder.encode(config)
        data.append(0x0A)
        try POSIXSafeFileIO.writeAtomicFile0600(data, to: targetURL, fileManager: fileManager)
    }

    private static func validateUniqueEndpoints(_ units: [ACUnitConfig]) throws {
        var seen = Set<String>()
        for unit in units {
            let key = "\(unit.host.lowercased()):\(unit.port)"
            if !seen.insert(key).inserted {
                throw AppConfigError.duplicateEndpoint(host: unit.host, port: unit.port)
            }
        }
    }

    private static func validateUniqueAirconIds(_ units: [ACUnitConfig]) throws {
        var seen = Set<String>()
        for unit in units {
            let normalized = unit.airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !normalized.isEmpty else { continue }
            if !seen.insert(normalized).inserted {
                throw AppConfigError.duplicateAirconId(unit.airconId)
            }
        }
    }

    private static func regeneratingDuplicateUUIDs(_ units: [ACUnitConfig]) -> (units: [ACUnitConfig], changed: Bool) {
        var seenIDs = Set<UUID>()
        var result: [ACUnitConfig] = []
        var changed = false
        for var unit in units {
            if !seenIDs.insert(unit.id).inserted {
                unit.id = UUID()
                _ = seenIDs.insert(unit.id)
                changed = true
            }
            result.append(unit)
        }
        return (result, changed)
    }

    private func rawConfigLacksAnyUnitID(data: Data) throws -> Bool {
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let rawUnits = root["units"] as? [[String: Any]] else {
            return false
        }
        return rawUnits.contains { unitDict in
            guard let rawID = unitDict["id"] as? String else { return true }
            return UUID(uuidString: rawID) == nil
        }
    }
}
