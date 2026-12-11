// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// AppModel.swift — @MainActor Coordinator, Hardened State Machine & Safety Guards
//
// Central state coordinator shared across all SwiftUI scenes in PolarBarUI
// and directly testable in PolarBarCoreTests via dependency injection:
//   - Protected IdentityStore (`0600` `identity.json` with TOFU TLS pins).
//   - Non-destructive `0600` AppConfigStore (`config.json`) with endpoint
//     deduplication (``) and explicit-only config import (``).
//   - First-run onboarding + automatic NetworkDiscoveryService trigger.
//   - Two-stage write pipeline (`stagedDebounceMutations` -> `readyMutations`)
//     drained sequentially by `activeFlushTasks[id]` with honest transport
//     reachability tracking (``).
//   - Multi-Split SCM-ZS safety (``): includes unpaired & <120s unreachable
//     siblings in conflict interlocks, enforces guards on all write entrypoints,
//     and runs Two-Phase Power-OFF -> Target-Mode transitions with rollback.
//   - Group & Standalone 180-second compressor stop tracking (``) and
//     redacted IR override `[sync]` diff logging (``).
//   - Authenticated DHCP drift auto-heal (``): requires RFC 1918 LAN IP,
//     unchanged port, and matching pinned TLS leaf SHA-256 fingerprint (else
//     queues user confirmation in `pendingHostChanges`).
// ============================================================================

import AppKit
import Foundation
import PolarBarCore
import Network
import SwiftUI

/// Structured reachability / TLS failure cause displayed cleanly on unit cards (`§11.3 #2`).
public enum UnitReachabilityIssue: Equatable, Sendable {
    case tlsCertificateMismatch(expectedPrefix: String, actualPrefix: String)
    case connectTimeout
    case readTimeout
    case connectionRefused
    case tlsError(String)
    case malformedResponse
    case airconIdMismatch(expected: String, actual: String)
    case other(String)

    public func localizedSummary(language: AppLanguage? = nil) -> String {
        let lang = language ?? L10n.currentLanguage
        switch self {
        case .tlsCertificateMismatch(let expectedPrefix, let actualPrefix):
            return L10n.format("reachability.tls_mismatch", language: lang, expectedPrefix, actualPrefix)
        case .connectTimeout:
            return L10n.string("error.connect_timeout", language: lang)
        case .readTimeout:
            return L10n.string("error.read_timeout", language: lang)
        case .connectionRefused:
            return L10n.string("error.connection_refused", language: lang)
        case .tlsError(let details):
            return L10n.format("reachability.tls_error", language: lang, details)
        case .malformedResponse:
            return L10n.string("error.malformed_response", language: lang)
        case .airconIdMismatch(let expected, let actual):
            return L10n.format("error.aircon_id_mismatch", language: lang, expected, actual)
        case .other(let msg):
            return msg
        }
    }
}

/// Identifies which window initiated a network scan so closing Settings never cancels Onboarding.
public enum DiscoveryOrigin: Equatable, Sendable {
    case onboarding
    case settings
    case background
}

/// Pending IP-address change discovered via LAN scan requiring explicit user approval (``, ``).
public struct PendingHostChange: Identifiable, Equatable, Sendable {
    public let unitID: UUID
    public let unitName: String
    public let oldHost: String
    public let newHost: String
    public let port: Int
    public let scheme: String
    public let tlsFingerprint: String?
    public let tlsFingerprintMismatch: Bool
    public let expectedFingerprintPrefix: String?
    public let actualFingerprintPrefix: String?

    public var id: UUID { unitID }

    public init(
        unitID: UUID,
        unitName: String,
        oldHost: String,
        newHost: String,
        port: Int,
        scheme: String = "https",
        tlsFingerprint: String?,
        tlsFingerprintMismatch: Bool = false,
        expectedFingerprintPrefix: String? = nil,
        actualFingerprintPrefix: String? = nil
    ) {
        self.unitID = unitID
        self.unitName = unitName
        self.oldHost = oldHost
        self.newHost = newHost
        self.port = port
        self.scheme = scheme
        self.tlsFingerprint = tlsFingerprint
        self.tlsFingerprintMismatch = tlsFingerprintMismatch
        self.expectedFingerprintPrefix = expectedFingerprintPrefix
        self.actualFingerprintPrefix = actualFingerprintPrefix
    }
}

/// Snapshot of one configured AC unit's live state and UI flags.
public struct UnitViewState: Identifiable, Equatable, Sendable {
    public var id: UUID { config.id }
    public var config: ACUnitConfig
    public var snapshot: UnitSnapshot?
    public var displayedState: ACState?
    public var isSyncing: Bool = false
    public var isLoading: Bool = false
    public var isReachable: Bool = false
    public var statusBanner: String?
    public var noticeBanner: String?
    public var lastError: String?
    public var reachabilityIssue: UnitReachabilityIssue?
    public var lastUpdated: Date?
    public var consecutiveFailures: Int = 0

    public init(config: ACUnitConfig) {
        self.config = config
    }
}

/// Metadata for an accessory exposed over the PolarBar HomeKit Bridge (`GET /accessories`),
/// ordered identically to Apple Home's setup wizard sequence.
public struct HomeKitBridgedAccessoryInfo: Identifiable, Equatable, Sendable {
    public enum Kind: Equatable, Sendable {
        case indoorHeaterCooler(unitID: UUID)
        case indoorTempSensor(unitID: UUID)
        case outdoorTempSensor(groupKey: String)
        case bridge
    }

    public let aid: UInt64
    public let setupOrderIndex: Int?
    public let name: String
    public let kind: Kind

    public var id: UInt64 { aid }

    public var unitID: UUID? {
        switch kind {
        case .indoorHeaterCooler(let id), .indoorTempSensor(let id):
            return id
        case .outdoorTempSensor, .bridge:
            return nil
        }
    }
}

/// Selectable tab identifiers in the unified Settings window (`⌘,`).
public enum SettingsTabID: String, Hashable, Sendable {
    case units
    case general
    case pairing
    case homeKit
    case about
}

/// Main-actor coordinator for all split-AC units, preferences, polling, and discovery.
@MainActor
public final class AppModel: ObservableObject {
    public private(set) var operatorId: String
    public private(set) var deviceId: String
    public let configStore: AppConfigStore
    public let identityStore: IdentityStore
    public let pairingStore: HAPPairingStore

    @Published public var units: [ACUnitConfig] = []
    @Published public var unitStates: [UUID: UnitViewState] = [:]
    @Published public var lastGlobalRefresh: Date?
    @Published public var diagnosticLogs: [DiagnosticLogEntry] = []
    @Published public var pendingHostChanges: [UUID: PendingHostChange] = [:]
    @Published public var requestedSettingsTab: SettingsTabID?

    @Published public var configLoadError: String?
    @Published public var shouldAutoOpenDashboardOnLaunch: Bool = false

    @Published public var language: AppLanguage {
        didSet {
            L10n.currentLanguage = language
            persistAppConfigIfAllowed()
        }
    }

    @Published public var verboseWireLogging: Bool {
        didSet {
            logger.verboseWireLogging = verboseWireLogging
            persistAppConfigIfAllowed()
        }
    }

    @Published public var homeKitEnabled: Bool {
        didSet {
            persistAppConfigIfAllowed()
            guard !suppressHomeKitLifecycle else { return }
            updateHomeKitLifecycle()
        }
    }

    @Published public var homeKitPort: Int {
        didSet {
            let normalized = AppConfig.normalizedHomeKitPort(homeKitPort)
            if homeKitPort != normalized {
                homeKitPort = normalized
                return
            }
            persistAppConfigIfAllowed()
            guard !suppressHomeKitLifecycle else { return }
            if homeKitEnabled && enableLocalServices && isHardwareAccessPermitted {
                restartHomeKitBridge()
            }
        }
    }

    @Published public var preventSleepWhenHomeKitActive: Bool {
        didSet {
            persistAppConfigIfAllowed()
            sleepAssertionManager.updateHomeKitSleepAssertion(
                homeKitEnabled: homeKitEnabled,
                preventSleep: preventSleepWhenHomeKitActive,
                hasInstanceLock: appInstanceLock != nil && !appInstanceLockBlocked,
                isHomeKitBound: homeKitListeningPort != nil
            )
        }
    }

    @Published public var homeKitExposeOutdoorSensors: Bool {
        didSet {
            persistAppConfigIfAllowed()
            guard !suppressHomeKitLifecycle else { return }
            if !homeKitExposeOutdoorSensors,
               case .outdoorTempSensor = activeHomeKitIdentify?.kind {
                dismissHomeKitIdentify()
            }
            syncHomeKitBridgeSnapshot()
            refreshPublishedHomeKitMetadataAndSecrets(allowCreate: false)
        }
    }

    @Published public private(set) var homeKitListeningPort: UInt16?
    @Published public private(set) var homeKitPairedControllerCount: Int = 0
    @Published public private(set) var homeKitConnectedControllerCount: Int = 0
    @Published public private(set) var homeKitConfigurationNumber: UInt16 = 1
    @Published public private(set) var homeKitSetupCode: String = ""
    @Published public private(set) var homeKitSetupURI: String = ""
    @Published public private(set) var homeKitSetupID: String = ""
    @Published public private(set) var homeKitOutdoorDisplayNamesByKey: [String: String] = [:]
    @Published public private(set) var homeKitStatusError: String?
    @Published public private(set) var activeHomeKitIdentify: HomeKitBridgedAccessoryInfo?
    @Published public private(set) var appInstanceLockBlocked: Bool = false

    internal var isAppNapAssertionActive: Bool { sleepAssertionManager.isAppNapAssertionActive }
    internal var isIdleSleepAssertionActive: Bool { sleepAssertionManager.isIdleSleepAssertionActive }

    @Published public var menuBarStyle: MenuBarDisplayStyle {
        didSet { persistAppConfigIfAllowed() }
    }

    @Published public var temperatureUnit: TemperatureDisplayUnit {
        didSet {
            DisplayFormatters.currentTemperatureUnit = temperatureUnit
            persistAppConfigIfAllowed()
        }
    }

    @Published public var customDiscoverySubnet: String = ""
    @Published public private(set) var riskDisclaimerAccepted: Bool
    @Published public var unpairAllFeedback: String?

    /// `true` when `customDiscoverySubnet` is blank or a valid RFC-1918 `/24` IPv4 prefix.
    public var isCustomDiscoverySubnetValid: Bool {
        let trimmed = customDiscoverySubnet.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty || NetworkDiscoveryService.enumerateCustomSubnet24Candidates(trimmed) != nil
    }

    /// `true` whenever the mandatory first-launch hardware-risk & non-affiliation disclaimer must be accepted before any hardware/network communication.
    public var requiresRiskDisclaimerAcceptance: Bool {
        enforceRiskDisclaimer && !riskDisclaimerAccepted
    }

    @Published public var pollingInterval: Int {
        didSet {
            let normalized = AppConfig.normalizedPollingInterval(pollingInterval)
            if pollingInterval != normalized {
                pollingInterval = normalized
                return
            }
            persistAppConfigIfAllowed()
            if autoStartPolling && !suppressPollingRestart && isHardwareAccessPermitted {
                restartPollingLoop()
            }
        }
    }

    @Published public var alwaysShowInDock: Bool {
        didSet {
            persistAppConfigIfAllowed()
            updateDockPolicy()
        }
    }

    @Published public var isDashboardOpen: Bool = false {
        didSet { updateDockPolicy() }
    }

    @Published public var isSettingsWindowOpen: Bool = false {
        didSet { updateDockPolicy() }
    }

    @Published public var isDiagnosticsWindowOpen: Bool = false {
        didSet { updateDockPolicy() }
    }

    @Published public var isScanningNetwork: Bool = false
    @Published public var discoveredUnits: [DiscoveredDevice] = []
    @Published public var lastCompressorStopAtByGroup: [String: Date] = [:]
    @Published public var lastCycleReleaseByGroup: [String: CycleReleaseRecord] = [:]
    @Published public var identityRecoveryNotice: String?
    @Published public var recentlyRemovedUnit: ACUnitConfig?
    @Published public var failedUnpairRemovalUnit: ACUnitConfig?
    @Published public var activeGroupTransitions: Set<String> = []

    public var effectiveLocale: Locale {
        language.locale
    }

    /// Indicates whether a reversible `config.json.bak` import snapshot exists on disk.
    public var hasConfigImportBackup: Bool {
        configStore.hasImportBackup
    }

    /// Ordered unique condenser groups across configured units (`"standalone"` first for Single-Split safety, then `"main"` and custom IDs).
    public var availableOutdoorGroups: [String] {
        var result: [String] = ["standalone", "main"]
        var seen: Set<String> = ["standalone", "main"]
        for unit in units {
            let trimmed = unit.outdoorGroupID.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalized = unit.normalizedOutdoorGroupID
            if !trimmed.isEmpty, seen.insert(normalized).inserted {
                result.append(trimmed)
            }
        }
        return result
    }

    /// Structured queued mutation preserving Emergency OFF priority across failed ON flushes (``).
    private struct QueuedMutationItem {
        let id: UUID
        let isEmergencyOff: Bool
        let isPowerOffTransition: Bool
        let isPowerOn: Bool
        let targetCycleGroup: CycleGroup?
        let mutate: @Sendable (inout ACState) -> Void

        init(
            id: UUID = UUID(),
            isEmergencyOff: Bool = false,
            isPowerOffTransition: Bool = false,
            isPowerOn: Bool = false,
            targetCycleGroup: CycleGroup? = nil,
            mutate: @escaping @Sendable (inout ACState) -> Void
        ) {
            self.id = id
            self.isEmergencyOff = isEmergencyOff
            self.isPowerOffTransition = isPowerOffTransition
            self.isPowerOn = isPowerOn
            self.targetCycleGroup = targetCycleGroup
            self.mutate = mutate
        }
    }

    public let runtimeStore: SharedHVACRuntimeStore
    private let transportFactory: @Sendable (ACUnitConfig) -> UnitHTTPTransportProtocol
    private let hasCustomDiscoveryHandler: Bool
    private let discoveryHandler: @Sendable (Set<String>, String, String) async -> [DiscoveredDevice]
    private let logger: DiagnosticLogger
    private let nowProvider: @Sendable () -> Date
    private let minRequestInterval: Duration
    private let debounceInterval: Duration
    private let condenserReversalDwell: Duration
    private let autoStartPolling: Bool
    private let enableLocalServices: Bool
    private let enforceRiskDisclaimer: Bool
    private let appLockAcquireTimeout: Duration
    private let sleepAssertionManager: SleepAssertionManager

    private var suppressConfigSaves = true
    private var suppressPollingRestart = false
    private var suppressHomeKitLifecycle = true
    private var holdsActiveServiceLease: Bool { !enableLocalServices || appInstanceLock != nil }
    private var isHardwareAccessPermitted: Bool { holdsActiveServiceLease && !requiresRiskDisclaimerAcceptance }
    private var cancelledMutationItemIDs: Set<UUID> = []
    private var activeFlushItemIDs: [UUID: Set<UUID>] = [:]
    private var hapBridgeServer: HAPBridgeServer?
    private var hapLifecycleTask: Task<Void, Never>?
    private var homeKitIdentifyClearTask: Task<Void, Never>?
    private var controlIPCServer: ControlIPCServer?
    private var appInstanceLock: AppInstanceLock?
    private var localServicesTask: Task<Void, Never>?
    nonisolated(unsafe) private var wakeObserver: NSObjectProtocol?
    nonisolated(unsafe) private var terminateObserver: NSObjectProtocol?
    nonisolated(unsafe) private var localeObserver: NSObjectProtocol?
    nonisolated(unsafe) private var pathMonitor: NWPathMonitor?
    private var pairedAirconIds: Set<String>
    private var clients: [UUID: any ACUnitSessionProtocol] = [:]

    // Two-stage write pipeline per unit:
    //   1. stagedDebounceMutations accumulates rapid taps during the 400 ms window.
    //   2. readyMutations holds promoted batches waiting for activeFlushTasks[id] to drain.
    private var stagedDebounceMutations: [UUID: [QueuedMutationItem]] = [:]
    private var readyMutations: [UUID: [QueuedMutationItem]] = [:]
    private var debounceTasks: [UUID: Task<Void, Never>] = [:]
    private var activeFlushTasks: [UUID: Task<Void, Never>] = [:]
    private var inPlaceReversingToCycle: [UUID: CycleGroup] = [:]
    private var inPlacePhase1OffTasks: [UUID: Task<Void, Never>] = [:]
    private var pendingMutationWaiters: [UUID: [CheckedContinuation<Result<ConservativeUnitStatus, ConservativeWriteError>, Never>]] = [:]

    private var wasGroupCompressorRunning: [String: Bool] = [:]
    private var wasGroupActiveCycle: [String: CycleGroup] = [:]
    private var cachedRuntimeState = SharedHVACRuntimeState()
    private var groupDwellGenerations: [String: UInt64] = [:]
    private var groupDwellTasks: [String: [UUID: Task<Void, Never>]] = [:]
    private static let groupTransitionDwellOwnerID = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!
    private var lastAutoHealAttempt: Date?
    private var pollingTask: Task<Void, Never>?
    private var discoveryTask: Task<Void, Never>?
    private var activeDiscoveryOrigin: DiscoveryOrigin?
    private var logSubscriptionID: UUID?
    private var removedUnitUndoToken: UInt64 = 0
    private var removedUnitUndoTask: Task<Void, Never>?
    private var recentlyRemovedUnitPin: String?
    private var statusBannerTokens: [UUID: UInt64] = [:]
    private var noticeBannerTokens: [UUID: UInt64] = [:]
    private var groupTransitionGenerations: [String: UInt64] = [:]
    private var groupTransitionTasks: [String: Task<Void, Never>] = [:]
    private var emergencyOffGeneration: UInt64 = 0
    private var pendingClientConfigSyncTasks: [UUID: Task<Void, Never>] = [:]
    private var pendingClientConfigSyncTokens: [UUID: UInt64] = [:]
    private var lastLoadedConfigModificationDate: Date?

    public init(
        configStore: AppConfigStore = AppConfigStore(),
        identityStore: IdentityStore? = nil,
        userDefaults: UserDefaults = .standard,
        transportFactory: (@Sendable (ACUnitConfig) -> UnitHTTPTransportProtocol)? = nil,
        discoveryHandler: (@Sendable (Set<String>, String, String) async -> [DiscoveredDevice])? = nil,
        logger: DiagnosticLogger = .shared,
        nowProvider: @escaping @Sendable () -> Date = { Date() },
        minRequestInterval: Duration = .milliseconds(1100),
        debounceInterval: Duration = .milliseconds(400),
        autoStartPolling: Bool = true,
        condenserReversalDwell: Duration = .seconds(4),
        enableLocalServices: Bool = false,
        appLockAcquireTimeout: Duration = .seconds(10),
        enforceRiskDisclaimer: Bool = true
    ) {
        self.configStore = configStore
        let stateDirectoryURL = configStore.fileURL.deletingLastPathComponent()
        self.runtimeStore = SharedHVACRuntimeStore(stateDirectoryURL: stateDirectoryURL)
        self.pairingStore = HAPPairingStore(stateDirectoryURL: stateDirectoryURL, logger: logger)
        self.enableLocalServices = enableLocalServices
        self.enforceRiskDisclaimer = enforceRiskDisclaimer
        self.appLockAcquireTimeout = appLockAcquireTimeout
        self.sleepAssertionManager = SleepAssertionManager(enabled: enableLocalServices)
        // Purge legacy UserDefaults wire-logging preference once (``).
        userDefaults.removeObject(forKey: DiagnosticLogger.verboseWireLoggingKey)
        let resolvedIdentityStore = identityStore ?? IdentityStore(
            fileURL: stateDirectoryURL
                .appendingPathComponent("identity.json", isDirectory: false),
            legacyDefaults: userDefaults
        )
        self.identityStore = resolvedIdentityStore
        self.transportFactory = transportFactory ?? { _ in
            UnitHTTPTransport(pinStore: resolvedIdentityStore, logger: logger)
        }
        self.logger = logger
        self.nowProvider = nowProvider
        self.minRequestInterval = minRequestInterval
        self.debounceInterval = debounceInterval
        self.autoStartPolling = autoStartPolling
        self.condenserReversalDwell = condenserReversalDwell

        self.hasCustomDiscoveryHandler = (discoveryHandler != nil)
        let discoveryService = NetworkDiscoveryService(logger: logger, pinStore: resolvedIdentityStore)
        self.discoveryHandler = discoveryHandler ?? { excluded, opId, devId in
            await discoveryService.discoverAll(
                excludedReachableHosts: excluded,
                operatorId: opId,
                deviceId: devId
            )
        }

        // Pre-lock safety: when `enableLocalServices == true`, do NOT create, migrate, quarantine,
        // or rewrite any state file on disk until `startLocalServicesCoordinator()` acquires `app.lock`.
        let identity: AppIdentity
        if enableLocalServices {
            identity = resolvedIdentityStore.loadExistingIfPresent()
                ?? AppIdentity(operatorId: UUID().uuidString.lowercased(), deviceId: "mac-pending", pairedAirconIds: [])
        } else {
            identity = resolvedIdentityStore.loadOrCreate()
        }
        self.operatorId = identity.operatorId
        self.deviceId = identity.deviceId
        self.pairedAirconIds = Set(identity.pairedAirconIds.map { $0.lowercased() })
        self.identityRecoveryNotice = resolvedIdentityStore.recoveryNotice

        logger.registerSensitiveLiteral(identity.operatorId)
        logger.registerSensitiveLiteral(identity.deviceId)

        // Load config.json with non-destructive malformed-JSON protection.
        let loadedConfig: AppConfig
        do {
            if enableLocalServices {
                if POSIXSafeFileIO.lexists(at: configStore.fileURL) {
                    loadedConfig = try configStore.loadExisting()
                } else {
                    loadedConfig = AppConfig()
                }
            } else {
                loadedConfig = try configStore.load()
            }
            self.configLoadError = nil
            self.suppressConfigSaves = false
            self.lastLoadedConfigModificationDate = (try? FileManager.default.attributesOfItem(atPath: configStore.fileURL.path)[.modificationDate]) as? Date
        } catch {
            loadedConfig = AppConfig()
            self.configLoadError = error.localizedDescription
            self.suppressConfigSaves = true
            self.shouldAutoOpenDashboardOnLaunch = true
            logger.error(category: "app", message: "Config load failed (preserving file untouched): \(error.localizedDescription)")
        }

        self.language = loadedConfig.language
        L10n.currentLanguage = loadedConfig.language
        self.menuBarStyle = loadedConfig.menuBarStyle
        self.temperatureUnit = loadedConfig.temperatureUnit
        DisplayFormatters.currentTemperatureUnit = loadedConfig.temperatureUnit
        self.riskDisclaimerAccepted = loadedConfig.riskDisclaimerAccepted
        self.pollingInterval = loadedConfig.pollingIntervalSeconds
        self.alwaysShowInDock = loadedConfig.alwaysShowInDock
        self.verboseWireLogging = loadedConfig.verboseWireLogging
        self.homeKitEnabled = loadedConfig.homeKitEnabled
        self.homeKitPort = loadedConfig.homeKitPort
        self.preventSleepWhenHomeKitActive = loadedConfig.preventSleepWhenHomeKitActive
        self.homeKitExposeOutdoorSensors = loadedConfig.homeKitExposeOutdoorSensors
        logger.verboseWireLogging = loadedConfig.verboseWireLogging
        self.units = loadedConfig.units
        for u in loadedConfig.units where !u.airconId.isEmpty {
            logger.registerSensitiveLiteral(u.airconId)
        }
        self.diagnosticLogs = logger.snapshot()

        refreshPublishedHomeKitMetadataAndSecrets(allowCreate: !enableLocalServices)
        self.suppressHomeKitLifecycle = false

        if let loadedRuntime = try? runtimeStore.load() {
            seedRuntimeState(loadedRuntime, for: loadedConfig.units)
        }

        rebuildClientsAndStates(for: loadedConfig.units)

        self.localeObserver = NotificationCenter.default.addObserver(
            forName: NSLocale.currentLocaleDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.temperatureUnit == .system else { return }
                self.objectWillChange.send()
            }
        }

        self.logSubscriptionID = logger.subscribe { [weak self] entries in
            Task { @MainActor [weak self] in
                self?.diagnosticLogs = entries
            }
        }

        let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.9.0"
        let unitSummary = units.map { "\($0.name)(\($0.host):\($0.port) id=\($0.airconId.isEmpty ? "unknown" : $0.airconId))" }.joined(separator: ", ")
        logger.info(
            category: "app",
            message: "Startup v\(appVersion) operatorId=\(operatorId) deviceId=\(deviceId) configFile=\(configStore.fileURL.path) logFile=\(logger.logFileURL.path) units=[\(unitSummary)]"
        )

        applyApplicationIcon()

        if requiresRiskDisclaimerAcceptance {
            shouldAutoOpenDashboardOnLaunch = true
        } else if configLoadError == nil && units.isEmpty {
            shouldAutoOpenDashboardOnLaunch = true
            if !enableLocalServices {
                startNetworkDiscovery(origin: .onboarding)
            }
        }

        if enableLocalServices {
            startLocalServicesCoordinator()
        } else if autoStartPolling && !units.isEmpty && !requiresRiskDisclaimerAcceptance {
            restartPollingLoop()
        }
    }

    deinit {
        localServicesTask?.cancel()
        hapLifecycleTask?.cancel()
        hapBridgeServer?.stop()
        controlIPCServer?.stop()
        appInstanceLock?.release()
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
        }
        if let terminateObserver {
            NotificationCenter.default.removeObserver(terminateObserver)
        }
        if let localeObserver {
            NotificationCenter.default.removeObserver(localeObserver)
        }
        pathMonitor?.cancel()
        pollingTask?.cancel()
        discoveryTask?.cancel()
        removedUnitUndoTask?.cancel()
        for task in debounceTasks.values { task.cancel() }
        for task in activeFlushTasks.values { task.cancel() }
        for taskMap in groupDwellTasks.values {
            for task in taskMap.values { task.cancel() }
        }
        for task in groupTransitionTasks.values { task.cancel() }
        for task in pendingClientConfigSyncTasks.values { task.cancel() }
        if let logSubscriptionID {
            logger.unsubscribe(logSubscriptionID)
        }
    }

    /// Records explicit user acceptance of the No-Warranty / Hardware-Risk & Non-Affiliation Disclaimer and unlocks hardware communication.
    public func acceptRiskDisclaimer() {
        guard !riskDisclaimerAccepted else { return }
        riskDisclaimerAccepted = true
        persistAppConfigIfAllowed()
        updateHomeKitLifecycle()
        if configLoadError == nil && units.isEmpty {
            startNetworkDiscovery(origin: .onboarding)
        } else if autoStartPolling && !units.isEmpty {
            restartPollingLoop()
        }
    }

    public func dismissIdentityRecoveryNotice() {
        identityRecoveryNotice = nil
        identityStore.clearRecoveryNotice()
    }

    public func dismissFailedUnpairRemovalUnit() {
        failedUnpairRemovalUnit = nil
    }

    public func dismissStatusBanner(for unitID: UUID) {
        unitStates[unitID]?.statusBanner = nil
    }

    public func isAirconIdLocallyPaired(_ airconId: String) -> Bool {
        let normalized = airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return !normalized.isEmpty && pairedAirconIds.contains(normalized)
    }

    public func isSharedSlotUnit(_ airconId: String) -> Bool {
        identityStore.isSharedSlotUnit(airconId)
    }

    public func hasStoredTLSPin(for unit: ACUnitConfig) -> Bool {
        guard unit.scheme == "https" else { return false }
        if !unit.airconId.isEmpty,
           let fp = identityStore.expectedFingerprint(forKey: unit.airconId),
           !fp.isEmpty {
            return true
        }
        if let hostPin = identityStore.expectedFingerprint(forKey: "\(unit.host.lowercased()):\(unit.port)"),
           !hostPin.isEmpty {
            return true
        }
        return false
    }

    // MARK: - Computed Summaries & Window Management

    public var menuBarSummary: MenuBarSummaryPresentation {
        MenuBarSummaryPresentation(
            units: units,
            unitStates: unitStates,
            style: menuBarStyle,
            lastCompressorStopAtByGroup: lastCompressorStopAtByGroup,
            now: nowProvider(),
            language: language,
            temperatureUnit: temperatureUnit
        )
    }

    public var anyUnitPoweredOn: Bool {
        menuBarSummary.anyPoweredOn
    }

    public var anyPairedUnitPoweredOn: Bool {
        if pairedUnitsPoweredOnCount > 0 || !activeGroupTransitions.isEmpty || !groupDwellTasks.isEmpty {
            return true
        }
        // Keep Emergency All-Off actionable when a paired unit dropped offline while last known ON.
        return units.contains { unit in
            let st = unitStates[unit.id]
            let isPaired = (st?.snapshot?.isPaired == true) || isAirconIdLocallyPaired(unit.airconId)
            guard isPaired, st?.isReachable != true else { return false }
            return (st?.displayedState?.power == true)
                || (st?.snapshot?.state.power == true)
                || (st?.displayedState?.selfClean == true)
                || (st?.snapshot?.state.selfClean == true)
                || (cachedRuntimeState.lastKnownPower(for: unit) == true)
        }
    }

    /// `true` when at least one configured unit is both reachable on LAN and paired locally.
    public var hasReachablePairedUnit: Bool {
        units.contains {
            let st = unitStates[$0.id]
            return st?.isReachable == true && st?.snapshot?.isPaired == true
        }
    }

    public var pairedUnitsPoweredOnCount: Int {
        units.filter {
            let st = unitStates[$0.id]
            let isOnOrDrying = (st?.displayedState?.power == true)
                || (st?.snapshot?.state.power == true)
                || (st?.snapshot?.state.selfClean == true)
                || (st?.displayedState?.selfClean == true)
            return st?.isReachable == true && st?.snapshot?.isPaired == true && isOnOrDrying
        }.count
    }

    public func updateDockPolicy() {
        guard let app = NSApp else { return }
        applyApplicationIcon()
        let shouldShowInDock = alwaysShowInDock || isDashboardOpen || isSettingsWindowOpen || isDiagnosticsWindowOpen
        let targetPolicy: NSApplication.ActivationPolicy = shouldShowInDock ? .regular : .accessory
        if app.activationPolicy() != targetPolicy {
            app.setActivationPolicy(targetPolicy)
        }
    }

    /// Brings the app to foreground with `.regular` Dock policy (used on window `.onAppear`).
    public func activateAppForWindow() {
        if let app = NSApp {
            applyApplicationIcon()
            if app.activationPolicy() != .regular {
                app.setActivationPolicy(.regular)
            }
            app.activate(ignoringOtherApps: true)
        }
    }

    /// Opens the Settings window (`⌘,`) and optionally switches directly to a specific tab (such as `.about`).
    public func presentSettings(
        tab: SettingsTabID? = nil,
        using openWindow: OpenWindowAction,
        dismissingPopoverWindow: NSWindow? = nil,
        dismissMenuBarPopover: Bool = false
    ) {
        if let tab {
            requestedSettingsTab = tab
        }
        presentWindow(
            id: "settings",
            using: openWindow,
            dismissingPopoverWindow: dismissingPopoverWindow,
            dismissMenuBarPopover: dismissMenuBarPopover
        )
    }

    /// Activates the app, optionally dismisses the floating `MenuBarExtra(.window)` popover,
    /// brings `.regular` Dock policy up when needed, opens `id`, and promotes the target
    /// titled `NSWindow` to key foreground.
    public func presentWindow(
        id: String,
        using openWindow: OpenWindowAction,
        dismissingPopoverWindow: NSWindow? = nil,
        dismissMenuBarPopover: Bool = false
    ) {
        let shouldDismissPopover = dismissMenuBarPopover || dismissingPopoverWindow != nil
        if shouldDismissPopover {
            MenuBarPopoverDismissal.dismissPopover(capturedWindow: dismissingPopoverWindow)
        }

        if let app = NSApp {
            applyApplicationIcon()
            if app.activationPolicy() != .regular {
                app.setActivationPolicy(.regular)
            }
        }

        openWindow(id: id)

        DispatchQueue.main.async {
            if let app = NSApp {
                app.activate(ignoringOtherApps: true)
                if let target = Self.findTargetWindow(id: id, in: app.windows) {
                    if target.isMiniaturized {
                        target.deminiaturize(nil)
                    }
                    target.makeKeyAndOrderFront(nil)
                }
            }
            // Sweep once more after AppKit presents the desktop window so the
            // floating MenuBarExtra panel can never linger above it.
            if shouldDismissPopover {
                MenuBarPopoverDismissal.dismissPopover(capturedWindow: dismissingPopoverWindow)
            }
        }
    }

    private static func findTargetWindow(id: String, in windows: [NSWindow]) -> NSWindow? {
        let expectedTitle: String? = switch id {
        case "dashboard": L10n.appTitle
        case "settings": L10n.settingsTitle
        case "diagnostics": L10n.diagnosticsTitle
        default: nil
        }

        return windows.first { window in
            guard window.styleMask.contains(.titled) else { return false }
            if let identifier = window.identifier?.rawValue, identifier.contains(id) {
                return true
            }
            if let expectedTitle, window.title == expectedTitle {
                return true
            }
            return false
        }
    }

    public func applyApplicationIcon() {
        guard let app = NSApp else { return }
        if let icon = Bundle.main.image(forResource: "AppIcon") {
            app.applicationIconImage = icon
            return
        }
        if let url = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let icon = NSImage(contentsOf: url) {
            app.applicationIconImage = icon
        }
    }

    // MARK: - Config Persistence, Explicit Opening & Import (``)

    public func reloadConfigFromDisk() {
        guard holdsActiveServiceLease else { return }
        do {
            let reloaded = preservingExistingUnitIDs(in: try configStore.load())
            lastLoadedConfigModificationDate = (try? FileManager.default.attributesOfItem(atPath: configStore.fileURL.path)[.modificationDate]) as? Date
            applyLoadedConfiguration(reloaded)
            if units.isEmpty {
                pollingTask?.cancel()
                pollingTask = nil
                startNetworkDiscovery(origin: .onboarding)
            } else if autoStartPolling {
                restartPollingLoop()
            }
            logger.info(category: "app", message: "Reloaded config.json (\(units.count) units)")
        } catch {
            suppressConfigSaves = true
            configLoadError = error.localizedDescription
            logger.error(category: "app", message: "Config reload failed: \(error.localizedDescription)")
        }
    }

    /// Explicitly opens `config.json` in macOS TextEdit after validating non-symlink safety (``, ``).
    public func openConfigFile() {
        guard !requiresRiskDisclaimerAcceptance else { return }
        let url = configStore.fileURL
        do {
            guard url.pathExtension.lowercased() == "json" else {
                throw AppConfigError.unsafeConfigurationPath(url: url, reason: "Configuration path must end with .json")
            }
            try POSIXSafeFileIO.validateNoSymlinkAncestors(for: url)
            try POSIXSafeFileIO.validateRegularNonSymlinkFile(at: url, allowMissing: false)
        } catch {
            logger.warning(category: "app", message: "Refused unsafe or missing config.json open: \(error.localizedDescription)")
            revealConfigInFinder()
            return
        }
        let textEditURL = URL(fileURLWithPath: "/System/Applications/TextEdit.app")
        if FileManager.default.fileExists(atPath: textEditURL.path) {
            NSWorkspace.shared.open(
                [url],
                withApplicationAt: textEditURL,
                configuration: NSWorkspace.OpenConfiguration()
            ) { [weak self] _, error in
                if error != nil {
                    DispatchQueue.main.async {
                        self?.revealConfigInFinder()
                    }
                }
            }
        } else {
            revealConfigInFinder()
        }
    }

    public func revealConfigInFinder() {
        guard !requiresRiskDisclaimerAcceptance else { return }
        let url = configStore.fileURL
        if FileManager.default.fileExists(atPath: url.path) {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } else {
            NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: url.deletingLastPathComponent().path)
        }
    }

    /// Imports a user-selected JSON config file via validated `AppConfigStore.importConfig(from:)` (``, ``).
    public func importConfig(from sourceURL: URL) throws {
        guard holdsActiveServiceLease else {
            throw AppConfigError.unsafeConfigurationPath(url: configStore.fileURL, reason: "Another PolarBar instance holds app.lock")
        }
        guard !requiresRiskDisclaimerAcceptance else {
            throw AppConfigError.unsafeConfigurationPath(url: configStore.fileURL, reason: StandaloneCLIRunner.disclaimerNotAcceptedMessage)
        }
        var imported = try configStore.importConfig(from: sourceURL)
        imported.homeKitEnabled = self.homeKitEnabled
        imported.riskDisclaimerAccepted = self.riskDisclaimerAccepted
        applyLoadedConfiguration(imported)
        persistAppConfigIfAllowed()
        pendingHostChanges.removeAll()
        if units.isEmpty {
            pollingTask?.cancel()
            pollingTask = nil
        } else if autoStartPolling {
            restartPollingLoop()
        }
        logger.info(category: "app", message: "Imported config from \(sourceURL.lastPathComponent) (\(units.count) units)")
    }

    /// Restores the pre-import `config.json.bak` snapshot and refreshes all active unit clients.
    public func undoLastConfigImport() throws {
        guard holdsActiveServiceLease else {
            throw AppConfigError.unsafeConfigurationPath(url: configStore.fileURL, reason: "Another PolarBar instance holds app.lock")
        }
        guard !requiresRiskDisclaimerAcceptance else {
            throw AppConfigError.unsafeConfigurationPath(url: configStore.fileURL, reason: StandaloneCLIRunner.disclaimerNotAcceptedMessage)
        }
        var restored = try configStore.restoreImportBackup()
        restored.riskDisclaimerAccepted = self.riskDisclaimerAccepted
        applyLoadedConfiguration(restored)
        persistAppConfigIfAllowed()
        pendingHostChanges.removeAll()
        if units.isEmpty {
            pollingTask?.cancel()
            pollingTask = nil
        } else if autoStartPolling {
            restartPollingLoop()
        }
        logger.info(category: "app", message: "Reverted last config.json import (\(units.count) units)")
    }

    private func haltAllActiveHardwareOperationsForDisclaimerGate() {
        emergencyOffGeneration &+= 1
        pollingTask?.cancel()
        pollingTask = nil
        stopNetworkDiscovery()
        for gKey in Array(activeGroupTransitions) {
            preemptGroupTransitionIfNeeded(forGroupKey: gKey)
        }
        for gKey in Array(groupTransitionTasks.keys) {
            preemptGroupTransitionIfNeeded(forGroupKey: gKey)
        }
        for gKey in Array(groupDwellTasks.keys) {
            preemptGroupTransitionIfNeeded(forGroupKey: gKey)
        }
        for task in debounceTasks.values { task.cancel() }
        debounceTasks.removeAll()
        for task in activeFlushTasks.values { task.cancel() }
        activeFlushTasks.removeAll()
        for task in inPlacePhase1OffTasks.values { task.cancel() }
        inPlacePhase1OffTasks.removeAll()
        inPlaceReversingToCycle.removeAll()
        discardAllPendingWaiters(error: .unitUnreachable)
        for id in unitStates.keys {
            unitStates[id]?.isLoading = false
            unitStates[id]?.isSyncing = false
            unitStates[id]?.isReachable = false
            unitStates[id]?.snapshot = nil
            unitStates[id]?.displayedState = nil
        }
    }

    private func applyLoadedConfiguration(_ config: AppConfig) {
        let wasBlockedByDisclaimer = requiresRiskDisclaimerAcceptance
        suppressConfigSaves = true
        suppressPollingRestart = true
        suppressHomeKitLifecycle = true
        configLoadError = nil
        language = config.language
        L10n.currentLanguage = config.language
        menuBarStyle = config.menuBarStyle
        temperatureUnit = config.temperatureUnit
        DisplayFormatters.currentTemperatureUnit = config.temperatureUnit
        riskDisclaimerAccepted = config.riskDisclaimerAccepted
        pollingInterval = config.pollingIntervalSeconds
        alwaysShowInDock = config.alwaysShowInDock
        verboseWireLogging = config.verboseWireLogging
        homeKitEnabled = config.homeKitEnabled
        homeKitPort = config.homeKitPort
        preventSleepWhenHomeKitActive = config.preventSleepWhenHomeKitActive
        homeKitExposeOutdoorSensors = config.homeKitExposeOutdoorSensors
        logger.verboseWireLogging = config.verboseWireLogging
        units = config.units
        for u in config.units where !u.airconId.isEmpty {
            logger.registerSensitiveLiteral(u.airconId)
        }
        suppressHomeKitLifecycle = false
        suppressPollingRestart = false
        suppressConfigSaves = false

        rebuildClientsAndStates(for: config.units)
        if requiresRiskDisclaimerAcceptance {
            haltAllActiveHardwareOperationsForDisclaimerGate()
        } else if wasBlockedByDisclaimer && autoStartPolling && !config.units.isEmpty && isHardwareAccessPermitted {
            restartPollingLoop()
        }
        if enableLocalServices {
            updateHomeKitLifecycle()
        }
    }

    private func persistAppConfigIfAllowed() {
        guard !suppressConfigSaves, holdsActiveServiceLease else { return }
        let snapshot = AppConfig(
            schemaVersion: 2,
            language: language,
            menuBarStyle: menuBarStyle,
            pollingIntervalSeconds: pollingInterval,
            alwaysShowInDock: alwaysShowInDock,
            verboseWireLogging: verboseWireLogging,
            homeKitEnabled: homeKitEnabled,
            homeKitPort: homeKitPort,
            preventSleepWhenHomeKitActive: preventSleepWhenHomeKitActive,
            homeKitExposeOutdoorSensors: homeKitExposeOutdoorSensors,
            temperatureUnit: temperatureUnit,
            riskDisclaimerAccepted: riskDisclaimerAccepted,
            units: units
        )
        do {
            try configStore.save(snapshot)
            lastLoadedConfigModificationDate = (try? FileManager.default.attributesOfItem(atPath: configStore.fileURL.path)[.modificationDate]) as? Date
        } catch {
            logger.error(category: "app", message: "Failed saving config.json: \(error.localizedDescription)")
        }
    }

    private func preservingExistingUnitIDs(in config: AppConfig) -> AppConfig {
        let existingByID = Dictionary(uniqueKeysWithValues: units.map { ($0.id, $0) })
        var claimedIDs = Set<UUID>()
        for u in config.units where existingByID[u.id] != nil {
            claimedIDs.insert(u.id)
        }
        let unmatchedExisting = units.filter { !claimedIDs.contains($0.id) }

        var preservedUnits: [ACUnitConfig] = []
        preservedUnits.reserveCapacity(config.units.count)
        for var u in config.units {
            if existingByID[u.id] == nil {
                let match: ACUnitConfig? = {
                    let normAircon = u.airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if !normAircon.isEmpty,
                       let byAircon = unmatchedExisting.first(where: {
                           !claimedIDs.contains($0.id)
                               && $0.airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == normAircon
                       }) {
                        return byAircon
                    }
                    let lowerHost = u.host.lowercased()
                    return unmatchedExisting.first(where: {
                        !claimedIDs.contains($0.id)
                            && $0.host.lowercased() == lowerHost
                            && $0.port == u.port
                    })
                }()
                if let match {
                    claimedIDs.insert(match.id)
                    u = ACUnitConfig(
                        id: match.id,
                        name: u.name,
                        host: u.host,
                        port: u.port,
                        scheme: u.scheme,
                        airconId: u.airconId,
                        timezone: u.timezone,
                        outdoorGroupID: u.outdoorGroupID,
                        connectorID: u.connectorID
                    )
                }
            }
            preservedUnits.append(u)
        }
        var updatedConfig = config
        updatedConfig.units = preservedUnits
        return updatedConfig
    }

    @discardableResult
    private func reloadConfigIfModifiedExternally() -> Bool {
        guard let mtime = (try? FileManager.default.attributesOfItem(atPath: configStore.fileURL.path)[.modificationDate]) as? Date else {
            return false
        }
        if let lastMtime = lastLoadedConfigModificationDate, mtime <= lastMtime {
            return false
        }
        if let reloadedRaw = try? configStore.loadExisting() {
            let reloaded = preservingExistingUnitIDs(in: reloadedRaw)
            lastLoadedConfigModificationDate = mtime
            applyLoadedConfiguration(reloaded)
            return true
        }
        return false
    }

    private func rebuildClientsAndStates(for newUnits: [ACUnitConfig]) {
        let validIDs = Set(newUnits.map(\.id))
        for existingID in clients.keys where !validIDs.contains(existingID) {
            if let removedConfig = unitStates[existingID]?.config {
                // Preempt any in-flight condenser transition referencing a removed unit (``).
                preemptGroupTransitionIfNeeded(forGroupKey: groupKey(for: removedConfig))
            }
            pendingClientConfigSyncTasks[existingID]?.cancel()
            pendingClientConfigSyncTasks.removeValue(forKey: existingID)
            pendingClientConfigSyncTokens.removeValue(forKey: existingID)
            debounceTasks[existingID]?.cancel()
            debounceTasks.removeValue(forKey: existingID)
            activeFlushTasks[existingID]?.cancel()
            activeFlushTasks.removeValue(forKey: existingID)
            discardQueuedMutations(for: existingID, keepingEmergencyOff: false, error: .externalOverrideDetected)
            clients.removeValue(forKey: existingID)
            unitStates.removeValue(forKey: existingID)
            pendingHostChanges.removeValue(forKey: existingID)
        }

        for unit in newUnits {
            let previousConfig = unitStates[unit.id]?.config
            if unitStates[unit.id] == nil {
                unitStates[unit.id] = UnitViewState(config: unit)
            } else {
                unitStates[unit.id]?.config = unit
            }

            let isInitiallyPaired = !unit.airconId.isEmpty && pairedAirconIds.contains(unit.airconId.lowercased())
            if let existingClient = clients[unit.id] {
                let endpointChanged = previousConfig.map {
                    $0.host.caseInsensitiveCompare(unit.host) != .orderedSame
                        || $0.port != unit.port
                        || $0.scheme.caseInsensitiveCompare(unit.scheme) != .orderedSame
                } ?? false
                let groupChanged = previousConfig.map {
                    $0.normalizedOutdoorGroupID != unit.normalizedOutdoorGroupID
                } ?? false

                if endpointChanged || groupChanged, let previousConfig {
                    preemptGroupTransitionIfNeeded(forGroupKey: groupKey(for: previousConfig))
                    preemptGroupTransitionIfNeeded(forGroupKey: groupKey(for: unit))
                }

                if endpointChanged {
                    pendingClientConfigSyncTasks[unit.id]?.cancel()
                    pendingClientConfigSyncTasks.removeValue(forKey: unit.id)
                    pendingClientConfigSyncTokens.removeValue(forKey: unit.id)
                    debounceTasks[unit.id]?.cancel()
                    debounceTasks.removeValue(forKey: unit.id)
                    activeFlushTasks[unit.id]?.cancel()
                    activeFlushTasks.removeValue(forKey: unit.id)
                    discardQueuedMutations(for: unit.id, keepingEmergencyOff: false, error: .externalOverrideDetected)
                    clients[unit.id] = makeClient(for: unit, initiallyPaired: isInitiallyPaired)
                    unitStates[unit.id] = UnitViewState(config: unit)
                } else {
                    let unitID = unit.id
                    let token = (pendingClientConfigSyncTokens[unitID] ?? 0) &+ 1
                    pendingClientConfigSyncTokens[unitID] = token
                    pendingClientConfigSyncTasks[unitID]?.cancel()
                    pendingClientConfigSyncTasks[unitID] = Task { @MainActor [weak self] in
                        await existingClient.updateConfig(unit)
                        guard let self else { return }
                        if self.pendingClientConfigSyncTokens[unitID] == token {
                            self.pendingClientConfigSyncTasks.removeValue(forKey: unitID)
                        }
                    }
                }
            } else {
                clients[unit.id] = makeClient(for: unit, initiallyPaired: isInitiallyPaired)
            }
        }
        syncHomeKitBridgeSnapshot()
    }

    private func makeClient(for unit: ACUnitConfig, initiallyPaired: Bool) -> any ACUnitSessionProtocol {
        let store = identityStore
        let runtimeStore = self.runtimeStore
        let nowProvider = self.nowProvider
        let initialOwnLock = cachedRuntimeState.ownLockUntil(for: unit, now: nowProvider())
        let connector = ACConnectorRegistry.shared.connector(for: unit.connectorID)
        return connector.makeSession(
            config: unit,
            operatorId: operatorId,
            deviceId: deviceId,
            initiallyPaired: initiallyPaired,
            initialOwnLockUntil: initialOwnLock,
            transport: transportFactory(unit),
            pinStore: store,
            knownPairedAirconIDsProvider: { [weak store] in
                store?.pairedAirconIds() ?? []
            },
            minInterval: minRequestInterval,
            nowProvider: nowProvider,
            onOwnLockUpdated: { expires, airconId, host, port in
                let key = SharedHVACRuntimeState.leaseKey(airconId: airconId, host: host, port: port)
                _ = try? runtimeStore.update(now: nowProvider()) { state in
                    state.ownLockUntilByKey[key] = expires
                }
            },
            logger: logger
        )
    }

    private func isCurrentClient(_ client: any ACUnitSessionProtocol, for unitID: UUID) -> Bool {
        guard let current = clients[unitID] else { return false }
        return (current as AnyObject) === (client as AnyObject) && units.contains(where: { $0.id == unitID })
    }

    private func awaitPendingClientConfigSync() async {
        let tasks = Array(pendingClientConfigSyncTasks.values)
        for task in tasks {
            await task.value
        }
    }

    // MARK: - Polling & Refresh

    public func restartPollingLoop() {
        pollingTask?.cancel()
        pollingTask = nil
        guard isHardwareAccessPermitted else { return }
        let interval = pollingInterval
        pollingTask = Task { [weak self] in
            guard let self else { return }
            await self.awaitPendingClientConfigSync()
            guard !Task.isCancelled else { return }
            await self.refreshAll()
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(interval))
                guard !Task.isCancelled else { break }
                await self.refreshAll()
            }
        }
    }

    public func refreshAll() async {
        guard isHardwareAccessPermitted else { return }
        await awaitPendingClientConfigSync()
        let currentIDs = units.map(\.id)
        await withTaskGroup(of: Void.self) { group in
            for id in currentIDs {
                group.addTask { [weak self] in
                    await self?.refresh(unitID: id)
                }
            }
        }
        lastGlobalRefresh = nowProvider()
        updateGroupCompressorHistory()
        checkBackgroundDHCPHeal()
    }

    public func refresh(unitID: UUID) async {
        guard isHardwareAccessPermitted else { return }
        if let syncTask = pendingClientConfigSyncTasks[unitID] {
            await syncTask.value
        }
        guard let client = clients[unitID] else { return }
        unitStates[unitID]?.isLoading = true
        defer {
            if isCurrentClient(client, for: unitID) {
                unitStates[unitID]?.isLoading = false
            }
        }

        do {
            let oldSnapshot = unitStates[unitID]?.snapshot
            let snapshot = try await client.fetchStatus()
            // Post-await identity fence (``): discard stale response if unit was removed or edited mid-flight.
            guard isCurrentClient(client, for: unitID) else { return }
            let updatedConfig = await client.currentConfig()
            guard isCurrentClient(client, for: unitID) else { return }
            syncConfigIfNeeded(updatedConfig)
            syncPairedState(airconId: snapshot.airconId, isPaired: snapshot.isPaired)

            var viewState = unitStates[unitID] ?? UnitViewState(config: updatedConfig)
            viewState.config = updatedConfig
            viewState.snapshot = snapshot
            viewState.isReachable = true
            viewState.lastError = nil
            viewState.reachabilityIssue = nil
            viewState.lastUpdated = snapshot.fetchedAt
            viewState.consecutiveFailures = 0

            let hasPending = hasPendingWrites(for: unitID)
            if !hasPending {
                viewState.displayedState = snapshot.state
                viewState.statusBanner = nil
            }
            unitStates[unitID] = viewState
            // Keep group compressor active/stopped tracking & CycleReleaseRecord accurate (``, ``, ``).
            persistConfirmedUnitRuntimeState(snapshot.state, for: updatedConfig, airconId: snapshot.airconId)
            updateGroupCompressorHistory()
            updateGroupCycleReleaseHistory(confirmedGroupKey: groupKey(for: updatedConfig), confirmedState: snapshot.state)
            syncHomeKitBridgeSnapshot()

            logIROverrideDiffIfNeeded(old: oldSnapshot, new: snapshot, unit: updatedConfig)
        } catch {
            guard isCurrentClient(client, for: unitID) else { return }
            if var viewState = unitStates[unitID] {
                viewState.isReachable = false
                viewState.lastError = error.localizedDescription
                viewState.reachabilityIssue = Self.mapReachabilityIssue(error)
                viewState.consecutiveFailures += 1
                viewState.statusBanner = nil
                unitStates[unitID] = viewState
                syncHomeKitBridgeSnapshot()
                logger.error(
                    category: "app",
                    unitHost: viewState.config.host,
                    message: "Refresh failed for \(viewState.config.name): \(error.localizedDescription)"
                )
            }
        }
    }

    private static func mapReachabilityIssue(_ error: Error) -> UnitReachabilityIssue {
        if let transportError = error as? UnitHTTPTransportError {
            switch transportError {
            case .tlsCertificateMismatch(let expectedPrefix, let actualPrefix):
                return .tlsCertificateMismatch(expectedPrefix: expectedPrefix, actualPrefix: actualPrefix)
            case .connectTimeout:
                return .connectTimeout
            case .readTimeout:
                return .readTimeout
            case .connectionRefused:
                return .connectionRefused
            case .tlsError(let details):
                return .tlsError(details)
            case .malformedResponse:
                return .malformedResponse
            default:
                return .other(transportError.localizedDescription)
            }
        }
        if let clientError = error as? UnitClientError,
           case .airconIdMismatch(let expected, let actual) = clientError {
            return .airconIdMismatch(expected: expected, actual: actual)
        }
        return .other(error.localizedDescription)
    }

    // MARK: - Multi-Split Compatibility, Operating Substates & Presentation (``, ``)

    /// Unified compressor/substate key covering BOTH shared Multi-Split groups and standalone units (``, ``).
    private func groupKey(for unit: ACUnitConfig) -> String {
        SharedHVACRuntimeState.canonicalRuntimeGroupKey(for: unit)
    }

    /// Evaluates the operational substate for `unitID` (both shared groups and standalone units honor 180 s protection).
    public func operatingSubstate(for unitID: UUID, now: Date? = nil) -> OperatingSubstate {
        guard let unit = units.first(where: { $0.id == unitID }),
              let state = unitStates[unitID]?.displayedState else {
            return .off
        }
        let key = groupKey(for: unit)
        let lastStop = lastCompressorStopAtByGroup[key]
        return OperatingSubstate.evaluate(state: state, lastGroupCompressorStopAt: lastStop, now: now ?? nowProvider())
    }

    /// Returns remaining external lock seconds for `snapshot`, ignoring this Mac's own write lease
    /// (`lockedForSeconds == 0`) so own 60 s leases never self-block Multi-Split transitions (``).
    private func liveExternalLockSeconds(for snapshot: UnitSnapshot, at nowUnix: Int) -> Int {
        guard snapshot.lockedForSeconds > 0 else { return 0 }
        guard snapshot.expires > 0 else { return snapshot.lockedForSeconds }
        let remaining64 = Int64(snapshot.expires).subtractingReportingOverflow(Int64(nowUnix)).partialValue
        return max(0, Int(clamping: remaining64))
    }

    /// Returns a localized safety block message if `unitID` currently reports an active `E*` hardware fault (``).
    private func hardwareFaultBlockReason(for unitID: UUID) -> String? {
        guard let st = unitStates[unitID],
              let fault = st.snapshot?.state.activeHardwareFaultCode ?? st.displayedState?.activeHardwareFaultCode else {
            return nil
        }
        return L10n.format("safety.hardware_fault_blocked", fault)
    }

    /// Preempts any in-flight two-phase group transition or reversal dwell on `gKey` so
    /// emergency `OFF` never waits and Phase 2 / delayed `ON` can never wake up (``, ``, ``).
    private func preemptGroupTransitionIfNeeded(forGroupKey gKey: String) {
        groupDwellGenerations[gKey] = (groupDwellGenerations[gKey] ?? 0) &+ 1
        if let tasks = groupDwellTasks.removeValue(forKey: gKey) {
            for task in tasks.values {
                task.cancel()
            }
        }
        guard activeGroupTransitions.contains(gKey) || groupTransitionTasks[gKey] != nil else { return }
        groupTransitionGenerations[gKey] = (groupTransitionGenerations[gKey] ?? 0) &+ 1
        groupTransitionTasks[gKey]?.cancel()
        groupTransitionTasks.removeValue(forKey: gKey)
        activeGroupTransitions.remove(gKey)
    }

    /// Collects ALL siblings in the same Multi-Split `outdoorGroupID` (`!= "standalone"`)
    /// whose confirmed OR optimistic state is powered ON — **including unpaired units** and
    /// transiently unreachable siblings seen ON within the last `120 s` (``, ``).
    private func activeSiblings(for unitID: UUID) -> [(unit: ACUnitConfig, mode: ACMode)] {
        guard let unit = units.first(where: { $0.id == unitID }),
              !unit.isStandaloneGroup else {
            return []
        }

        let targetGroup = unit.normalizedOutdoorGroupID
        let now = nowProvider()
        var active: [(unit: ACUnitConfig, mode: ACMode)] = []
        for sibling in units where sibling.id != unitID && sibling.normalizedOutdoorGroupID == targetGroup {
            guard let st = unitStates[sibling.id] else { continue }
            let isRecentlySeen = st.isReachable || (st.lastUpdated.map { now.timeIntervalSince($0) <= 120.0 } ?? false)
            guard isRecentlySeen else { continue }

            var seenModes = Set<ACMode>()
            if let confirmed = st.snapshot?.state, confirmed.power {
                seenModes.insert(confirmed.mode)
                active.append((sibling, confirmed.mode))
            }
            if let optimistic = st.displayedState, optimistic.power, seenModes.insert(optimistic.mode).inserted {
                active.append((sibling, optimistic.mode))
            }
        }
        return active
    }

    /// Returns names of siblings in a shared group that are unpolled or long-unreachable (>120 s) while last seen ON.
    private func staleOrUnpolledSiblingNames(forGroupMembers members: [ACUnitConfig]) -> [String] {
        let now = nowProvider()
        return members.compactMap { member in
            guard let st = unitStates[member.id] else { return member.name }
            if st.snapshot == nil && st.displayedState == nil {
                return member.name
            }
            let wasActive = (st.displayedState?.power == true) || (st.snapshot?.state.power == true)
            if !st.isReachable && wasActive {
                if let lastUpdated = st.lastUpdated, now.timeIntervalSince(lastUpdated) <= 120.0 {
                    return nil
                }
                return member.name
            }
            return nil
        }
    }

    /// Returns a lock reason if switching `unitID` to `candidate` would conflict
    /// with any active or stale/unpolled sibling sharing the same condenser.
    public func modeConflictReason(for unitID: UUID, candidate: ACMode, language: AppLanguage? = nil) -> String? {
        for (sibling, siblingMode) in activeSiblings(for: unitID) {
            if candidate == .auto || siblingMode == .auto || !candidate.isCompatible(withActiveSiblingModes: [siblingMode]) {
                return L10n.format("conflict.locked_by_sibling", language: language, sibling.name, siblingMode.localizedName(language: language))
            }
        }
        guard let unit = units.first(where: { $0.id == unitID }),
              !unit.isStandaloneGroup else {
            return nil
        }
        let targetGroup = unit.normalizedOutdoorGroupID
        let now = nowProvider()
        for sibling in units where sibling.id != unitID && sibling.normalizedOutdoorGroupID == targetGroup {
            guard let st = unitStates[sibling.id] else {
                return L10n.format("conflict.stale_sibling_lock", language: language, sibling.name)
            }
            if st.snapshot == nil && st.displayedState == nil {
                return L10n.format("conflict.stale_sibling_lock", language: language, sibling.name)
            }
            let wasActive = (st.displayedState?.power == true) || (st.snapshot?.state.power == true)
            if !st.isReachable && wasActive {
                let elapsed = st.lastUpdated.map { now.timeIntervalSince($0) } ?? .infinity
                if elapsed > 120.0 {
                    let modes = [st.displayedState, st.snapshot?.state]
                        .compactMap { $0 }
                        .filter(\.power)
                        .map(\.mode)
                    if candidate == .auto || modes.contains(.auto) || !candidate.isCompatible(withActiveSiblingModes: modes) {
                        return L10n.format("conflict.stale_sibling_lock", language: language, sibling.name)
                    }
                }
            }
        }
        return nil
    }

    /// Computes conflict tooltips for all 5 modes of `unitID`.
    public func allModeConflictReasons(for unitID: UUID) -> [ACMode: String] {
        var map: [ACMode: String] = [:]
        for mode in ACMode.allCases {
            if let reason = modeConflictReason(for: unitID, candidate: mode) {
                map[mode] = reason
            }
        }
        return map
    }

    /// Builds the deterministic `UnitCardPresentation` for a unit card.
    public func cardPresentation(for unitID: UUID) -> UnitCardPresentation {
        let fallbackUnit = units.first(where: { $0.id == unitID }) ?? ACUnitConfig(name: "?", host: "")
        let viewState = unitStates[unitID] ?? UnitViewState(config: fallbackUnit)
        return UnitCardPresentation(
            unitState: viewState,
            operatingSubstate: operatingSubstate(for: unitID),
            modeConflictReasons: allModeConflictReasons(for: unitID),
            locale: effectiveLocale,
            language: language,
            temperatureUnit: temperatureUnit
        )
    }

    /// Toggles unit Power immediately, aligning mode on `Aus -> Ein` ONLY if incompatible
    /// with an active Multi-Split sibling (``), blocking power-ON on active `E*` hardware
    /// faults (``), and guaranteeing unconditional emergency `OFF` preemption (``).
    public func setPower(_ newPower: Bool, for unitID: UUID) {
        guard isHardwareAccessPermitted,
              let unit = units.first(where: { $0.id == unitID }),
              let viewState = unitStates[unitID] else {
            return
        }
        let gKey = groupKey(for: unit)
        if !newPower && !viewState.isReachable {
            if (viewState.snapshot?.isPaired == true) || isAirconIdLocallyPaired(unit.airconId) {
                preemptGroupTransitionIfNeeded(forGroupKey: gKey)
                Task { @MainActor [weak self] in
                    _ = await self?.attemptLiveOfflineEmergencyOff(for: unit)
                }
            }
            return
        }
        guard viewState.isReachable,
              viewState.snapshot?.isPaired == true,
              let current = viewState.displayedState else {
            return
        }

        if !newPower {
            // Emergency OFF (``, ``, `§6.1 #6`): NEVER blocked by group transitions, conflicts, or E* faults.
            preemptGroupTransitionIfNeeded(forGroupKey: gKey)
            mutateUnit(unitID, immediate: true) {
                let wasDrying = !$0.power && $0.selfClean
                $0.power = false
                if wasDrying {
                    $0.selfClean = false
                }
            }
            return
        }

        if let faultMsg = hardwareFaultBlockReason(for: unitID) {
            setNotice(faultMsg, for: unitID)
            return
        }

        guard !activeGroupTransitions.contains(gKey) else {
            setNotice(L10n.string("conflict.group_transition_active"), for: unitID)
            return
        }

        if !current.power && !unit.isStandaloneGroup {
            if let initialConflict = modeConflictReason(for: unitID, candidate: current.mode) {
                // Search sibling modes first, then standard explicit modes, never auto-aligning into `.auto` (``, ``).
                let candidateOrder = activeSiblings(for: unitID).map(\.mode).filter { $0 != .auto } + [.heat, .cool, .dry, .fan]
                var seenCandidates = Set<ACMode>()
                let orderedCandidates = candidateOrder.filter { seenCandidates.insert($0).inserted }

                if let alignedMode = orderedCandidates.first(where: { modeConflictReason(for: unitID, candidate: $0) == nil }) {
                    let targetGroup = unit.normalizedOutdoorGroupID
                    let now = nowProvider()
                    let alignedSiblingName = activeSiblings(for: unitID).first(where: { $0.mode == alignedMode })?.unit.name
                        ?? units.first(where: { sibling in
                            guard sibling.id != unitID,
                                  sibling.normalizedOutdoorGroupID == targetGroup,
                                  let st = unitStates[sibling.id] else {
                                return false
                            }
                            let wasActive = (st.displayedState?.power == true) || (st.snapshot?.state.power == true)
                            guard !st.isReachable && wasActive else { return false }
                            let elapsed = st.lastUpdated.map { now.timeIntervalSince($0) } ?? .infinity
                            return elapsed > 120.0
                        })?.name

                    if let alignedSiblingName {
                        setNotice(L10n.format("conflict.auto_aligned", alignedSiblingName, alignedMode.localizedName), for: unitID)
                    }
                    mutateUnit(unitID, immediate: true) {
                        $0.power = true
                        $0.mode = alignedMode
                    }
                    return
                }

                // Dual-state or unpolled sibling paradox: no single mode satisfies all constraints.
                setNotice(initialConflict, for: unitID)
                return
            }
        }

        mutateUnit(unitID, immediate: true) {
            $0.power = true
        }
    }

    /// Handles a mode pill click—if the unit is OFF, directly powers it ON in `mode` (`immediate: true`).
    public func selectMode(_ mode: ACMode, for unitID: UUID) {
        if let faultMsg = hardwareFaultBlockReason(for: unitID) {
            setNotice(faultMsg, for: unitID)
            return
        }
        if shouldEnforceCycleConflict(for: unitID, targetMode: mode),
           let conflict = modeConflictReason(for: unitID, candidate: mode) {
            setNotice(conflict, for: unitID)
            return
        }
        guard let current = unitStates[unitID]?.displayedState else {
            return
        }

        if !current.power {
            mutateUnit(unitID, immediate: true) {
                $0.power = true
                $0.mode = mode
            }
        } else {
            let isCrossCycle = (unitStates[unitID]?.snapshot?.state.power == true)
                && (mode.cycleGroup != current.mode.cycleGroup)
            mutateUnit(unitID, immediate: isCrossCycle) {
                $0.mode = mode
            }
        }
    }

    /// Safely switches all currently powered-ON units in `groupID` sequentially to `targetMode`
    /// using Two-Phase Power-OFF -> Target-Mode switching on cross-cycle changes (``, ``, `§11.1 #5`).
    public func switchActiveGroupMode(groupID: String, to targetMode: ACMode) async {
        guard isHardwareAccessPermitted else { return }
        let normalizedTarget = groupID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let groupMembers = units.filter { !$0.isStandaloneGroup && $0.normalizedOutdoorGroupID == normalizedTarget }
        guard !groupMembers.isEmpty else { return }

        if groupMembers.count >= 2 && targetMode == .auto {
            return
        }

        guard !activeGroupTransitions.contains(normalizedTarget) else {
            for u in groupMembers where unitStates[u.id]?.isReachable == true {
                setNotice(L10n.string("conflict.group_transition_active"), for: u.id)
            }
            return
        }

        // Ensure no unpolled or long-unreachable powered sibling lurks on the shared condenser.
        let staleNames = staleOrUnpolledSiblingNames(forGroupMembers: groupMembers)
        if !staleNames.isEmpty {
            let msg = L10n.format("conflict.stale_sibling", staleNames.joined(separator: ", "))
            for u in groupMembers where unitStates[u.id]?.isReachable == true {
                setNotice(msg, for: u.id)
            }
            return
        }

        let activeUnits = groupMembers.filter { unit in
            let st = unitStates[unit.id]
            return (st?.displayedState?.power == true) || (st?.snapshot?.state.power == true)
        }
        guard !activeUnits.isEmpty else { return }

        if let faulted = activeUnits.first(where: { hardwareFaultBlockReason(for: $0.id) != nil }),
           let faultMsg = hardwareFaultBlockReason(for: faulted.id) {
            for u in groupMembers where unitStates[u.id]?.isReachable == true {
                setNotice(faultMsg, for: u.id)
            }
            return
        }

        // Require all powered siblings to be reachable, paired, and free of external locks (``).
        let nowUnix = Int(nowProvider().timeIntervalSince1970)
        if let blocker = activeUnits.first(where: { unit in
            guard let st = unitStates[unit.id],
                  st.isReachable,
                  st.snapshot?.isPaired == true,
                  let snap = st.snapshot else {
                return true
            }
            return liveExternalLockSeconds(for: snap, at: nowUnix) > 0
        }) {
            let msg = L10n.format("conflict.group_blocked_unit", blocker.name)
            for u in groupMembers where unitStates[u.id]?.isReachable == true {
                setNotice(msg, for: u.id)
            }
            return
        }

        await executeSafeGroupTransition(
            transitionKey: normalizedTarget,
            groupMembers: groupMembers,
            targetUnits: activeUnits,
            targetMode: targetMode
        )
    }

    /// Groups sharing an outdoor unit with at least two powered-ON paired units ready for group switching.
    public func switchableActiveGroupIDs() -> [String] {
        let nowUnix = Int(nowProvider().timeIntervalSince1970)
        let grouped = Dictionary(grouping: units.filter { !$0.isStandaloneGroup }, by: \.normalizedOutdoorGroupID)
        return grouped.keys.sorted().filter { groupID in
            guard !activeGroupTransitions.contains(groupID),
                  let members = grouped[groupID] else { return false }
            guard staleOrUnpolledSiblingNames(forGroupMembers: members).isEmpty else { return false }
            let active = members.filter {
                let st = unitStates[$0.id]
                return (st?.displayedState?.power == true) || (st?.snapshot?.state.power == true)
            }
            guard active.count >= 2 else { return false }
            return active.allSatisfy { unit in
                guard let st = unitStates[unit.id],
                      st.isReachable,
                      let snap = st.snapshot,
                      snap.isPaired,
                      hardwareFaultBlockReason(for: unit.id) == nil else {
                    return false
                }
                return liveExternalLockSeconds(for: snap, at: nowUnix) == 0
            }
        }
    }

    /// Returns the unified active mode if all powered units in `groupID` run the same mode.
    public func activeGroupMode(for groupID: String) -> ACMode? {
        let normalized = groupID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let activeModes = units
            .filter { !$0.isStandaloneGroup && $0.normalizedOutdoorGroupID == normalized }
            .compactMap { unitStates[$0.id]?.displayedState }
            .filter(\.power)
            .map(\.mode)
        guard let first = activeModes.first, activeModes.count >= 2, activeModes.allSatisfy({ $0 == first }) else {
            return nil
        }
        return first
    }

    // MARK: - Two-Stage Optimistic Debounce & Serial Drain Loop (``, ``)

    /// Queues an optimistic state mutation on `id` after enforcing Multi-Split cycle safety,
    /// active hardware fault guards (``), and unconditional emergency `OFF` priority (``).
    /// Returns `false` only when `id` is already confirmed running (`snapshot?.state.power == true`)
    /// in the exact same condenser `CycleGroup` as `targetMode` (``), so comfort edits
    /// (`presetTemp`, `airFlow`, louvers, `.cool <-> .dry <-> .fan`) are never deadlocked by
    /// unpolled or IR-desynced siblings while `OFF -> ON` and cross-cycle switches stay locked.
    private func shouldEnforceCycleConflict(for id: UUID, targetMode: ACMode) -> Bool {
        guard let confirmed = unitStates[id]?.snapshot?.state,
              confirmed.power,
              confirmed.mode.cycleGroup == targetMode.cycleGroup else {
            return true
        }
        return false
    }

    public func mutateUnit(
        _ id: UUID,
        immediate: Bool = false,
        _ mutate: @escaping @Sendable (inout ACState) -> Void
    ) {
        _ = enqueueMutationItem(id, immediate: immediate, mutate)
    }

    @discardableResult
    private func enqueueMutationItem(
        _ id: UUID,
        itemID: UUID = UUID(),
        immediate: Bool,
        waiter: CheckedContinuation<Result<ConservativeUnitStatus, ConservativeWriteError>, Never>? = nil,
        _ mutate: @escaping @Sendable (inout ACState) -> Void
    ) -> Bool {
        guard isHardwareAccessPermitted else {
            waiter?.resume(returning: .failure(.unitUnreachable))
            return false
        }
        guard let unit = units.first(where: { $0.id == id }),
              var viewState = unitStates[id],
              viewState.isReachable,
              viewState.snapshot?.isPaired == true,
              var optimistic = viewState.displayedState else {
            if let waiter {
                waiter.resume(returning: .failure(.unitUnreachable))
            }
            return false
        }

        let wasConfirmedOff = (viewState.snapshot?.state.power != true)
        let wasDisplayedOn = (viewState.displayedState?.power == true)
        let unitCaps = ACConnectorRegistry.shared.capabilities(for: unit, state: optimistic)
        optimistic.applyingUserMutation(mutate, capabilities: unitCaps)
        let gKey = groupKey(for: unit)
        let isEmergencyOff = !optimistic.power
        let isPowerOffTransition = wasDisplayedOn && !optimistic.power

        if !isEmergencyOff,
           (Task.isCancelled || cancelledMutationItemIDs.remove(itemID) != nil) {
            if let confirmed = viewState.snapshot?.state {
                unitStates[id]?.displayedState = confirmed
            }
            waiter?.resume(returning: .failure(.externalOverrideDetected))
            return false
        }

        if isEmergencyOff {
            // Emergency OFF (``, ``): preempt any active group transition or dwell immediately.
            inPlaceReversingToCycle.removeValue(forKey: id)
            preemptGroupTransitionIfNeeded(forGroupKey: gKey)
        } else {
            if let confirmed = viewState.snapshot?.state,
               confirmed.power,
               optimistic.power,
               optimistic.mode.cycleGroup != confirmed.mode.cycleGroup {
                inPlaceReversingToCycle[id] = optimistic.mode.cycleGroup
            }
            if let faultMsg = hardwareFaultBlockReason(for: id) {
                setNotice(faultMsg, for: id)
                if let waiter {
                    let faultCode = viewState.snapshot?.state.activeHardwareFaultCode ?? viewState.displayedState?.activeHardwareFaultCode ?? "E?"
                    waiter.resume(returning: .failure(.hardwareFaultBlocked(code: faultCode)))
                }
                return false
            }
            guard !activeGroupTransitions.contains(gKey) else {
                setNotice(L10n.string("conflict.group_transition_active"), for: id)
                waiter?.resume(returning: .failure(.groupTransitionActive))
                return false
            }
            // Enforce Multi-Split cycle conflict guard across EVERY UI write entrypoint (``),
            // while permitting same-cycle comfort edits on confirmed-running units (``).
            if shouldEnforceCycleConflict(for: id, targetMode: optimistic.mode),
               let conflict = modeConflictReason(for: id, candidate: optimistic.mode) {
                // Allow queueing ON ONLY if ALL conflicting siblings in the group have an in-flight OFF flush
                // and zero siblings are unreachable/stale/unpolled (``, ``).
                if !allBlockingSiblingsTurningOff(for: unit, targetCycle: optimistic.mode.cycleGroup) {
                    setNotice(conflict, for: id)
                    let waiterReason = modeConflictReason(for: id, candidate: optimistic.mode, language: .en) ?? conflict
                    waiter?.resume(returning: .failure(.multiSplitConflict(reason: waiterReason)))
                    return false
                }
            }
        }

        viewState.displayedState = optimistic
        viewState.lastError = nil
        viewState.statusBanner = nil
        unitStates[id] = viewState

        let item = QueuedMutationItem(
            id: itemID,
            isEmergencyOff: isEmergencyOff,
            isPowerOffTransition: isPowerOffTransition,
            isPowerOn: optimistic.power && wasConfirmedOff,
            targetCycleGroup: optimistic.mode.cycleGroup,
            mutate: mutate
        )
        if let waiter {
            pendingMutationWaiters[item.id, default: []].append(waiter)
        }

        if isEmergencyOff {
            debounceTasks[id]?.cancel()
            debounceTasks[id] = nil
            discardQueuedMutations(for: id, keepingEmergencyOff: true, error: .externalOverrideDetected)
            readyMutations[id, default: []].append(item)
            ensureFlushTaskRunning(for: id)
        } else if immediate {
            debounceTasks[id]?.cancel()
            debounceTasks[id] = nil
            let staged = stagedDebounceMutations.removeValue(forKey: id) ?? []
            readyMutations[id, default: []].append(contentsOf: staged)
            // Coalesce un-popped immediate same-cycle power toggles (``), never collapsing
            // non-power edits while OFF or cross-cycle `[OFF, ON]` boundaries (e.g. `.heat -> OFF -> .cool`).
            if let existingReady = readyMutations[id], !existingReady.isEmpty,
               let confirmed = viewState.snapshot?.state,
               confirmed.mode.cycleGroup == optimistic.mode.cycleGroup {
                let coalescedDrops = existingReady.filter(\.isPowerOffTransition)
                if !coalescedDrops.isEmpty {
                    readyMutations[id] = existingReady.filter { !$0.isPowerOffTransition }
                    resolveWaiters(for: coalescedDrops, result: .failure(.externalOverrideDetected))
                }
            }
            readyMutations[id, default: []].append(item)
            ensureFlushTaskRunning(for: id)
        } else {
            stagedDebounceMutations[id, default: []].append(item)
            debounceTasks[id]?.cancel()
            let delay = debounceInterval
            debounceTasks[id] = Task { [weak self] in
                try? await Task.sleep(for: delay)
                guard !Task.isCancelled else { return }
                self?.promoteStagedToReadyAndFlush(for: id)
            }
        }
        return true
    }

    public func turnAllOff() {
        guard isHardwareAccessPermitted else { return }
        // Emergency ALL OFF (``, ``): preempt all active group transitions AND per-unit dwells upfront
        // so Phase 2 or sleeping Scene rooms can never wake up and turn any unit back ON.
        emergencyOffGeneration &+= 1
        for gKey in Array(activeGroupTransitions) {
            preemptGroupTransitionIfNeeded(forGroupKey: gKey)
        }
        for gKey in Array(groupTransitionTasks.keys) {
            preemptGroupTransitionIfNeeded(forGroupKey: gKey)
        }
        for gKey in Array(groupDwellTasks.keys) {
            preemptGroupTransitionIfNeeded(forGroupKey: gKey)
        }

        for unit in units {
            let st = unitStates[unit.id]
            let isOnOrDrying = (st?.displayedState?.power == true)
                || (st?.snapshot?.state.power == true)
                || (st?.snapshot?.state.selfClean == true)
                || (st?.displayedState?.selfClean == true)
            let hasPendingActivity = (st?.isSyncing == true)
                || !(readyMutations[unit.id]?.isEmpty ?? true)
                || !(stagedDebounceMutations[unit.id]?.isEmpty ?? true)
            if st?.isReachable == true, st?.snapshot?.isPaired == true, (isOnOrDrying || hasPendingActivity) {
                mutateUnit(unit.id, immediate: true) { state in
                    let wasDrying = !state.power && state.selfClean
                    state.power = false
                    if wasDrying {
                        state.selfClean = false
                    }
                }
            } else if (st?.snapshot?.isPaired == true || isAirconIdLocallyPaired(unit.airconId)),
                      (st?.isReachable != true || st?.snapshot == nil) {
                // Emergency OFF on cached-offline unit (``): unconditionally attempt live `:51443` shutoff!
                Task { @MainActor [weak self] in
                    _ = await self?.attemptLiveOfflineEmergencyOff(for: unit)
                }
            }
        }
    }

    /// Powers ON and switches all reachable paired units to `targetMode` safely (``, ``, ``).
    public func applyQuickScene(mode targetMode: ACMode) async {
        guard isHardwareAccessPermitted else { return }
        let sceneOffGen = emergencyOffGeneration
        let grouped = Dictionary(grouping: units) { groupKey(for: $0) }
        let nowUnix = Int(nowProvider().timeIntervalSince1970)

        for key in grouped.keys.sorted() {
            guard emergencyOffGeneration == sceneOffGen,
                  !Task.isCancelled,
                  isHardwareAccessPermitted else {
                return
            }
            guard let groupMembers = grouped[key] else { continue }
            // Check isStandaloneGroup directly so custom group IDs like "standalone:floor2"
            // never bypass Multi-Split interlocks (``).
            let isSharedGroup = !(groupMembers.first?.isStandaloneGroup ?? true) && groupMembers.count >= 2

            if isSharedGroup {
                if targetMode == .auto {
                    continue
                }
                // 1. Refuse shared group scene if any unpolled/stale active sibling makes condenser state ambiguous.
                let staleNames = staleOrUnpolledSiblingNames(forGroupMembers: groupMembers)
                if !staleNames.isEmpty {
                    let msg = L10n.format("conflict.stale_sibling", staleNames.joined(separator: ", "))
                    for u in groupMembers where unitStates[u.id]?.isReachable == true {
                        setNotice(msg, for: u.id)
                    }
                    continue
                }

                // 2. Refuse shared group scene if any active unpaired or recently-seen sibling runs an incompatible cycle (``, ``, ``).
                var incompatibleBlocker: (unit: ACUnitConfig, mode: ACMode)?
                for member in groupMembers {
                    guard let st = unitStates[member.id] else { continue }
                    let pairedAndOnline = st.isReachable && st.snapshot?.isPaired == true
                    guard !pairedAndOnline else { continue }
                    let candidateStates = [st.displayedState, st.snapshot?.state].compactMap { $0 }
                    if let activeBad = candidateStates.first(where: {
                        $0.power && ($0.mode == .auto || targetMode == .auto || !targetMode.isCompatible(withActiveSiblingModes: [$0.mode]))
                    }) {
                        incompatibleBlocker = (member, activeBad.mode)
                        break
                    }
                }
                if let blocker = incompatibleBlocker {
                    let msg = L10n.format("conflict.locked_by_sibling", blocker.unit.name, blocker.mode.localizedName)
                    for u in groupMembers where unitStates[u.id]?.isReachable == true {
                        setNotice(msg, for: u.id)
                    }
                    logger.warning(
                        category: "app",
                        unitHost: blocker.unit.host,
                        message: "Aborted quick scene \(targetMode.logName): incompatible unpaired/offline sibling \(blocker.unit.name) in \(blocker.mode.logName)"
                    )
                    continue
                }

                // 3. Require ALL reachable members in shared group to be free of external locks upfront (``).
                if let lockedMember = groupMembers.first(where: { unit in
                    guard let st = unitStates[unit.id], st.isReachable, let snap = st.snapshot else { return false }
                    return liveExternalLockSeconds(for: snap, at: nowUnix) > 0
                }), let lockSnap = unitStates[lockedMember.id]?.snapshot {
                    let lockSecs = liveExternalLockSeconds(for: lockSnap, at: nowUnix)
                    let message = L10n.format("quick.scene_blocked_lock", lockedMember.name, lockSecs)
                    for target in groupMembers where unitStates[target.id]?.isReachable == true {
                        setNotice(message, for: target.id)
                    }
                    logger.warning(
                        category: "app",
                        unitHost: lockedMember.host,
                        message: "Aborted quick scene \(targetMode.logName) for group \(lockedMember.outdoorGroupID): external lock (\(lockSecs)s) on \(lockedMember.name)"
                    )
                    continue
                }

                let eligibleUnits = groupMembers.filter { unit in
                    let st = unitStates[unit.id]
                    guard st?.isReachable == true, st?.snapshot?.isPaired == true else { return false }
                    if let faultMsg = hardwareFaultBlockReason(for: unit.id) {
                        setNotice(faultMsg, for: unit.id)
                        return false
                    }
                    return true
                }
                guard !eligibleUnits.isEmpty else { continue }

                guard !activeGroupTransitions.contains(key) else {
                    for u in groupMembers where unitStates[u.id]?.isReachable == true {
                        setNotice(L10n.string("conflict.group_transition_active"), for: u.id)
                    }
                    continue
                }

                await executeSafeGroupTransition(
                    transitionKey: key,
                    groupMembers: groupMembers,
                    targetUnits: eligibleUnits,
                    targetMode: targetMode
                )
            } else {
                // Standalone unit or 1-member group: skip unpaired/offline/faulted/externally-locked cleanly,
                // register reversal dwells in `groupDwellTasks` so Emergency OFF preempts immediately,
                // and perform mandatory post-dwell live status re-poll before Phase 2 Power ON.
                for unit in groupMembers {
                    guard emergencyOffGeneration == sceneOffGen,
                          !Task.isCancelled,
                          isHardwareAccessPermitted else {
                        return
                    }
                    guard let st = unitStates[unit.id],
                          st.isReachable,
                          let snap = st.snapshot,
                          snap.isPaired else {
                        continue
                    }
                    if let faultMsg = hardwareFaultBlockReason(for: unit.id) {
                        setNotice(faultMsg, for: unit.id)
                        continue
                    }
                    guard liveExternalLockSeconds(for: snap, at: nowUnix) <= 10 else {
                        continue
                    }

                    debounceTasks[unit.id]?.cancel()
                    debounceTasks.removeValue(forKey: unit.id)
                    if let activeTask = activeFlushTasks[unit.id] {
                        activeTask.cancel()
                        await activeTask.value
                    }
                    guard emergencyOffGeneration == sceneOffGen,
                          !Task.isCancelled,
                          isHardwareAccessPermitted else {
                        return
                    }
                    discardQueuedMutations(for: unit.id, keepingEmergencyOff: true, error: .externalOverrideDetected)
                    guard !hasEmergencyOffQueued(for: unit.id) else { continue }

                    let targetCycle = targetMode.cycleGroup
                    var dwellNeeded = remainingReversalDwell(forGroupKey: key, targetCycle: targetCycle)
                    if snap.state.power && snap.state.mode.cycleGroup != targetCycle {
                        guard await executeSingleGroupWrite(unit: unit, mutate: { state in
                            state.power = false
                        }) else { continue }
                        guard emergencyOffGeneration == sceneOffGen,
                              !Task.isCancelled,
                              isHardwareAccessPermitted else {
                            return
                        }
                        dwellNeeded = max(condenserReversalDwell, remainingReversalDwell(forGroupKey: key, targetCycle: targetCycle))
                    }

                    if dwellNeeded > .zero {
                        let sleepDuration = dwellNeeded
                        let dwellGen = groupDwellGenerations[key, default: 0]
                        groupDwellTasks[key]?[unit.id]?.cancel()
                        let dwellTask = Task<Void, Never> {
                            try? await Task.sleep(for: sleepDuration, tolerance: .zero)
                        }
                        groupDwellTasks[key, default: [:]][unit.id] = dwellTask
                        await dwellTask.value
                        if groupDwellGenerations[key, default: 0] == dwellGen {
                            groupDwellTasks[key]?.removeValue(forKey: unit.id)
                            if groupDwellTasks[key]?.isEmpty == true {
                                groupDwellTasks.removeValue(forKey: key)
                            }
                        }
                        guard emergencyOffGeneration == sceneOffGen,
                              !Task.isCancelled,
                              !dwellTask.isCancelled,
                              isHardwareAccessPermitted,
                              groupDwellGenerations[key, default: 0] == dwellGen,
                              !hasEmergencyOffQueued(for: unit.id) else {
                            continue
                        }
                        await refresh(unitID: unit.id)
                        guard emergencyOffGeneration == sceneOffGen,
                              !Task.isCancelled,
                              !dwellTask.isCancelled,
                              isHardwareAccessPermitted,
                              groupDwellGenerations[key, default: 0] == dwellGen,
                              !hasEmergencyOffQueued(for: unit.id),
                              unitStates[unit.id]?.isReachable == true,
                              unitStates[unit.id]?.snapshot?.isPaired == true else {
                            continue
                        }
                        if let faultMsg = hardwareFaultBlockReason(for: unit.id) {
                            setNotice(faultMsg, for: unit.id)
                            continue
                        }
                    }

                    guard emergencyOffGeneration == sceneOffGen,
                          !Task.isCancelled,
                          isHardwareAccessPermitted else {
                        return
                    }
                    _ = await executeSingleGroupWrite(unit: unit) { state in
                        state.power = true
                        state.mode = targetMode
                    }
                }
            }
        }

        updateGroupCompressorHistory()
    }

    /// Executes a non-reentrant, preemptible Two-Phase shared-condenser transition (``, ``, ``, ``):
    ///   - Guards `activeGroupTransitions` and monotonic `groupTransitionGenerations` so
    ///     an emergency `OFF` cancels any in-flight dwell immediately and prevents Phase 2
    ///     from ever waking up and turning units back ON.
    ///   - Cancels and awaits any in-flight per-unit flush tasks, syncs stale optimistic state,
    ///     and re-checks live external lock expiry.
    ///   - Phase 1: Powers conflicting active units OFF, then waits `condenserReversalDwell`.
    ///   - Phase 2: Switches/powers ON `targetUnits`; on failure rolls back *only* units newly
    ///     powered ON or cycle-switched during Phase 2 (with 1 retry + warning banner if rollback fails).
    private func executeSafeGroupTransition(
        transitionKey: String,
        groupMembers: [ACUnitConfig],
        targetUnits: [ACUnitConfig],
        targetMode: ACMode
    ) async {
        guard activeGroupTransitions.insert(transitionKey).inserted else { return }
        let myGeneration = (groupTransitionGenerations[transitionKey] ?? 0) &+ 1
        groupTransitionGenerations[transitionKey] = myGeneration

        func isCurrentTransitionValid() -> Bool {
            !Task.isCancelled && groupTransitionGenerations[transitionKey] == myGeneration
        }

        let transitionTask = Task<Void, Never> { @MainActor in
            defer {
                // Record 180 s compressor stop history even if Phase 2 aborts or is preempted (``).
                updateGroupCompressorHistory()
                if groupTransitionGenerations[transitionKey] == myGeneration {
                    activeGroupTransitions.remove(transitionKey)
                    groupTransitionTasks.removeValue(forKey: transitionKey)
                }
            }

            // Cancel pending debounces & wait for any in-flight per-unit flush task before touching the group.
            for unit in groupMembers {
                debounceTasks[unit.id]?.cancel()
                debounceTasks[unit.id] = nil
                stagedDebounceMutations.removeValue(forKey: unit.id)
                readyMutations.removeValue(forKey: unit.id)
                if let flushTask = activeFlushTasks[unit.id] {
                    await flushTask.value
                }
                // Discard unconfirmed staged UI edits so aborted transitions never leave stale modes (``).
                if let confirmedState = unitStates[unit.id]?.snapshot?.state {
                    unitStates[unit.id]?.displayedState = confirmedState
                }
            }
            guard isCurrentTransitionValid() else { return }

            // Re-verify live external expiry across all reachable members after awaiting active flushes (``).
            let nowUnix = Int(nowProvider().timeIntervalSince1970)
            if let newlyLocked = groupMembers.first(where: { unit in
                guard let st = unitStates[unit.id], st.isReachable, let snap = st.snapshot else { return false }
                return liveExternalLockSeconds(for: snap, at: nowUnix) > 0
            }), let lockSnap = unitStates[newlyLocked.id]?.snapshot {
                let secs = liveExternalLockSeconds(for: lockSnap, at: nowUnix)
                let msg = L10n.format("quick.scene_blocked_lock", newlyLocked.name, secs)
                for u in groupMembers where unitStates[u.id]?.isReachable == true {
                    setNotice(msg, for: u.id)
                }
                return
            }

            let alreadyCompatibleActiveIDs = Set(groupMembers.compactMap { unit -> UUID? in
                guard let st = unitStates[unit.id],
                      st.isReachable,
                      st.snapshot?.isPaired == true,
                      let state = st.snapshot?.state ?? st.displayedState,
                      state.power,
                      state.mode.cycleGroup == targetMode.cycleGroup else {
                    return nil
                }
                return unit.id
            })

            let activeConflicting = groupMembers.filter { unit in
                guard let st = unitStates[unit.id],
                      st.isReachable,
                      st.snapshot?.isPaired == true,
                      let state = st.snapshot?.state ?? st.displayedState,
                      state.power else {
                    return false
                }
                return state.mode.cycleGroup != targetMode.cycleGroup
            }

            // Phase 1: Release condenser demand by powering OFF conflicting active units first.
            if !activeConflicting.isEmpty {
                for unit in activeConflicting {
                    guard isCurrentTransitionValid() else { return }
                    let ok = await executeSingleGroupWrite(unit: unit) { state in
                        state.power = false
                    }
                    if !ok || !isCurrentTransitionValid() {
                        return
                    }
                }
                if condenserReversalDwell > .zero {
                    let dwellGen = groupDwellGenerations[transitionKey, default: 0]
                    groupDwellTasks[transitionKey]?[Self.groupTransitionDwellOwnerID]?.cancel()
                    let dwellTask = Task<Void, Never> {
                        try? await Task.sleep(for: self.condenserReversalDwell, tolerance: .zero)
                    }
                    groupDwellTasks[transitionKey, default: [:]][Self.groupTransitionDwellOwnerID] = dwellTask
                    await dwellTask.value
                    if groupDwellGenerations[transitionKey, default: 0] == dwellGen {
                        groupDwellTasks[transitionKey]?.removeValue(forKey: Self.groupTransitionDwellOwnerID)
                        if groupDwellTasks[transitionKey]?.isEmpty == true {
                            groupDwellTasks.removeValue(forKey: transitionKey)
                        }
                    }
                }
                guard isCurrentTransitionValid() else { return }
                await refreshGroupMembersForPostDwell(groupKey: transitionKey, targetID: nil)
                guard isCurrentTransitionValid() else { return }
            } else {
                // Enforce cross-surface 4.0 s reversal dwell even when activeConflicting is empty (``).
                let remaining = remainingReversalDwell(forGroupKey: transitionKey, targetCycle: targetMode.cycleGroup)
                if remaining > .zero {
                    let dwellGen = groupDwellGenerations[transitionKey, default: 0]
                    groupDwellTasks[transitionKey]?[Self.groupTransitionDwellOwnerID]?.cancel()
                    let dwellTask = Task<Void, Never> {
                        try? await Task.sleep(for: remaining, tolerance: .zero)
                    }
                    groupDwellTasks[transitionKey, default: [:]][Self.groupTransitionDwellOwnerID] = dwellTask
                    await dwellTask.value
                    if groupDwellGenerations[transitionKey, default: 0] == dwellGen {
                        groupDwellTasks[transitionKey]?.removeValue(forKey: Self.groupTransitionDwellOwnerID)
                        if groupDwellTasks[transitionKey]?.isEmpty == true {
                            groupDwellTasks.removeValue(forKey: transitionKey)
                        }
                    }
                    guard isCurrentTransitionValid() else { return }
                    await refreshGroupMembersForPostDwell(groupKey: transitionKey, targetID: nil)
                    guard isCurrentTransitionValid() else { return }
                }
            }

            // Phase 2: Power ON / switch target units sequentially, rolling back *only*
            // units newly powered ON or cycle-switched in Phase 2 on mid-group failure.
            // Re-verify stale siblings, live external locks, and conflicts post-dwell (``).
            let postDwellStale = staleOrUnpolledSiblingNames(forGroupMembers: groupMembers)
            if !postDwellStale.isEmpty {
                let msg = L10n.format("conflict.stale_sibling", postDwellStale.joined(separator: ", "))
                for u in groupMembers where unitStates[u.id]?.isReachable == true {
                    setNotice(msg, for: u.id)
                }
                return
            }
            let postDwellUnix = Int(nowProvider().timeIntervalSince1970)
            if let newlyLocked = groupMembers.first(where: { unit in
                guard let st = unitStates[unit.id], st.isReachable, let snap = st.snapshot else { return false }
                return liveExternalLockSeconds(for: snap, at: postDwellUnix) > 0
            }), let lockSnap = unitStates[newlyLocked.id]?.snapshot {
                let secs = liveExternalLockSeconds(for: lockSnap, at: postDwellUnix)
                let msg = L10n.format("quick.scene_blocked_lock", newlyLocked.name, secs)
                for u in groupMembers where unitStates[u.id]?.isReachable == true {
                    setNotice(msg, for: u.id)
                }
                return
            }

            var newlySwitchedInPhase2: [ACUnitConfig] = []
            for unit in targetUnits {
                guard isCurrentTransitionValid() else { return }
                if let faultMsg = hardwareFaultBlockReason(for: unit.id) {
                    // Re-check E* hardware fault telemetry post-dwell before powering ON (``).
                    setNotice(faultMsg, for: unit.id)
                    continue
                }
                if shouldEnforceCycleConflict(for: unit.id, targetMode: targetMode),
                   let conflict = modeConflictReason(for: unit.id, candidate: targetMode) {
                    setNotice(conflict, for: unit.id)
                    continue
                }
                let ok = await executeSingleGroupWrite(unit: unit) { state in
                    state.power = true
                    state.mode = targetMode
                }
                if !isCurrentTransitionValid() {
                    // Preempted mid-Phase-2 TCP write (``): spawn an uncancelled rollback powering OFF
                    // all units powered ON during Phase 2 (including `unit` if its write succeeded).
                    var unitsToRollback = newlySwitchedInPhase2
                    if ok && !alreadyCompatibleActiveIDs.contains(unit.id) {
                        unitsToRollback.append(unit)
                    }
                    if !unitsToRollback.isEmpty {
                        let model = self
                        Task { @MainActor in
                            for rollbackUnit in unitsToRollback {
                                _ = await model.executeSingleGroupWrite(unit: rollbackUnit) { $0.power = false }
                            }
                        }
                    }
                    return
                }
                if ok {
                    if !alreadyCompatibleActiveIDs.contains(unit.id) {
                        newlySwitchedInPhase2.append(unit)
                    }
                } else {
                    for completedUnit in newlySwitchedInPhase2 {
                        var rolledBack = await executeSingleGroupWrite(unit: completedUnit) { state in
                            state.power = false
                        }
                        if !rolledBack {
                            if condenserReversalDwell > .zero {
                                try? await Task.sleep(for: .milliseconds(500))
                            }
                            rolledBack = await executeSingleGroupWrite(unit: completedUnit) { state in
                                state.power = false
                            }
                        }
                        if !rolledBack {
                            let warn = L10n.format("safety.rollback_failed", completedUnit.name)
                            // Invalidate earlier transient banner timers before showing persistent safety warning (``).
                            statusBannerTokens[completedUnit.id, default: 0] &+= 1
                            unitStates[completedUnit.id]?.statusBanner = warn
                            logger.error(category: "app", unitHost: completedUnit.host, message: warn)
                        }
                    }
                    break
                }
            }
            updateGroupCompressorHistory()
        }

        groupTransitionTasks[transitionKey] = transitionTask
        await transitionTask.value
    }

    private func executeSingleGroupWrite(
        unit: ACUnitConfig,
        mutate: @escaping @Sendable (inout ACState) -> Void
    ) async -> Bool {
        guard isHardwareAccessPermitted else { return false }
        guard let client = clients[unit.id] else { return false }
        unitStates[unit.id]?.isSyncing = true
        do {
            let confirmed = try await client.applyChange(mutate)
            guard isCurrentClient(client, for: unit.id) else { return false }
            let updatedConfig = await client.currentConfig()
            guard isCurrentClient(client, for: unit.id) else { return false }
            syncConfigIfNeeded(updatedConfig)
            syncPairedState(airconId: confirmed.airconId, isPaired: confirmed.isPaired)

            var viewState = unitStates[unit.id] ?? UnitViewState(config: updatedConfig)
            viewState.config = updatedConfig
            viewState.snapshot = confirmed
            viewState.displayedState = confirmed.state
            viewState.isReachable = true
            viewState.consecutiveFailures = 0
            viewState.lastError = nil
            viewState.reachabilityIssue = nil
            viewState.statusBanner = nil
            viewState.lastUpdated = confirmed.fetchedAt
            viewState.isSyncing = false
            unitStates[unit.id] = viewState
            persistConfirmedUnitRuntimeState(confirmed.state, for: updatedConfig, airconId: confirmed.airconId)
            updateGroupCompressorHistory()
            updateGroupCycleReleaseHistory(confirmedGroupKey: groupKey(for: updatedConfig), confirmedState: confirmed.state)
            syncHomeKitBridgeSnapshot()
            return true
        } catch {
            let latestCached = await client.cachedSnapshot()
            guard isCurrentClient(client, for: unit.id) else { return false }
            if var viewState = unitStates[unit.id] {
                if let latestCached {
                    viewState.snapshot = latestCached
                    syncPairedState(airconId: latestCached.airconId, isPaired: latestCached.isPaired)
                } else if case UnitClientError.unitNotPaired = error {
                    viewState.snapshot?.isPaired = false
                    if !unit.airconId.isEmpty {
                        syncPairedState(airconId: unit.airconId, isPaired: false)
                    }
                }
                if stagedDebounceMutations[unit.id]?.isEmpty ?? true {
                    viewState.displayedState = viewState.snapshot?.state
                }
                viewState.isSyncing = false
                viewState.lastError = error.localizedDescription
                if case UnitClientError.lockedByAnotherRemote = error {
                    viewState.statusBanner = nil
                } else {
                    viewState.statusBanner = error.localizedDescription
                }
                if let transportErr = error as? UnitHTTPTransportError,
                   !Self.isApplicationLevelHTTPError(transportErr) {
                    viewState.isReachable = false
                    viewState.reachabilityIssue = Self.mapReachabilityIssue(error)
                    viewState.consecutiveFailures += 1
                }
                unitStates[unit.id] = viewState
                syncHomeKitBridgeSnapshot()
            }
            logger.error(
                category: "app",
                unitHost: unit.host,
                message: "Group write aborted at \(unit.name): \(error.localizedDescription)"
            )
            return false
        }
    }

    /// Applies a 1-click single-unit comfort preset after enforcing Multi-Split cycle safety (``),
    /// hardware `E*` fault guards (``), and unconditional emergency `OFF` priority (``).
    public func applySingleUnitPreset(
        unitID: UUID,
        power: Bool,
        mode: ACMode? = nil,
        presetTemp: Double? = nil,
        airFlow: FanSpeed? = nil,
        entrust: Bool? = nil
    ) {
        if !power {
            if let unit = units.first(where: { $0.id == unitID }) {
                preemptGroupTransitionIfNeeded(forGroupKey: groupKey(for: unit))
            }
            mutateUnit(unitID, immediate: true) { state in
                let wasDrying = !state.power && state.selfClean
                state.power = false
                if wasDrying {
                    state.selfClean = false
                }
            }
            return
        }

        if let faultMsg = hardwareFaultBlockReason(for: unitID) {
            setNotice(faultMsg, for: unitID)
            return
        }
        if let current = unitStates[unitID]?.displayedState {
            let targetMode = mode ?? current.mode
            if shouldEnforceCycleConflict(for: unitID, targetMode: targetMode),
               let conflict = modeConflictReason(for: unitID, candidate: targetMode) {
                setNotice(conflict, for: unitID)
                return
            }
        }
        mutateUnit(unitID, immediate: true) { state in
            state.power = true
            if let mode { state.mode = mode }
            if let presetTemp { state.presetTemp = presetTemp }
            if let airFlow { state.airFlow = airFlow }
            if let entrust { state.entrust = entrust }
        }
    }

    private func promoteStagedToReadyAndFlush(for id: UUID) {
        debounceTasks[id] = nil
        let staged = stagedDebounceMutations.removeValue(forKey: id) ?? []
        guard !staged.isEmpty else { return }
        readyMutations[id, default: []].append(contentsOf: staged)
        ensureFlushTaskRunning(for: id)
    }

    private func ensureFlushTaskRunning(for id: UUID) {
        guard activeFlushTasks[id] == nil else { return }
        activeFlushTasks[id] = Task { [weak self] in
            await self?.drainReadyMutations(for: id)
        }
    }

    private func popNextMutationBatch(for id: UUID) -> [QueuedMutationItem]? {
        guard var queue = readyMutations[id], !queue.isEmpty else {
            readyMutations.removeValue(forKey: id)
            return nil
        }
        let firstIsEmergencyOff = queue[0].isEmergencyOff
        var splitIndex = 1
        while splitIndex < queue.count && queue[splitIndex].isEmergencyOff == firstIsEmergencyOff {
            splitIndex += 1
        }
        let batch = Array(queue[..<splitIndex])
        queue.removeFirst(splitIndex)
        if queue.isEmpty {
            readyMutations.removeValue(forKey: id)
        } else {
            readyMutations[id] = queue
        }
        return batch
    }

    private func resolveWaiters(
        for items: [QueuedMutationItem],
        result: Result<ConservativeUnitStatus, ConservativeWriteError>
    ) {
        for item in items {
            if let waiters = pendingMutationWaiters.removeValue(forKey: item.id) {
                for cont in waiters {
                    cont.resume(returning: result)
                }
            }
        }
    }

    private func discardQueuedMutations(
        for id: UUID,
        keepingEmergencyOff: Bool,
        error: ConservativeWriteError
    ) {
        if let staged = stagedDebounceMutations.removeValue(forKey: id) {
            resolveWaiters(for: staged, result: .failure(error))
        }
        if let ready = readyMutations.removeValue(forKey: id) {
            if keepingEmergencyOff {
                let kept = ready.filter(\.isEmergencyOff)
                let dropped = ready.filter { !$0.isEmergencyOff }
                if !kept.isEmpty {
                    readyMutations[id] = kept
                }
                resolveWaiters(for: dropped, result: .failure(error))
            } else {
                resolveWaiters(for: ready, result: .failure(error))
            }
        }
    }

    private func hasEmergencyOffQueued(for id: UUID) -> Bool {
        (readyMutations[id]?.contains(where: \.isEmergencyOff) == true)
            || (stagedDebounceMutations[id]?.contains(where: \.isEmergencyOff) == true)
    }

    private func drainReadyMutations(for id: UUID) async {
        guard isHardwareAccessPermitted else {
            discardQueuedMutations(for: id, keepingEmergencyOff: false, error: .unitUnreachable)
            activeFlushTasks[id] = nil
            return
        }
        guard let client = clients[id] else {
            discardQueuedMutations(for: id, keepingEmergencyOff: false, error: .unitUnreachable)
            activeFlushTasks[id] = nil
            return
        }
        defer {
            activeFlushItemIDs.removeValue(forKey: id)
            inPlaceReversingToCycle.removeValue(forKey: id)
            if isCurrentClient(client, for: id) {
                activeFlushTasks[id] = nil
                unitStates[id]?.isSyncing = false
            }
        }

        unitStates[id]?.isSyncing = true

        while let batch = popNextMutationBatch(for: id) {
            activeFlushItemIDs[id] = Set(batch.map(\.id))
            guard !Task.isCancelled, isCurrentClient(client, for: id) else {
                resolveWaiters(for: batch, result: .failure(.externalOverrideDetected))
                return
            }

            let isEmergencyOffBatch = batch.allSatisfy(\.isEmergencyOff)
            var phase2Mutations = batch.map(\.mutate)
            if !isEmergencyOffBatch,
               var scratch = unitStates[id]?.snapshot?.state ?? unitStates[id]?.displayedState,
               let unit = units.first(where: { $0.id == id }) {
                let unitCaps = ACConnectorRegistry.shared.capabilities(for: unit, state: scratch)
                for item in batch {
                    scratch.applyingUserMutation(item.mutate, capabilities: unitCaps)
                }
                if scratch.power {
                    let gKey = groupKey(for: unit)
                    let targetCycle = scratch.mode.cycleGroup
                    let confirmedBefore = unitStates[id]?.snapshot?.state
                    let isInPlaceCrossCycleReversal = (confirmedBefore?.power == true) && (confirmedBefore!.mode.cycleGroup != targetCycle)
                    var turningOnFromOff = (confirmedBefore?.power != true)

                    if isInPlaceCrossCycleReversal {
                        // Phase-1 OFF for in-place cross-cycle reversals (``): execute `power = false`
                        // inside a tracked task so concurrent scene siblings await Phase-1 OFF cleanly.
                        inPlaceReversingToCycle[id] = targetCycle
                        let phase1SuccessBox = NSLock()
                        var phase1Succeeded = false
                        var phase1MappedError: ConservativeWriteError = .externalOverrideDetected

                        let phase1Task = Task<Void, Never> { @MainActor [weak self] in
                            guard let self else { return }
                            do {
                                let offSnap = try await client.applyChange { s in
                                    let wasDrying = !s.power && s.selfClean
                                    s.power = false
                                    if wasDrying {
                                        s.selfClean = false
                                    }
                                }
                                guard self.isCurrentClient(client, for: id) else { return }
                                let updatedCfg = await client.currentConfig()
                                guard self.isCurrentClient(client, for: id) else { return }
                                self.syncConfigIfNeeded(updatedCfg)
                                self.syncPairedState(airconId: offSnap.airconId, isPaired: offSnap.isPaired)
                                if var viewState = self.unitStates[id] {
                                    viewState.config = updatedCfg
                                    viewState.snapshot = offSnap
                                    viewState.isReachable = true
                                    viewState.consecutiveFailures = 0
                                    viewState.lastError = nil
                                    viewState.lastUpdated = offSnap.fetchedAt
                                    self.unitStates[id] = viewState
                                }
                                self.persistConfirmedUnitRuntimeState(offSnap.state, for: updatedCfg, airconId: offSnap.airconId)
                                self.updateGroupCompressorHistory()
                                self.updateGroupCycleReleaseHistory(confirmedGroupKey: self.groupKey(for: updatedCfg), confirmedState: offSnap.state)
                                self.syncHomeKitBridgeSnapshot()
                                phase1SuccessBox.withLock { phase1Succeeded = true }
                            } catch {
                                phase1SuccessBox.withLock {
                                    phase1Succeeded = false
                                    phase1MappedError = Self.mapConservativeWriteError(error)
                                }
                            }
                        }
                        inPlacePhase1OffTasks[id] = phase1Task
                        await phase1Task.value
                        if inPlacePhase1OffTasks[id] == phase1Task {
                            inPlacePhase1OffTasks.removeValue(forKey: id)
                        }

                        let okPhase1 = phase1SuccessBox.withLock { phase1Succeeded }
                        guard okPhase1,
                              !Task.isCancelled,
                              isCurrentClient(client, for: id),
                              !hasEmergencyOffQueued(for: id),
                              batch.contains(where: { !cancelledMutationItemIDs.contains($0.id) }) else {
                            inPlaceReversingToCycle.removeValue(forKey: id)
                            if let confirmedState = unitStates[id]?.snapshot?.state {
                                unitStates[id]?.displayedState = confirmedState
                            }
                            let err = phase1SuccessBox.withLock { phase1MappedError }
                            resolveWaiters(for: batch, result: .failure(err))
                            continue
                        }
                        turningOnFromOff = true
                    }

                    // 1. Concurrent Scene sibling OFF sequencing (``, ``):
                    // If Home.app sends separate PUT packets u2(ON) then u1(OFF) within 75 ms,
                    // yield briefly before checking for in-flight conflicting sibling OFF flushes.
                    if turningOnFromOff && !unit.isStandaloneGroup && modeConflictReason(for: id, candidate: scratch.mode) != nil {
                        let coalesceWait: Duration = condenserReversalDwell >= .seconds(1) ? .milliseconds(75) : .milliseconds(20)
                        try? await Task.sleep(for: coalesceWait)
                        guard !Task.isCancelled, isCurrentClient(client, for: id), !hasEmergencyOffQueued(for: id) else {
                            inPlaceReversingToCycle.removeValue(forKey: id)
                            resolveWaiters(for: batch, result: .failure(.externalOverrideDetected))
                            continue
                        }
                    }

                    // Await any conflicting sibling OFF flush (or Phase-1 OFF) currently in flight (``, ``).
                    var abortedBySiblingOffFailure = false
                    if !unit.isStandaloneGroup {
                        let conflictingOffWaiters = conflictingSiblingInFlightOffTasks(for: unit, targetCycle: targetCycle)
                        for (siblingID, siblingFlushTask) in conflictingOffWaiters {
                            await siblingFlushTask.value
                            guard !Task.isCancelled, isCurrentClient(client, for: id) else {
                                inPlaceReversingToCycle.removeValue(forKey: id)
                                resolveWaiters(for: batch, result: .failure(.externalOverrideDetected))
                                return
                            }
                            if unitStates[siblingID]?.snapshot?.state.power == true {
                                // Sibling OFF failed (e.g. 60s IR lock): abort ON without touching :51443 (``).
                                inPlaceReversingToCycle.removeValue(forKey: id)
                                let guiMsg = modeConflictReason(for: id, candidate: scratch.mode) ?? L10n.string("conflict.group_transition_active")
                                let englishMsg = modeConflictReason(for: id, candidate: scratch.mode, language: .en) ?? L10n.string("conflict.group_transition_active", language: .en)
                                discardQueuedMutations(for: id, keepingEmergencyOff: true, error: .multiSplitConflict(reason: englishMsg))
                                if let confirmedState = unitStates[id]?.snapshot?.state {
                                    unitStates[id]?.displayedState = confirmedState
                                }
                                setNotice(guiMsg, for: id)
                                resolveWaiters(for: batch, result: .failure(.multiSplitConflict(reason: englishMsg)))
                                abortedBySiblingOffFailure = true
                                break
                            }
                        }
                        if abortedBySiblingOffFailure {
                            continue
                        }
                        if hasEmergencyOffQueued(for: id) {
                            inPlaceReversingToCycle.removeValue(forKey: id)
                            resolveWaiters(for: batch, result: .failure(.externalOverrideDetected))
                            continue
                        }
                    }

                    // 2. Enforce 4.0 s post-release condenser reversal dwell across shared AND standalone condensers.
                    if turningOnFromOff {
                        var remaining = remainingReversalDwell(forGroupKey: gKey, targetCycle: targetCycle)
                        if isInPlaceCrossCycleReversal && remaining < condenserReversalDwell {
                            remaining = condenserReversalDwell
                        }
                        if remaining > .zero {
                            let dwellGen = groupDwellGenerations[gKey, default: 0]
                            groupDwellTasks[gKey]?[id]?.cancel()
                            let dwellTask = Task<Void, Never> {
                                try? await Task.sleep(for: remaining, tolerance: .zero)
                            }
                            groupDwellTasks[gKey, default: [:]][id] = dwellTask
                            await dwellTask.value
                            if groupDwellGenerations[gKey, default: 0] == dwellGen {
                                groupDwellTasks[gKey]?.removeValue(forKey: id)
                                if groupDwellTasks[gKey]?.isEmpty == true {
                                    groupDwellTasks.removeValue(forKey: gKey)
                                }
                            }

                            guard !Task.isCancelled,
                                  !dwellTask.isCancelled,
                                  isCurrentClient(client, for: id),
                                  groupDwellGenerations[gKey, default: 0] == dwellGen,
                                  !hasEmergencyOffQueued(for: id),
                                  batch.contains(where: { !cancelledMutationItemIDs.contains($0.id) }) else {
                                inPlaceReversingToCycle.removeValue(forKey: id)
                                if let confirmedState = unitStates[id]?.snapshot?.state {
                                    unitStates[id]?.displayedState = confirmedState
                                }
                                resolveWaiters(for: batch, result: .failure(.externalOverrideDetected))
                                continue
                            }

                            // Mandatory post-dwell live `getAirconStat` refresh on group + target (``).
                            await refreshGroupMembersForPostDwell(groupKey: gKey, targetID: id)
                            guard !Task.isCancelled,
                                  !dwellTask.isCancelled,
                                  isCurrentClient(client, for: id),
                                  groupDwellGenerations[gKey, default: 0] == dwellGen,
                                  !hasEmergencyOffQueued(for: id),
                                  batch.contains(where: { !cancelledMutationItemIDs.contains($0.id) }) else {
                                inPlaceReversingToCycle.removeValue(forKey: id)
                                if let confirmedState = unitStates[id]?.snapshot?.state {
                                    unitStates[id]?.displayedState = confirmedState
                                }
                                resolveWaiters(for: batch, result: .failure(.externalOverrideDetected))
                                continue
                            }
                        }
                    }

                    // 3. Final pre-send safety re-verification (``, ``, ``).
                    if let faultReason = hardwareFaultBlockReason(for: id) {
                        inPlaceReversingToCycle.removeValue(forKey: id)
                        discardQueuedMutations(for: id, keepingEmergencyOff: true, error: .hardwareFaultBlocked(code: unitStates[id]?.snapshot?.state.activeHardwareFaultCode ?? "E?"))
                        if let confirmedState = unitStates[id]?.snapshot?.state {
                            unitStates[id]?.displayedState = confirmedState
                        }
                        setNotice(faultReason, for: id)
                        let faultCode = unitStates[id]?.snapshot?.state.activeHardwareFaultCode ?? "E?"
                        resolveWaiters(for: batch, result: .failure(.hardwareFaultBlocked(code: faultCode)))
                        continue
                    }
                    if shouldEnforceCycleConflict(for: id, targetMode: scratch.mode),
                       let conflictReason = modeConflictReason(for: id, candidate: scratch.mode) {
                        inPlaceReversingToCycle.removeValue(forKey: id)
                        let englishReason = modeConflictReason(for: id, candidate: scratch.mode, language: .en) ?? conflictReason
                        discardQueuedMutations(for: id, keepingEmergencyOff: true, error: .multiSplitConflict(reason: englishReason))
                        if let confirmedState = unitStates[id]?.snapshot?.state {
                            unitStates[id]?.displayedState = confirmedState
                        }
                        setNotice(conflictReason, for: id)
                        resolveWaiters(for: batch, result: .failure(.multiSplitConflict(reason: englishReason)))
                        continue
                    }
                    if isInPlaceCrossCycleReversal {
                        phase2Mutations.append { $0.power = true }
                    }
                    inPlaceReversingToCycle.removeValue(forKey: id)
                }
            }

            do {
                let confirmed = try await client.applyMutations(phase2Mutations)
                guard isCurrentClient(client, for: id) else {
                    resolveWaiters(for: batch, result: .failure(.externalOverrideDetected))
                    return
                }
                let updatedConfig = await client.currentConfig()
                guard isCurrentClient(client, for: id) else {
                    resolveWaiters(for: batch, result: .failure(.externalOverrideDetected))
                    return
                }
                syncConfigIfNeeded(updatedConfig)
                syncPairedState(airconId: confirmed.airconId, isPaired: confirmed.isPaired)

                var viewState = unitStates[id] ?? UnitViewState(config: updatedConfig)
                viewState.config = updatedConfig
                viewState.snapshot = confirmed
                viewState.isReachable = true
                viewState.consecutiveFailures = 0
                viewState.lastError = nil
                viewState.reachabilityIssue = nil
                viewState.lastUpdated = confirmed.fetchedAt
                if (readyMutations[id]?.isEmpty ?? true) && (stagedDebounceMutations[id]?.isEmpty ?? true) {
                    viewState.displayedState = confirmed.state
                    viewState.statusBanner = nil
                }
                unitStates[id] = viewState
                persistConfirmedUnitRuntimeState(confirmed.state, for: updatedConfig, airconId: confirmed.airconId)
                updateGroupCompressorHistory()
                updateGroupCycleReleaseHistory(confirmedGroupKey: groupKey(for: updatedConfig), confirmedState: confirmed.state)
                syncHomeKitBridgeSnapshot()
                if let status = conservativeUnitStatus(for: id) {
                    resolveWaiters(for: batch, result: .success(status))
                } else {
                    resolveWaiters(for: batch, result: .failure(.unitUnreachable))
                }
            } catch {
                let mappedError = Self.mapConservativeWriteError(error)
                // Preserve any newly queued Emergency OFF across failed ON flushes (``)!
                discardQueuedMutations(for: id, keepingEmergencyOff: true, error: mappedError)
                let latestCached = await client.cachedSnapshot()
                guard isCurrentClient(client, for: id) else {
                    resolveWaiters(for: batch, result: .failure(mappedError))
                    return
                }
                if var viewState = unitStates[id] {
                    if let latestCached {
                        viewState.snapshot = latestCached
                        syncPairedState(airconId: latestCached.airconId, isPaired: latestCached.isPaired)
                    } else if case UnitClientError.unitNotPaired = error {
                        viewState.snapshot?.isPaired = false
                        if !viewState.config.airconId.isEmpty {
                            syncPairedState(airconId: viewState.config.airconId, isPaired: false)
                        }
                    }
                    if (stagedDebounceMutations[id]?.isEmpty ?? true) && !hasEmergencyOffQueued(for: id) {
                        viewState.displayedState = viewState.snapshot?.state
                    }
                    viewState.lastError = error.localizedDescription
                    if let transportErr = error as? UnitHTTPTransportError,
                       !Self.isApplicationLevelHTTPError(transportErr) {
                        viewState.isReachable = false
                        viewState.reachabilityIssue = Self.mapReachabilityIssue(error)
                        viewState.consecutiveFailures += 1
                    }
                    if case UnitClientError.lockedByAnotherRemote = error {
                        // Live TimelineView lock countdown renders directly from snapshot.expires.
                        viewState.statusBanner = nil
                    } else {
                        setTransientStatusBanner(error.localizedDescription, for: id)
                        viewState.statusBanner = error.localizedDescription
                    }
                    unitStates[id] = viewState
                    syncHomeKitBridgeSnapshot()
                    logger.error(
                        category: "app",
                        unitHost: viewState.config.host,
                        message: "Write failed for \(viewState.config.name): \(error.localizedDescription)"
                    )
                }
                resolveWaiters(for: batch, result: .failure(mappedError))
                // Continue draining only if an Emergency OFF remains queued (``).
                if !hasEmergencyOffQueued(for: id) {
                    break
                }
            }
        }
    }

    private func hasPendingWrites(for id: UUID) -> Bool {
        !(stagedDebounceMutations[id]?.isEmpty ?? true)
            || !(readyMutations[id]?.isEmpty ?? true)
            || debounceTasks[id] != nil
            || activeFlushTasks[id] != nil
            || (unitStates[id]?.isSyncing == true)
    }

    private func setTransientStatusBanner(_ text: String, for unitID: UUID) {
        let token = (statusBannerTokens[unitID] ?? 0) &+ 1
        statusBannerTokens[unitID] = token
        unitStates[unitID]?.statusBanner = text
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(8))
            guard !Task.isCancelled,
                  let self,
                  self.statusBannerTokens[unitID] == token,
                  self.unitStates[unitID]?.statusBanner == text else { return }
            self.unitStates[unitID]?.statusBanner = nil
        }
    }

    private func setNotice(_ text: String, for unitID: UUID) {
        let token = (noticeBannerTokens[unitID] ?? 0) &+ 1
        noticeBannerTokens[unitID] = token
        unitStates[unitID]?.noticeBanner = text
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(4))
            guard !Task.isCancelled,
                  let self,
                  self.noticeBannerTokens[unitID] == token,
                  self.unitStates[unitID]?.noticeBanner == text else { return }
            self.unitStates[unitID]?.noticeBanner = nil
        }
    }

    // MARK: - Group & Standalone 180s Compressor Tracking & Redacted IR Diff Logging

    private func updateGroupCompressorHistory() {
        let now = nowProvider()
        let grouped = Dictionary(grouping: units) { groupKey(for: $0) }
        var changed = false

        for (key, members) in grouped {
            let reachableStates = members.compactMap { unit -> ACState? in
                guard let st = unitStates[unit.id], st.isReachable else { return nil }
                return st.snapshot?.state ?? st.displayedState
            }
            guard !reachableStates.isEmpty else { continue }

            let anyRunning = reachableStates.contains { $0.compressorRunning }
            let previous = wasGroupCompressorRunning[key]

            if anyRunning {
                wasGroupCompressorRunning[key] = true
                if lastCompressorStopAtByGroup.removeValue(forKey: key) != nil {
                    changed = true
                }
            } else if previous == true {
                wasGroupCompressorRunning[key] = false
                lastCompressorStopAtByGroup[key] = now
                changed = true
            } else {
                wasGroupCompressorRunning[key] = false
            }
        }

        if changed {
            let stopSnapshot = lastCompressorStopAtByGroup
            _ = try? runtimeStore.update(now: now) { state in
                state.lastCompressorStopAtByGroup = stopSnapshot
            }
        }
    }

    /// Persists `lastKnownPowerByKey` & `lastKnownCompressorRunningByKey` to `hvac-runtime.json` (``).
    private func persistConfirmedUnitRuntimeState(_ state: ACState, for unit: ACUnitConfig, airconId: String) {
        let prevPower = cachedRuntimeState.lastKnownPower(for: unit)
        let prevComp = cachedRuntimeState.lastKnownCompressorRunning(for: unit)
        guard prevPower != state.power || prevComp != state.compressorRunning else { return }
        cachedRuntimeState.recordConfirmedState(state, for: unit, airconIdOverride: airconId)
        let now = nowProvider()
        if let updated = try? runtimeStore.update(now: now, { rt in
            rt.recordConfirmedState(state, for: unit, airconIdOverride: airconId)
        }) {
            cachedRuntimeState = updated
        }
    }

    // MARK: - Cross-Surface 4.0 s Dwell, Sibling Flush Sequencing & Conservative API (``..``)

    /// Stamps `CycleReleaseRecord` strictly when the last reachable active unit in a shared Multi-Split group
    /// confirms `power == false`, and clears it strictly after a unit confirms `power == true` (``, ``).
    private func updateGroupCycleReleaseHistory(confirmedGroupKey: String, confirmedState: ACState) {
        let members = units.filter { groupKey(for: $0) == confirmedGroupKey }
        guard !members.isEmpty else { return }

        let now = nowProvider()
        var changed = false
        let activeConfirmed = members.compactMap { unit -> ACState? in
            guard let st = unitStates[unit.id],
                  st.isReachable,
                  let snap = st.snapshot,
                  snap.state.power else { return nil }
            return snap.state
        }

        if confirmedState.power {
            // Clear reversal dwell ONLY after a unit confirms power == true on `:51443` (``).
            if lastCycleReleaseByGroup.removeValue(forKey: confirmedGroupKey) != nil {
                changed = true
            }
        }

        if activeConfirmed.isEmpty {
            if let oldCycle = wasGroupActiveCycle.removeValue(forKey: confirmedGroupKey) {
                lastCycleReleaseByGroup[confirmedGroupKey] = CycleReleaseRecord(
                    cycleGroup: oldCycle,
                    releasedAt: now
                )
                changed = true
            }
        } else {
            let groups = Set(activeConfirmed.map(\.mode.cycleGroup))
            wasGroupActiveCycle[confirmedGroupKey] = (groups.count == 1) ? groups.first! : .auto
        }

        if changed {
            let releaseSnapshot = lastCycleReleaseByGroup
            _ = try? runtimeStore.update(now: now) { state in
                state.lastCycleReleaseByGroup = releaseSnapshot
            }
        }
    }

    private func remainingReversalDwell(forGroupKey gKey: String, targetCycle: CycleGroup) -> Duration {
        guard let record = lastCycleReleaseByGroup[gKey],
              record.cycleGroup != targetCycle else {
            return .zero
        }
        let dwellSeconds: TimeInterval = {
            let c = condenserReversalDwell.components
            return Double(c.seconds) + Double(c.attoseconds) / 1_000_000_000_000_000_000.0
        }()
        guard dwellSeconds > 0 else { return .zero }
        let now = nowProvider()
        let elapsed = max(0.0, now.timeIntervalSince(record.releasedAt))
        let remaining = dwellSeconds - elapsed
        guard remaining > 0 else { return .zero }
        return .milliseconds(Int((min(dwellSeconds, remaining) * 1000.0).rounded(.up)))
    }

    /// Universal conflicting-sibling OFF check (``): permits queueing an opposing-cycle write
    /// ONLY when every reachable active conflicting sibling is currently flushing `power = false`
    /// AND zero siblings in that group are unreachable/stale/unpolled.
    private func allBlockingSiblingsTurningOff(for unit: ACUnitConfig, targetCycle: CycleGroup) -> Bool {
        guard !unit.isStandaloneGroup else { return false }
        let targetGroup = unit.normalizedOutdoorGroupID
        var sawConflictingOff = false
        for sibling in units where sibling.id != unit.id && !sibling.isStandaloneGroup && sibling.normalizedOutdoorGroupID == targetGroup {
            guard let st = unitStates[sibling.id],
                  st.isReachable,
                  let confirmed = st.snapshot?.state else {
                return false
            }
            let optPower = st.displayedState?.power ?? confirmed.power
            let confConflicts = confirmed.power && confirmed.mode.cycleGroup != targetCycle
            let optConflicts = optPower && (st.displayedState?.mode.cycleGroup ?? confirmed.mode.cycleGroup) != targetCycle
            if confConflicts || optConflicts {
                let isInPlacePhase1Off = (targetCycle != .auto) && (inPlaceReversingToCycle[sibling.id] == targetCycle)
                let isRegularOff = (inPlaceReversingToCycle[sibling.id] == nil)
                    && confirmed.power
                    && st.displayedState?.power == false
                    && (activeFlushTasks[sibling.id] != nil || !(readyMutations[sibling.id]?.isEmpty ?? true))
                guard isRegularOff || isInPlacePhase1Off else {
                    return false
                }
                sawConflictingOff = true
            }
        }
        return sawConflictingOff
    }

    private func conflictingSiblingInFlightOffTasks(for unit: ACUnitConfig, targetCycle: CycleGroup) -> [(UUID, Task<Void, Never>)] {
        guard !unit.isStandaloneGroup else { return [] }
        let targetGroup = unit.normalizedOutdoorGroupID
        var result: [(UUID, Task<Void, Never>)] = []
        for sibling in units where sibling.id != unit.id && sibling.normalizedOutdoorGroupID == targetGroup {
            guard let st = unitStates[sibling.id],
                  let confirmed = st.snapshot?.state,
                  confirmed.power,
                  confirmed.mode.cycleGroup != targetCycle else {
                continue
            }
            if let phase1Task = inPlacePhase1OffTasks[sibling.id] {
                result.append((sibling.id, phase1Task))
            } else if st.displayedState?.power == false, let flushTask = activeFlushTasks[sibling.id] {
                result.append((sibling.id, flushTask))
            } else if inPlaceReversingToCycle[sibling.id] == targetCycle, let flushTask = activeFlushTasks[sibling.id] {
                result.append((sibling.id, flushTask))
            }
        }
        return result
    }

    /// Re-polls all reachable units in `groupKey` plus `targetID` immediately after a reversal dwell
    /// before transmitting `setAirconStat(power: true)` (``).
    private func refreshGroupMembersForPostDwell(groupKey targetGroupKey: String, targetID: UUID?) async {
        let memberIDs = units.filter { groupKey(for: $0) == targetGroupKey || $0.id == targetID }.map(\.id)
        await withTaskGroup(of: Void.self) { group in
            for id in memberIDs {
                group.addTask { [weak self] in
                    await self?.refresh(unitID: id)
                }
            }
        }
    }

    private static func mapConservativeWriteError(_ error: Error) -> ConservativeWriteError {
        if let cw = error as? ConservativeWriteError {
            return cw
        }
        if let clientErr = error as? UnitClientError {
            switch clientErr {
            case .unitNotPaired:
                return .unitNotPaired
            case .hardwareFaultBlocked(let code):
                return .hardwareFaultBlocked(code: code)
            case .lockedByAnotherRemote(let seconds):
                return .lockedByAnotherRemote(seconds: seconds)
            case .externalOverrideDetected:
                return .externalOverrideDetected
            default:
                return .transportFailed(clientErr.cliMessage)
            }
        }
        if let transportErr = error as? UnitHTTPTransportError {
            _ = transportErr
            return .unitUnreachable
        }
        return .transportFailed(error.localizedDescription)
    }

    public func conservativeUnitStatus(for unitID: UUID) -> ConservativeUnitStatus? {
        guard let unit = units.first(where: { $0.id == unitID }) else { return nil }
        let st = unitStates[unit.id]
        let nowUnix = Int(nowProvider().timeIntervalSince1970)
        let lockSecs = st?.snapshot.map { liveExternalLockSeconds(for: $0, at: nowUnix) } ?? 0
        let state = st?.snapshot?.state ?? st?.displayedState
        return ConservativeClimateProjection.unitStatus(
            config: unit,
            isPaired: st?.snapshot?.isPaired == true,
            isReachable: st?.isReachable == true,
            state: state,
            operatingSubstate: operatingSubstate(for: unit.id),
            activeHardwareFaultCode: st?.snapshot?.state.activeHardwareFaultCode ?? st?.displayedState?.activeHardwareFaultCode,
            externalLockSeconds: lockSecs
        )
    }

    public func conservativeUnitStatuses() -> [ConservativeUnitStatus] {
        units.compactMap { conservativeUnitStatus(for: $0.id) }
    }

    public func outdoorGroupSensorStatuses() -> [OutdoorGroupSensorStatus] {
        let entries = units.map { unit -> (config: ACUnitConfig, isReachable: Bool, state: ACState?, lastUpdated: Date?) in
            let st = unitStates[unit.id]
            return (
                config: unit,
                isReachable: st?.isReachable == true,
                state: st?.snapshot?.state ?? st?.displayedState,
                lastUpdated: st?.lastUpdated
            )
        }
        return ConservativeClimateProjection.outdoorSensors(from: entries)
    }

    @discardableResult
    public func executeConservativeIntent(
        _ intent: ConservativeClimateIntent,
        for unitID: UUID,
        source: ConservativeWriteSource
    ) async -> Result<ConservativeUnitStatus, ConservativeWriteError> {
        await executeConservativeIntentDetailed(intent, for: unitID, source: source).outcome
    }

    private func executeConservativeIntentDetailed(
        _ intent: ConservativeClimateIntent,
        for unitID: UUID,
        source: ConservativeWriteSource
    ) async -> (outcome: Result<ConservativeUnitStatus, ConservativeWriteError>, requiresRollbackEvent: Bool) {
        guard !requiresRiskDisclaimerAcceptance else {
            return (.failure(.unitUnreachable), true)
        }
        func buildPlan() -> Result<ConservativeWritePlan, ConservativeWriteError> {
            guard let unit = units.first(where: { $0.id == unitID }),
                  let st = unitStates[unitID] else {
                return .failure(.unitUnreachable)
            }
            let intentTargetCycle: CycleGroup? = {
                let current = st.displayedState ?? st.snapshot?.state
                switch intent {
                case .turnOff:
                    return nil
                case .turnOn, .setTemperature:
                    return (current?.mode ?? .auto).cycleGroup
                case .setMode(let mode, _):
                    return mode.cycleGroup
                case .homeKitComposite(let active, let targetState, _, _):
                    if active == false { return nil }
                    if let targetState { return targetState.cycleGroup }
                    return (current?.mode ?? .auto).cycleGroup
                }
            }()
            let targetGroup = unit.normalizedOutdoorGroupID
            let siblings = units
                .filter { $0.id != unitID && !$0.isStandaloneGroup && $0.normalizedOutdoorGroupID == targetGroup }
                .map { sibling -> ConservativeSiblingSnapshot in
                    let sst = unitStates[sibling.id]
                    let reversingCycle = inPlaceReversingToCycle[sibling.id]
                    let matchingInPlaceReversal = (reversingCycle != nil)
                        && (intentTargetCycle != nil)
                        && (intentTargetCycle != .auto)
                        && (reversingCycle == intentTargetCycle)
                    let inFlightOff = (
                        (reversingCycle == nil)
                        && (sst?.snapshot?.state.power == true)
                        && (sst?.displayedState?.power == false)
                        && (activeFlushTasks[sibling.id] != nil)
                    ) || matchingInPlaceReversal
                    return ConservativeSiblingSnapshot(
                        unit: sibling,
                        isReachable: sst?.isReachable == true,
                        state: sst?.snapshot?.state,
                        displayedState: sst?.displayedState,
                        lastUpdated: sst?.lastUpdated,
                        hasInFlightOff: inFlightOff
                    )
                }
            let resolvedIsPaired = st.snapshot?.isPaired ?? (!st.isReachable && isAirconIdLocallyPaired(unit.airconId))
            return ConservativeClimatePlanner.planWrite(
                intent: intent,
                unit: unit,
                isPaired: resolvedIsPaired,
                isReachable: st.isReachable,
                currentState: st.displayedState ?? st.snapshot?.state,
                confirmedState: st.snapshot?.state,
                siblings: siblings,
                now: nowProvider(),
                language: (source == .cliIPC || source == .cliStandalone) ? .en : nil
            )
        }

        var planned = buildPlan()
        if case .failure(.multiSplitConflict) = planned,
           source == .homeKit,
           unitStates[unitID]?.displayedState?.power != true {
            // 75 ms HomeKit Scene coalescing check (``): if Home.app sends u2(ON) just
            // before u1(OFF), wait briefly so u1(OFF) enters in-flight before we decide.
            let coalesceDelay: Duration = condenserReversalDwell >= .seconds(1) ? .milliseconds(75) : .milliseconds(25)
            try? await Task.sleep(for: coalesceDelay)
            guard !Task.isCancelled else {
                return (.failure(.externalOverrideDetected), false)
            }
            planned = buildPlan()
        }

        guard case .success(let plan) = planned else {
            if case .failure(let err) = planned {
                if case .unitUnreachable = err,
                   let unit = units.first(where: { $0.id == unitID }),
                   let st = unitStates[unitID],
                   (st.snapshot?.isPaired == true || isAirconIdLocallyPaired(unit.airconId)) {
                    let isEmergencyOffRequest: Bool = {
                        switch intent {
                        case .turnOff: return true
                        case .homeKitComposite(let active, _, _, _): return active == false
                        default: return false
                        }
                    }()
                    if isEmergencyOffRequest {
                        let gKey = groupKey(for: unit)
                        preemptGroupTransitionIfNeeded(forGroupKey: gKey)
                        let liveRes = await attemptLiveOfflineEmergencyOff(for: unit)
                        switch liveRes {
                        case .success:
                            if let status = conservativeUnitStatus(for: unitID) {
                                return (.success(status), false)
                            }
                        case .failure(let liveErr):
                            return (.failure(Self.mapConservativeWriteError(liveErr)), false)
                        }
                    }
                }
                return (.failure(err), false)
            }
            return (.failure(.unitUnreachable), false)
        }

        let effectiveImmediate: Bool = {
            if source == .cliIPC || source == .cliStandalone {
                return true
            }
            return plan.immediate
        }()

        if let alignedName = plan.alignedSiblingName, plan.alignedFromMode != nil {
            setNotice(L10n.format("conflict.auto_aligned", alignedName, plan.targetMode.localizedName), for: unitID)
        }

        let itemID = UUID()
        let writeOutcome: Result<ConservativeUnitStatus, ConservativeWriteError> = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                _ = self.enqueueMutationItem(unitID, itemID: itemID, immediate: effectiveImmediate, waiter: continuation, plan.mutate)
            }
        } onCancel: {
            guard !plan.isEmergencyOff else { return }
            Task { @MainActor [weak self] in
                self?.cancelQueuedConservativeMutation(unitID: unitID, itemID: itemID)
            }
        }
        return (writeOutcome, plan.requiresHomeKitRollbackEvent)
    }

    private func cancelQueuedConservativeMutation(unitID: UUID, itemID: UUID) {
        if cancelledMutationItemIDs.count > 128 {
            cancelledMutationItemIDs.removeAll()
        }
        cancelledMutationItemIDs.insert(itemID)

        if var staged = stagedDebounceMutations[unitID] {
            staged.removeAll { $0.id == itemID }
            if staged.isEmpty {
                stagedDebounceMutations.removeValue(forKey: unitID)
                debounceTasks[unitID]?.cancel()
                debounceTasks[unitID] = nil
            } else {
                stagedDebounceMutations[unitID] = staged
            }
        }

        if var ready = readyMutations[unitID] {
            ready.removeAll { $0.id == itemID }
            if ready.isEmpty {
                readyMutations.removeValue(forKey: unitID)
            } else {
                readyMutations[unitID] = ready
            }
        }

        if let unit = units.first(where: { $0.id == unitID }) {
            let gKey = groupKey(for: unit)
            if activeFlushItemIDs[unitID]?.contains(itemID) == true,
               let dwellTask = groupDwellTasks[gKey]?.removeValue(forKey: unitID) {
                dwellTask.cancel()
                if groupDwellTasks[gKey]?.isEmpty == true {
                    groupDwellTasks.removeValue(forKey: gKey)
                }
            }
        }

        if let confirmedState = unitStates[unitID]?.snapshot?.state {
            unitStates[unitID]?.displayedState = confirmedState
        }

        if let waiters = pendingMutationWaiters.removeValue(forKey: itemID) {
            for cont in waiters {
                cont.resume(returning: .failure(.externalOverrideDetected))
            }
        }
    }

    private func attemptLiveOfflineEmergencyOff(for unit: ACUnitConfig) async -> Result<UnitSnapshot, Error> {
        guard isHardwareAccessPermitted else {
            return .failure(ConservativeWriteError.unitUnreachable)
        }
        guard let client = clients[unit.id] else {
            return .failure(ConservativeWriteError.unitUnreachable)
        }
        do {
            let confirmed = try await client.applyChange { s in
                let wasDrying = !s.power && s.selfClean
                s.power = false
                if wasDrying {
                    s.selfClean = false
                }
            }
            guard isCurrentClient(client, for: unit.id) else {
                return .failure(UnitClientError.externalOverrideDetected)
            }
            let updatedConfig = await client.currentConfig()
            syncConfigIfNeeded(updatedConfig)
            syncPairedState(airconId: confirmed.airconId, isPaired: confirmed.isPaired)

            var viewState = unitStates[unit.id] ?? UnitViewState(config: updatedConfig)
            viewState.config = updatedConfig
            viewState.snapshot = confirmed
            viewState.displayedState = confirmed.state
            viewState.isReachable = true
            viewState.consecutiveFailures = 0
            viewState.lastError = nil
            viewState.reachabilityIssue = nil
            viewState.statusBanner = nil
            viewState.lastUpdated = confirmed.fetchedAt
            unitStates[unit.id] = viewState

            persistConfirmedUnitRuntimeState(confirmed.state, for: updatedConfig, airconId: confirmed.airconId)
            updateGroupCompressorHistory()
            updateGroupCycleReleaseHistory(confirmedGroupKey: groupKey(for: updatedConfig), confirmedState: confirmed.state)
            syncHomeKitBridgeSnapshot()
            return .success(confirmed)
        } catch {
            return .failure(error)
        }
    }

    public func executeConservativeAllOff() async -> [ConservativeAllOffUnitResult] {
        guard !requiresRiskDisclaimerAcceptance else {
            return units.map {
                ConservativeAllOffUnitResult(
                    unitID: $0.id,
                    name: $0.name,
                    status: "blocked",
                    changed: false,
                    skippedReadOnly: false,
                    failed: true,
                    errorMessage: StandaloneCLIRunner.disclaimerNotAcceptedMessage
                )
            }
        }
        // Preempt all active group transitions & reversal dwells immediately so Phase 2 can NEVER
        // wake up after `polarbar all-off` and turn any unit back ON!
        emergencyOffGeneration &+= 1
        for gKey in Array(activeGroupTransitions) {
            preemptGroupTransitionIfNeeded(forGroupKey: gKey)
        }
        for gKey in Array(groupTransitionTasks.keys) {
            preemptGroupTransitionIfNeeded(forGroupKey: gKey)
        }
        for gKey in Array(groupDwellTasks.keys) {
            preemptGroupTransitionIfNeeded(forGroupKey: gKey)
        }
        var results: [ConservativeAllOffUnitResult] = []
        await withTaskGroup(of: ConservativeAllOffUnitResult.self) { group in
            for unit in units {
                group.addTask { @MainActor [weak self] in
                    guard let self else {
                        return ConservativeAllOffUnitResult(unitID: unit.id, name: unit.name, status: "failed", changed: false, skippedReadOnly: false, failed: true, errorMessage: "Unavailable")
                    }
                    guard let st = self.unitStates[unit.id] else {
                        return ConservativeAllOffUnitResult(unitID: unit.id, name: unit.name, status: "offline", changed: false, skippedReadOnly: false, failed: true, errorMessage: "Unit uninitialized")
                    }
                    guard st.isReachable, let snap = st.snapshot else {
                        let isPaired = st.snapshot?.isPaired ?? self.isAirconIdLocallyPaired(unit.airconId)
                        let wasOn = (st.displayedState?.power == true)
                            || (st.snapshot?.state.power == true)
                            || (st.snapshot?.state.selfClean == true)
                            || (st.displayedState?.selfClean == true)
                            || (self.cachedRuntimeState.lastKnownPower(for: unit) == true)
                        if isPaired {
                            let res = await self.attemptLiveOfflineEmergencyOff(for: unit)
                            switch res {
                            case .success:
                                return ConservativeAllOffUnitResult(unitID: unit.id, name: unit.name, status: "off", changed: true, skippedReadOnly: false, failed: false)
                            case .failure(let err):
                                let livePowerStillOn = (await self.clients[unit.id]?.cachedSnapshot()?.state.power == true)
                                if !(err is UnitHTTPTransportError) || livePowerStillOn {
                                    let mapped = Self.mapConservativeWriteError(err)
                                    return ConservativeAllOffUnitResult(
                                        unitID: unit.id,
                                        name: unit.name,
                                        status: "failed",
                                        changed: false,
                                        skippedReadOnly: false,
                                        failed: true,
                                        errorMessage: mapped.cliMessage
                                    )
                                }
                            }
                        }
                        let shouldFailClosed = isPaired && wasOn
                        return ConservativeAllOffUnitResult(
                            unitID: unit.id,
                            name: unit.name,
                            status: shouldFailClosed ? "offline" : "offline (already off)",
                            changed: false,
                            skippedReadOnly: false,
                            failed: shouldFailClosed,
                            errorMessage: shouldFailClosed ? "Unit unreachable while last known ON" : nil
                        )
                    }
                    guard snap.isPaired else {
                        return ConservativeAllOffUnitResult(unitID: unit.id, name: unit.name, status: "skipped (read-only)", changed: false, skippedReadOnly: true, failed: false)
                    }
                    var isOnOrDrying = (st.displayedState?.power == true)
                        || snap.state.power
                        || snap.state.selfClean
                        || (st.displayedState?.selfClean == true)
                        || self.hasPendingWrites(for: unit.id)
                    if !isOnOrDrying {
                        // Re-poll live hardware before returning "already off" in case the unit was turned ON
                        // via physical wall IR remote or cloud app since the last background poll tick.
                        await self.refresh(unitID: unit.id)
                        if let refreshed = self.unitStates[unit.id] {
                            guard refreshed.isReachable, let freshSnap = refreshed.snapshot else {
                                let wasOn = self.cachedRuntimeState.lastKnownPower(for: unit) == true
                                return ConservativeAllOffUnitResult(
                                    unitID: unit.id,
                                    name: unit.name,
                                    status: wasOn ? "offline" : "offline (already off)",
                                    changed: false,
                                    skippedReadOnly: false,
                                    failed: wasOn,
                                    errorMessage: wasOn ? "Unit unreachable while last known ON" : nil
                                )
                            }
                            guard freshSnap.isPaired else {
                                return ConservativeAllOffUnitResult(unitID: unit.id, name: unit.name, status: "skipped (read-only)", changed: false, skippedReadOnly: true, failed: false)
                            }
                            isOnOrDrying = (refreshed.displayedState?.power == true)
                                || freshSnap.state.power
                                || freshSnap.state.selfClean
                                || (refreshed.displayedState?.selfClean == true)
                                || self.hasPendingWrites(for: unit.id)
                        }
                    }
                    if !isOnOrDrying {
                        return ConservativeAllOffUnitResult(unitID: unit.id, name: unit.name, status: "already off", changed: false, skippedReadOnly: false, failed: false)
                    }
                    let res = await self.executeConservativeIntent(.turnOff, for: unit.id, source: .cliIPC)
                    switch res {
                    case .success:
                        return ConservativeAllOffUnitResult(unitID: unit.id, name: unit.name, status: "off", changed: true, skippedReadOnly: false, failed: false)
                    case .failure(let err):
                        return ConservativeAllOffUnitResult(unitID: unit.id, name: unit.name, status: "failed", changed: false, skippedReadOnly: false, failed: true, errorMessage: err.cliMessage)
                    }
                }
            }
            for await item in group {
                results.append(item)
            }
        }
        let order = Dictionary(uniqueKeysWithValues: units.enumerated().map { ($0.element.id, $0.offset) })
        return results.sorted { (order[$0.unitID] ?? Int.max) < (order[$1.unitID] ?? Int.max) }
    }

    private func logIROverrideDiffIfNeeded(old: UnitSnapshot?, new: UnitSnapshot, unit: ACUnitConfig) {
        guard new.updatedBy?.lowercased() == "aircon",
              new.lockedForSeconds > 0,
              new.expires > (old?.expires ?? 0),
              let oldState = old?.state else {
            return
        }

        let newState = new.state
        var diffs: [String] = []
        if oldState.power != newState.power { diffs.append("power \(oldState.power)->\(newState.power)") }
        if oldState.mode != newState.mode { diffs.append("mode \(oldState.mode.logName)->\(newState.mode.logName)") }
        if oldState.presetTemp != newState.presetTemp { diffs.append("temp \(oldState.presetTemp)->\(newState.presetTemp)") }
        if oldState.airFlow != newState.airFlow { diffs.append("fan \(oldState.airFlow.logName)->\(newState.airFlow.logName)") }
        if oldState.windUD != newState.windUD { diffs.append("windUD \(oldState.windUD)->\(newState.windUD)") }
        if oldState.windLR != newState.windLR { diffs.append("windLR \(oldState.windLR)->\(newState.windLR)") }
        if oldState.entrust != newState.entrust { diffs.append("3d \(oldState.entrust)->\(newState.entrust)") }

        let summary = diffs.isEmpty ? "state refreshed (expires=\(new.expires))" : diffs.joined(separator: ", ")
        logger.info(
            category: "sync",
            unitHost: unit.host,
            message: "IR remote override on \(unit.name): \(summary)"
        )
    }

    // MARK: - Account Slot Pairing & TLS Certificate Reset (``, ``, `§11.3 #1`)

    public func pairUnit(_ id: UUID) async {
        guard isHardwareAccessPermitted else { return }
        guard let client = clients[id] else { return }
        let host = unitStates[id]?.config.host
        let name = unitStates[id]?.config.name ?? host ?? id.uuidString

        unitStates[id]?.isSyncing = true
        unitStates[id]?.lastError = nil
        unitStates[id]?.statusBanner = L10n.string("pairing.in_progress")
        logger.info(category: "pairing", unitHost: host, message: "User triggered Pair Now for \(name)")

        do {
            let verifiedSnapshot = try await client.pair(timezone: unitStates[id]?.snapshot?.timezone)
            guard isCurrentClient(client, for: id) else { return }
            let updatedConfig = await client.currentConfig()
            guard isCurrentClient(client, for: id) else { return }
            syncConfigIfNeeded(updatedConfig)
            syncPairedState(airconId: verifiedSnapshot.airconId, isPaired: verifiedSnapshot.isPaired)

            // Clear `isSyncing` BEFORE checking `hasPendingWrites(for:)` so `statusBanner`
            // never gets stuck showing "Kopplung läuft…" after pairing finishes (`§11.3 #1`).
            unitStates[id]?.isSyncing = false

            var viewState = unitStates[id] ?? UnitViewState(config: updatedConfig)
            viewState.config = updatedConfig
            viewState.snapshot = verifiedSnapshot
            viewState.isReachable = true
            viewState.consecutiveFailures = 0
            viewState.lastError = nil
            viewState.reachabilityIssue = nil
            viewState.lastUpdated = verifiedSnapshot.fetchedAt
            if !hasPendingWrites(for: id) {
                viewState.displayedState = verifiedSnapshot.state
                viewState.statusBanner = nil
            }
            unitStates[id] = viewState
            syncHomeKitBridgeSnapshot()
            logger.info(
                category: "pairing",
                unitHost: host,
                message: "Pair Now succeeded for \(name) (\(verifiedSnapshot.numOfAccount)/4 slots)"
            )
        } catch {
            guard isCurrentClient(client, for: id) else { return }
            unitStates[id]?.isSyncing = false
            unitStates[id]?.lastError = error.localizedDescription
            unitStates[id]?.statusBanner = error.localizedDescription
            logger.error(
                category: "pairing",
                unitHost: host,
                message: "Pair Now failed for \(name): \(error.localizedDescription)"
            )
        }
    }

    private func prepareUnitForUnpair(_ id: UUID) {
        if let unit = units.first(where: { $0.id == id }) {
            preemptGroupTransitionIfNeeded(forGroupKey: groupKey(for: unit))
        }
        debounceTasks[id]?.cancel()
        debounceTasks.removeValue(forKey: id)
        activeFlushTasks[id]?.cancel()
        activeFlushTasks.removeValue(forKey: id)
        inPlacePhase1OffTasks[id]?.cancel()
        inPlacePhase1OffTasks.removeValue(forKey: id)
        inPlaceReversingToCycle.removeValue(forKey: id)
        discardQueuedMutations(for: id, keepingEmergencyOff: false, error: .unitNotPaired)
        unitStates[id]?.isSyncing = true
    }

    public func unpairUnit(_ id: UUID) async {
        guard isHardwareAccessPermitted else { return }
        guard let client = clients[id] else { return }
        let host = unitStates[id]?.config.host
        let name = unitStates[id]?.config.name ?? host ?? id.uuidString

        prepareUnitForUnpair(id)
        unitStates[id]?.lastError = nil
        unitStates[id]?.statusBanner = L10n.string("pairing.unpairing_in_progress")
        logger.info(category: "pairing", unitHost: host, message: "User triggered Unpair This Mac for \(name)")

        do {
            try await client.unpair()
            guard isCurrentClient(client, for: id) else { return }
            let updatedConfig = await client.currentConfig()
            guard isCurrentClient(client, for: id) else { return }
            if !updatedConfig.airconId.isEmpty {
                syncPairedState(airconId: updatedConfig.airconId, isPaired: false)
            }
            if let cached = await client.cachedSnapshot() {
                guard isCurrentClient(client, for: id) else { return }
                unitStates[id]?.snapshot = cached
                unitStates[id]?.displayedState = cached.state
            }
            // Clear `isSyncing` BEFORE calling `refresh(unitID:)` so `statusBanner` resets cleanly (`§11.3 #1`).
            unitStates[id]?.isSyncing = false
            syncHomeKitBridgeSnapshot()
            await refresh(unitID: id)
            logger.info(category: "pairing", unitHost: host, message: "Unpair This Mac completed for \(name)")
        } catch {
            guard isCurrentClient(client, for: id) else { return }
            unitStates[id]?.isSyncing = false
            unitStates[id]?.lastError = error.localizedDescription
            unitStates[id]?.statusBanner = error.localizedDescription
            logger.error(
                category: "pairing",
                unitHost: host,
                message: "Unpair This Mac failed for \(name): \(error.localizedDescription)"
            )
        }
    }

    private static func isApplicationLevelHTTPError(_ err: UnitHTTPTransportError) -> Bool {
        if case .httpError = err { return true }
        return false
    }

    /// Unpairs this Mac's local slot first (freeing the hardware 1-of-4 slot) before removing the unit (``).
    ///
    /// Returns `true` if unpair+remove completed cleanly; returns `false` and populates
    /// `failedUnpairRemovalUnit` if `deleteAccountInfo` failed so the user can choose to cancel or force-remove.
    @discardableResult
    public func unpairAndRemoveUnit(_ id: UUID) async -> Bool {
        guard isHardwareAccessPermitted else { return false }
        if let client = clients[id] {
            prepareUnitForUnpair(id)
            do {
                try await client.unpair()
                guard isCurrentClient(client, for: id) else { return false }
            } catch {
                guard isCurrentClient(client, for: id) else { return false }
                unitStates[id]?.isSyncing = false
                logger.warning(
                    category: "pairing",
                    unitHost: unitStates[id]?.config.host,
                    message: "deleteAccountInfo before remove failed (prompting user before removing): \(error.localizedDescription)"
                )
                failedUnpairRemovalUnit = units.first(where: { $0.id == id })
                return false
            }
            let current = await client.currentConfig()
            guard isCurrentClient(client, for: id) else { return false }
            unitStates[id]?.isSyncing = false
            syncConfigIfNeeded(current)
            if !current.airconId.isEmpty {
                syncPairedState(airconId: current.airconId, isPaired: false)
            }
        }
        failedUnpairRemovalUnit = nil
        removeUnit(id)
        return true
    }

    /// Unpairs this Mac's local slot across all currently paired or locally tracked units (leaving foreign cloud slots untouched).
    @discardableResult
    public func unpairAllUnits() async -> (unpairedCount: Int, failedNames: [String]) {
        guard isHardwareAccessPermitted else { return (0, []) }
        var unpaired = 0
        var failed: [String] = []
        let snapshotUnits = units
        for unit in snapshotUnits {
            if unitStates[unit.id]?.snapshot == nil && unit.airconId.isEmpty {
                await refresh(unitID: unit.id)
            }
            let currentUnit = units.first(where: { $0.id == unit.id }) ?? unit
            let st = unitStates[unit.id]
            let shouldAttempt = (st?.snapshot?.isPaired == true) || isAirconIdLocallyPaired(currentUnit.airconId)
            guard shouldAttempt else { continue }
            guard let client = clients[unit.id] else {
                failed.append(currentUnit.name)
                continue
            }
            prepareUnitForUnpair(unit.id)
            do {
                try await client.unpair()
                let updated = await client.currentConfig()
                if isCurrentClient(client, for: unit.id) {
                    unitStates[unit.id]?.isSyncing = false
                    syncConfigIfNeeded(updated)
                }
                let resolvedAirconId = updated.airconId.isEmpty ? currentUnit.airconId : updated.airconId
                if !resolvedAirconId.isEmpty {
                    syncPairedState(airconId: resolvedAirconId, isPaired: false)
                }
                unpaired += 1
            } catch {
                if isCurrentClient(client, for: unit.id) {
                    unitStates[unit.id]?.isSyncing = false
                }
                failed.append(currentUnit.name)
            }
        }
        await refreshAll()
        syncHomeKitBridgeSnapshot()
        if failed.isEmpty {
            unpairAllFeedback = L10n.format("pairing.unpair_all_result_ok", unpaired)
        } else {
            unpairAllFeedback = L10n.format("pairing.unpair_all_result_partial", unpaired, failed.joined(separator: ", "))
        }
        return (unpaired, failed)
    }

    /// Clears the stored TOFU TLS leaf pin for `id` so a replaced certificate/module can be re-verified via ephemeral probe.
    public func trustNewCertificate(for id: UUID) async {
        guard isHardwareAccessPermitted else { return }
        guard let unit = units.first(where: { $0.id == id }) else { return }
        cancelPendingWritesAndPreemptGroup(for: unit, updated: unit)
        if !unit.airconId.isEmpty {
            identityStore.removeFingerprint(forKey: unit.airconId)
        }
        identityStore.removeFingerprint(forKey: "\(unit.host.lowercased()):\(unit.port)")
        UnitHTTPTransport.clearTLS13Preference(host: unit.host, port: unit.port)
        let isInitiallyPaired = !unit.airconId.isEmpty && pairedAirconIds.contains(unit.airconId.lowercased())
        clients[id] = makeClient(for: unit, initiallyPaired: isInitiallyPaired)
        unitStates[id]?.lastError = nil
        unitStates[id]?.reachabilityIssue = nil
        unitStates[id]?.statusBanner = nil
        logger.info(category: "app", unitHost: unit.host, message: "Cleared pinned TLS certificate for \(unit.name)")
        await refresh(unitID: id)
    }

    // MARK: - Diagnostics Helpers (`` Redacted Export)

    public func clearDiagnosticLogs() {
        #if DEBUG
        logger.clearBuffer()
        #endif
    }

    public func revealLogFileInFinder() {
        #if DEBUG
        let logURL = logger.logFileURL
        if FileManager.default.fileExists(atPath: logURL.path) {
            NSWorkspace.shared.activateFileViewerSelecting([logURL])
        } else {
            NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: logger.logDirectoryURL.path)
        }
        #endif
    }

    /// Replaces the current user's home directory prefix with `~` so exported diagnostics never leak macOS usernames.
    public static func redactHomePath(_ raw: String, homePath: String = FileManager.default.homeDirectoryForCurrentUser.path) -> String {
        let normalizedHome = homePath.hasSuffix("/") ? String(homePath.dropLast()) : homePath
        guard !normalizedHome.isEmpty, normalizedHome != "/" else { return raw }
        return raw.replacingOccurrences(of: normalizedHome, with: "~")
    }

    /// Masks credentials in UI/diagnostics keeping a 4-char prefix only for tokens `>= 12` chars (``).
    public func maskedCredential(_ raw: String) -> String {
        let trimmed = logger.sanitizedReportText(raw).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        if trimmed.contains("[REDACTED]") {
            return trimmed
        }
        return trimmed.count >= 12 ? "\(String(trimmed.prefix(4)))…[REDACTED]" : "[REDACTED]"
    }

    public func buildDiagnosticsReport() -> String {
        #if !DEBUG
        return ""
        #else
        let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.9.0"
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        func sanitizeCodeSpan(_ raw: String) -> String {
            Self.redactHomePath(logger.sanitizedReportText(raw)).replacingOccurrences(of: "`", with: "'")
        }

        var lines: [String] = []
        lines.append("# PolarBar Diagnostics Report")
        lines.append("- Generated: \(iso.string(from: nowProvider()))")
        lines.append("- App Version: \(appVersion)")
        lines.append("- operatorId: `\(sanitizeCodeSpan(maskedCredential(operatorId)))`")
        lines.append("- deviceId: `\(sanitizeCodeSpan(maskedCredential(deviceId)))`")
        lines.append("- Config File: `\(sanitizeCodeSpan(configStore.fileURL.path))`")
        lines.append("- Log File: `\(sanitizeCodeSpan(logger.logFileURL.path))`")
        lines.append("")
        lines.append("## Units")

        for unit in units {
            let st = unitStates[unit.id]
            let safeName = sanitizeCodeSpan(unit.name)
            let safeScheme = sanitizeCodeSpan(unit.scheme)
            let safeHost = sanitizeCodeSpan(unit.host)
            let safeGroup = sanitizeCodeSpan(unit.outdoorGroupID)
            let maskedAirconId = unit.airconId.isEmpty ? "unknown" : sanitizeCodeSpan(maskedCredential(unit.airconId))
            let maxSlots = ACConnectorRegistry.shared.connector(for: unit.connectorID).pairingModel.maxSlots ?? 4
            lines.append("### \(safeName) (`\(safeScheme)://\(safeHost):\(unit.port)`, group `\(safeGroup)`)")
            lines.append("- airconId: `\(maskedAirconId)`")
            lines.append("- reachable: \(st?.isReachable == true)")
            if let snap = st?.snapshot {
                let redactedRemotes = snap.remoteList.map { maskedCredential($0) }
                let safeUpdatedBy: String = {
                    guard let updated = snap.updatedBy else { return "nil" }
                    let trimmed = logger.sanitizedReportText(updated).trimmingCharacters(in: .whitespacesAndNewlines)
                    let lower = trimmed.lowercased()
                    if trimmed.isEmpty || lower == "local" || lower == "aircon" || lower == "nil" {
                        return trimmed.isEmpty ? "nil" : trimmed
                    }
                    return maskedCredential(trimmed)
                }()
                lines.append("- paired: \(snap.isPaired) (\(snap.numOfAccount)/\(maxSlots) slots)")
                lines.append("- lockedForSeconds: \(snap.lockedForSeconds) (updatedBy: \(safeUpdatedBy))")
                let fwType = logger.sanitizedReportText(snap.firmType ?? "?")
                let wVer = logger.sanitizedReportText(snap.wirelessFirmVer ?? "?")
                let mVer = logger.sanitizedReportText(snap.mcuFirmVer ?? "?")
                lines.append("- firmware: \(fwType) wireless=\(wVer) mcu=\(mVer)")
                lines.append("- remoteList: \(redactedRemotes)")
            }
            if let err = st?.lastError {
                lines.append("- lastError: \(Self.redactHomePath(logger.sanitizedReportText(err)))")
            }
            lines.append("")
        }

        lines.append("## Recent Logs (Last 80)")
        lines.append("```")
        for entry in diagnosticLogs.suffix(80) {
            let hostTag = entry.unitHost.map { " [\(sanitizeCodeSpan($0))]" } ?? ""
            lines.append("\(iso.string(from: entry.timestamp)) [\(entry.level.tag)] [\(sanitizeCodeSpan(entry.category))]\(hostTag) \(sanitizeCodeSpan(entry.message))")
            if let wire = entry.wirePayload {
                for wireLine in wire.components(separatedBy: "\n") {
                    lines.append("  | \(sanitizeCodeSpan(wireLine))")
                }
            }
        }
        lines.append("```")
        return lines.joined(separator: "\n")
        #endif
    }

    // MARK: - Unit CRUD, Duplicate Prevention & Identity Reset (``, ``)

    /// Returns `true` if `candidate` conflicts with another configured `(host, port)` endpoint (``).
    public func hasDuplicateEndpoint(host: String, port: Int, excluding unitID: UUID? = nil) -> Bool {
        let normalizedHost = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return units.contains { existing in
            if let unitID, existing.id == unitID { return false }
            return existing.host.lowercased() == normalizedHost && existing.port == port
        }
    }

    /// Returns `true` if `airconId` (non-empty) is already assigned to another configured unit (``).
    public func hasDuplicateAirconId(_ airconId: String, excluding unitID: UUID? = nil) -> Bool {
        let normalized = airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalized.isEmpty else { return false }
        return units.contains { existing in
            if let unitID, existing.id == unitID { return false }
            return existing.airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == normalized
        }
    }

    @discardableResult
    public func addDiscoveredUnit(_ config: ACUnitConfig, tlsFingerprint: String?) -> Bool {
        guard addUnit(config) else { return false }
        if config.scheme == "https",
           let fp = tlsFingerprint,
           !fp.isEmpty,
           !config.airconId.isEmpty {
            identityStore.storeFingerprint(fp, forKey: config.airconId)
        }
        return true
    }

    @discardableResult
    public func addUnit(_ config: ACUnitConfig) -> Bool {
        guard isHardwareAccessPermitted else { return false }
        guard !hasDuplicateEndpoint(host: config.host, port: config.port) else {
            logger.warning(
                category: "app",
                unitHost: config.host,
                message: "Blocked duplicate endpoint \(config.host):\(config.port)"
            )
            return false
        }
        guard !hasDuplicateAirconId(config.airconId) else {
            logger.warning(
                category: "app",
                unitHost: config.host,
                message: "Blocked duplicate airconId \(config.airconId)"
            )
            return false
        }

        if !config.airconId.isEmpty {
            logger.registerSensitiveLiteral(config.airconId)
        }
        let wasEmpty = units.isEmpty
        units.append(config)
        unitStates[config.id] = UnitViewState(config: config)
        let isInitiallyPaired = !config.airconId.isEmpty && pairedAirconIds.contains(config.airconId.lowercased())
        clients[config.id] = makeClient(for: config, initiallyPaired: isInitiallyPaired)
        persistAppConfigIfAllowed()
        syncHomeKitBridgeSnapshot()
        logger.info(category: "app", unitHost: config.host, message: "Added unit \(config.name) (\(config.scheme)://\(config.host):\(config.port))")
        if wasEmpty && autoStartPolling {
            restartPollingLoop()
        } else if autoStartPolling {
            Task { await refresh(unitID: config.id) }
        }
        return true
    }

    @discardableResult
    public func updateUnit(_ config: ACUnitConfig) -> Bool {
        guard isHardwareAccessPermitted else { return false }
        guard let idx = units.firstIndex(where: { $0.id == config.id }) else { return false }
        guard !hasDuplicateEndpoint(host: config.host, port: config.port, excluding: config.id) else {
            return false
        }
        guard !hasDuplicateAirconId(config.airconId, excluding: config.id) else {
            return false
        }

        let previous = units[idx]
        var updated = config
        let endpointChanged = previous.host.caseInsensitiveCompare(config.host) != .orderedSame
            || previous.port != config.port
            || previous.scheme.caseInsensitiveCompare(config.scheme) != .orderedSame
        let groupChanged = previous.normalizedOutdoorGroupID != updated.normalizedOutdoorGroupID

        if endpointChanged || groupChanged {
            // Preempt active group transitions on host/group edits so Phase 2 cannot write stale topology (``).
            preemptGroupTransitionIfNeeded(forGroupKey: groupKey(for: previous))
            preemptGroupTransitionIfNeeded(forGroupKey: groupKey(for: updated))
        }

        if endpointChanged {
            // Reset per-endpoint airconId association whenever host/port/scheme changes (``, ``).
            // Keep `IdentityStore.pairedAirconIds` intact so reverting a host typo restores pairing without 4/4 lockout (§11.1 #2).
            let previousAirconStillReferenced = !previous.airconId.isEmpty && units.contains {
                $0.id != config.id && $0.airconId.caseInsensitiveCompare(previous.airconId) == .orderedSame
            }
            if !previous.airconId.isEmpty && !previousAirconStillReferenced {
                identityStore.removeFingerprint(forKey: previous.airconId)
            }
            identityStore.removeFingerprint(forKey: "\(previous.host.lowercased()):\(previous.port)")
            UnitHTTPTransport.clearTLS13Preference(host: previous.host, port: previous.port)
            UnitHTTPTransport.clearTLS13Preference(host: updated.host, port: updated.port)
            updated.airconId = ""
            pendingHostChanges.removeValue(forKey: config.id)

            pendingClientConfigSyncTasks[config.id]?.cancel()
            pendingClientConfigSyncTasks.removeValue(forKey: config.id)
            debounceTasks[config.id]?.cancel()
            debounceTasks.removeValue(forKey: config.id)
            activeFlushTasks[config.id]?.cancel()
            activeFlushTasks.removeValue(forKey: config.id)
            discardQueuedMutations(for: config.id, keepingEmergencyOff: false, error: .externalOverrideDetected)

            clients[config.id] = makeClient(for: updated, initiallyPaired: false)
            unitStates[config.id] = UnitViewState(config: updated)
        } else {
            if updated.airconId.isEmpty && !previous.airconId.isEmpty {
                updated.airconId = previous.airconId
            }
            unitStates[config.id]?.config = updated
        }

        units[idx] = updated
        persistAppConfigIfAllowed()
        syncHomeKitBridgeSnapshot()
        logger.info(category: "app", unitHost: updated.host, message: "Updated unit \(updated.name) (\(updated.scheme)://\(updated.host):\(updated.port))")

        if endpointChanged {
            if autoStartPolling {
                Task { await refresh(unitID: config.id) }
            }
        } else if let client = clients[config.id] {
            let unitID = config.id
            let token = (pendingClientConfigSyncTokens[unitID] ?? 0) &+ 1
            pendingClientConfigSyncTokens[unitID] = token
            pendingClientConfigSyncTasks[unitID]?.cancel()
            pendingClientConfigSyncTasks[unitID] = Task { @MainActor [weak self] in
                await client.updateConfig(updated)
                guard let self else { return }
                if self.pendingClientConfigSyncTokens[unitID] == token {
                    self.pendingClientConfigSyncTasks.removeValue(forKey: unitID)
                }
                guard !Task.isCancelled else { return }
                if self.autoStartPolling {
                    await self.refresh(unitID: unitID)
                }
            }
        }
        return true
    }

    public func removeUnit(_ id: UUID, recordUndo: Bool = true) {
        guard isHardwareAccessPermitted else { return }
        let removed = units.first(where: { $0.id == id })
        if let removed {
            // Preempt any in-flight condenser transition touching the removed unit's group (``).
            preemptGroupTransitionIfNeeded(forGroupKey: groupKey(for: removed))
        }
        pendingClientConfigSyncTasks[id]?.cancel()
        pendingClientConfigSyncTasks.removeValue(forKey: id)
        pendingClientConfigSyncTokens.removeValue(forKey: id)
        debounceTasks[id]?.cancel()
        debounceTasks.removeValue(forKey: id)
        activeFlushTasks[id]?.cancel()
        activeFlushTasks.removeValue(forKey: id)
        discardQueuedMutations(for: id, keepingEmergencyOff: false, error: .externalOverrideDetected)
        clients.removeValue(forKey: id)
        unitStates.removeValue(forKey: id)
        pendingHostChanges.removeValue(forKey: id)
        units.removeAll { $0.id == id }

        if let removed {
            var savedPin: String?
            if !removed.airconId.isEmpty {
                savedPin = identityStore.expectedFingerprint(forKey: removed.airconId)
            }
            if savedPin == nil {
                savedPin = identityStore.expectedFingerprint(forKey: "\(removed.host.lowercased()):\(removed.port)")
            }

            let airconStillUsed = !removed.airconId.isEmpty && units.contains {
                $0.airconId.caseInsensitiveCompare(removed.airconId) == .orderedSame
            }
            if !removed.airconId.isEmpty && !airconStillUsed {
                identityStore.removeFingerprint(forKey: removed.airconId)
            }
            identityStore.removeFingerprint(forKey: "\(removed.host.lowercased()):\(removed.port)")
            UnitHTTPTransport.clearTLS13Preference(host: removed.host, port: removed.port)

            if recordUndo {
                removedUnitUndoToken &+= 1
                let token = removedUnitUndoToken
                recentlyRemovedUnit = removed
                recentlyRemovedUnitPin = savedPin
                removedUnitUndoTask?.cancel()
                removedUnitUndoTask = Task { @MainActor [weak self] in
                    try? await Task.sleep(for: .seconds(8))
                    guard !Task.isCancelled, let self, self.removedUnitUndoToken == token else { return }
                    self.recentlyRemovedUnit = nil
                    self.recentlyRemovedUnitPin = nil
                }
            } else {
                recentlyRemovedUnitPin = nil
            }
            logger.info(category: "app", unitHost: removed.host, message: "Removed unit \(removed.name)")
        }

        if units.isEmpty {
            pollingTask?.cancel()
            pollingTask = nil
        }
        persistAppConfigIfAllowed()
        syncHomeKitBridgeSnapshot()
    }

    /// Restores the most recently removed unit (and its TOFU TLS pin, ``, ``) within the 8-second Undo window.
    public func undoLastRemovedUnit() {
        guard isHardwareAccessPermitted else { return }
        guard let unit = recentlyRemovedUnit else { return }
        let savedPin = recentlyRemovedUnitPin
        removedUnitUndoTask?.cancel()
        removedUnitUndoTask = nil
        recentlyRemovedUnit = nil
        recentlyRemovedUnitPin = nil
        // Restore TOFU pin BEFORE calling addUnit(unit) so immediate refresh sees the expected pin (``).
        let pinKey = unit.airconId.isEmpty
            ? "\(unit.host.lowercased()):\(unit.port)"
            : unit.airconId
        if unit.scheme == "https", let savedPin, !savedPin.isEmpty {
            identityStore.storeFingerprint(savedPin, forKey: pinKey)
        }
        if !addUnit(unit), unit.scheme == "https", let savedPin, !savedPin.isEmpty {
            identityStore.removeFingerprint(forKey: pinKey)
        }
    }

    public func dismissRecentlyRemovedUnit() {
        guard isHardwareAccessPermitted else { return }
        removedUnitUndoTask?.cancel()
        removedUnitUndoTask = nil
        recentlyRemovedUnit = nil
        recentlyRemovedUnitPin = nil
    }

    private func syncConfigIfNeeded(_ updated: ACUnitConfig) {
        if !updated.airconId.isEmpty {
            logger.registerSensitiveLiteral(updated.airconId)
        }
        guard let idx = units.firstIndex(where: { $0.id == updated.id }),
              units[idx] != updated else { return }
        units[idx] = updated
        persistAppConfigIfAllowed()
        syncHomeKitBridgeSnapshot()
    }

    private func syncPairedState(airconId: String, isPaired: Bool) {
        let normalized = airconId.trimmingCharacters(in: .whitespaces).lowercased()
        guard !normalized.isEmpty else { return }
        let wasPaired = pairedAirconIds.contains(normalized)
        if isPaired && !wasPaired {
            pairedAirconIds.insert(normalized)
            identityStore.setPairedAirconIds(pairedAirconIds)
        } else if !isPaired && wasPaired {
            pairedAirconIds.remove(normalized)
            identityStore.setPairedAirconIds(pairedAirconIds)
        }
    }

    // MARK: - Authenticated DHCP Drift Discovery & User Approval (``, ``, ``)

    public func startNetworkDiscovery(origin: DiscoveryOrigin = .onboarding) {
        guard isHardwareAccessPermitted, !isScanningNetwork else { return }
        if origin != .background && !isCustomDiscoverySubnetValid {
            return
        }
        activeDiscoveryOrigin = origin
        isScanningNetwork = true
        discoveredUnits = []
        discoveryTask?.cancel()
        discoveryTask = Task { [weak self] in
            await self?.runNetworkDiscovery()
        }
    }

    public func startNetworkDiscoveryAndWait(origin: DiscoveryOrigin = .onboarding) async {
        guard isHardwareAccessPermitted, !isScanningNetwork else { return }
        if origin != .background && !isCustomDiscoverySubnetValid {
            return
        }
        activeDiscoveryOrigin = origin
        isScanningNetwork = true
        discoveredUnits = []
        let task = Task<Void, Never> { [weak self] in
            await self?.runNetworkDiscovery()
        }
        discoveryTask = task
        await task.value
    }

    /// Stops active discovery unless `origin` belongs to a different window than the active scan.
    /// Closing or pressing Stop in Settings also cancels a `.background` DHCP auto-heal scan (``).
    public func stopNetworkDiscovery(origin: DiscoveryOrigin? = nil) {
        if let origin, let active = activeDiscoveryOrigin, active != origin {
            let allowSettingsStopBackground = (origin == .settings && active == .background)
            if !allowSettingsStopBackground {
                return
            }
        }
        discoveryTask?.cancel()
        discoveryTask = nil
        activeDiscoveryOrigin = nil
        isScanningNetwork = false
    }

    private func runNetworkDiscovery() async {
        defer {
            isScanningNetwork = false
            activeDiscoveryOrigin = nil
        }
        // Exclude configured non-IP hostnames AND non-failing configured IP literals (``, ``);
        // actively failing IP literals (`isReachable == false && consecutiveFailures > 0`) are probed so
        // multi-unit `.50 <-> .51` DHCP swaps can heal cleanly.
        let excludedHosts = Set(units.compactMap { unit -> String? in
            if !EndpointSecurityValidator.isIPAddressLiteral(unit.host) {
                return unit.host.lowercased()
            }
            let st = unitStates[unit.id]
            if st == nil || st?.isReachable == true || st?.consecutiveFailures == 0 {
                return unit.host.lowercased()
            }
            return nil
        })
        let found: [DiscoveredDevice]
        let trimmedCustomSubnet = customDiscoverySubnet.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveSubnet: String? = {
            if !trimmedCustomSubnet.isEmpty && Self.isValidDiscoverySubnetInput(trimmedCustomSubnet) {
                return trimmedCustomSubnet
            }
            if activeDiscoveryOrigin == .background {
                // Include failing configured RFC-1918 `/24` unit subnet on background DHCP heal across VLANs.
                if let failingHost = units.first(where: {
                    !$0.airconId.isEmpty
                        && (unitStates[$0.id]?.consecutiveFailures ?? 0) >= 3
                        && EndpointSecurityValidator.isValidDiscoveryLANHost($0.host)
                })?.host {
                    let parts = failingHost.split(separator: ".")
                    if parts.count == 4 {
                        return "\(parts[0]).\(parts[1]).\(parts[2]).0/24"
                    }
                }
            }
            return nil
        }()
        if hasCustomDiscoveryHandler {
            found = await discoveryHandler(excludedHosts, "", "")
        } else {
            var aggregated: [DiscoveredDevice] = []
            for connector in ACConnectorRegistry.shared.registeredConnectors {
                let discovered = await connector.discoverDevices(
                    excludedReachableHosts: excludedHosts,
                    customSubnetPrefix: effectiveSubnet,
                    port: nil,
                    pinStore: identityStore,
                    logger: logger
                )
                aggregated.append(contentsOf: discovered)
            }
            found = aggregated
        }
        guard !Task.isCancelled, isHardwareAccessPermitted else { return }
        await reconcileDiscoveredDevices(found)
    }

    private static func isValidDiscoverySubnetInput(_ input: String) -> Bool {
        NetworkDiscoveryService.enumerateCustomSubnet24Candidates(input) != nil
    }

    private func reconcileDiscoveredDevices(_ found: [DiscoveredDevice]) async {
        // Filter to valid RFC 1918 LAN hosts (non-subnet-boundary) with valid airconId (``, ``).
        let validFound = found.filter { device in
            guard (try? EndpointSecurityValidator.validateAirconId(device.airconId)) != nil else {
                return false
            }
            guard EndpointSecurityValidator.isValidDiscoveryLANHost(device.host),
                  !NetworkDiscoveryService.isActiveLocalSubnetBoundaryAddress(device.host) else {
                logger.warning(
                    category: "app",
                    unitHost: device.host,
                    message: "Ignored discovery host '\(device.host)' outside private RFC 1918 LAN"
                )
                return false
            }
            return true
        }
        discoveredUnits = validFound

        let byAirconID = Dictionary(grouping: validFound) { $0.airconId.lowercased() }

        // Pass 1 (``): compute TOFU-verified DHCP moves as an atomic batch so multi-unit
        // `.50 <-> .51` swaps succeed while preserving `.local`/DNS hostnames.
        struct VerifiedMove {
            let unitID: UUID
            let newHost: String
        }
        var proposedMoves: [UUID: VerifiedMove] = [:]
        var handledIDs = Set<UUID>()

        for existing in units {
            guard !existing.airconId.isEmpty else { continue }
            let normalizedID = existing.airconId.lowercased()
            let samePortCandidates = (byAirconID[normalizedID] ?? []).filter { $0.port == existing.port }
            guard !samePortCandidates.isEmpty else { continue }

            if let sameHostMatch = samePortCandidates.first(where: { $0.host.caseInsensitiveCompare(existing.host) == .orderedSame }) {
                handledIDs.insert(existing.id)
                if existing.scheme == "http",
                   sameHostMatch.scheme == "https",
                   unitStates[existing.id]?.isReachable != true {
                    pendingHostChanges[existing.id] = PendingHostChange(
                        unitID: existing.id,
                        unitName: existing.name,
                        oldHost: existing.host,
                        newHost: sameHostMatch.host,
                        port: existing.port,
                        scheme: "https",
                        tlsFingerprint: sameHostMatch.tlsFingerprint,
                        tlsFingerprintMismatch: false,
                        expectedFingerprintPrefix: nil,
                        actualFingerprintPrefix: nil
                    )
                    logger.info(
                        category: "app",
                        unitHost: sameHostMatch.host,
                        message: "Queued same-IP HTTP->HTTPS upgrade approval for \(existing.name) at \(sameHostMatch.host):\(existing.port)"
                    )
                } else {
                    pendingHostChanges.removeValue(forKey: existing.id)
                }
                continue
            }

            // Preserve non-IP `.local`/DNS hostnames (``).
            guard EndpointSecurityValidator.isIPAddressLiteral(existing.host) else { continue }
            guard existing.scheme == "https",
                  let storedPin = identityStore.expectedFingerprint(forKey: existing.airconId),
                  !storedPin.isEmpty,
                  let verifiedMatch = samePortCandidates.first(where: { candidate in
                      candidate.scheme == "https"
                          && (candidate.tlsFingerprint?.isEmpty == false)
                          && storedPin.caseInsensitiveCompare(candidate.tlsFingerprint!) == .orderedSame
                  }) else {
                continue
            }
            proposedMoves[existing.id] = VerifiedMove(unitID: existing.id, newHost: verifiedMatch.host)
        }

        if !proposedMoves.isEmpty {
            // Check post-move `(host, port)` uniqueness across all units (``).
            var endpointOwners: [String: [UUID]] = [:]
            for unit in units {
                let targetHost = proposedMoves[unit.id]?.newHost ?? unit.host
                let key = "\(targetHost.lowercased()):\(unit.port)"
                endpointOwners[key, default: []].append(unit.id)
            }
            let validMoveIDs = proposedMoves.keys.filter { uid in
                guard let move = proposedMoves[uid],
                      let unit = units.first(where: { $0.id == uid }) else { return false }
                let key = "\(move.newHost.lowercased()):\(unit.port)"
                return endpointOwners[key]?.count == 1
            }

            var appliedAnyMove = false
            for unitID in validMoveIDs {
                guard let move = proposedMoves[unitID],
                      let currentIdx = units.firstIndex(where: { $0.id == unitID }) else { continue }
                let existing = units[currentIdx]
                var updated = existing
                updated.host = move.newHost
                cancelPendingWritesAndPreemptGroup(for: existing, updated: updated)
                units[currentIdx] = updated
                unitStates[updated.id]?.config = updated
                pendingHostChanges.removeValue(forKey: updated.id)
                handledIDs.insert(updated.id)
                await clients[updated.id]?.updateConfig(updated)
                setNotice(L10n.format("notice.ip_updated", move.newHost), for: updated.id)
                logger.info(
                    category: "app",
                    unitHost: move.newHost,
                    message: "Authenticated DHCP drift auto-healed \(updated.name) (airconId=\(updated.airconId)) -> \(move.newHost):\(updated.port)"
                )
                appliedAnyMove = true
            }
            if appliedAnyMove {
                persistAppConfigIfAllowed()
            }
        }

        // Pass 2: unverified / non-TOFU candidates for remaining units.
        let unitIDs = units.map(\.id)
        for unitID in unitIDs {
            guard !handledIDs.contains(unitID),
                  let initialIdx = units.firstIndex(where: { $0.id == unitID }) else { continue }
            let existing = units[initialIdx]
            guard !existing.airconId.isEmpty else { continue }
            let normalizedID = existing.airconId.lowercased()
            let samePortCandidates = (byAirconID[normalizedID] ?? []).filter { $0.port == existing.port }
            guard !samePortCandidates.isEmpty else { continue }

            let validCandidates = samePortCandidates.filter {
                !hasDuplicateEndpoint(host: $0.host, port: $0.port, excluding: existing.id)
            }
            guard !validCandidates.isEmpty else { continue }

            // Online phishing suppression (``, `§6.1 #4`): never queue an unverified
            // PendingHostChange while the configured unit is actively reachable on its current IP.
            guard unitStates[existing.id]?.isReachable != true else {
                continue
            }

            // Offline unverified candidate: refuse HTTPS -> HTTP downgrade and surface any pin mismatch.
            guard let candidate = validCandidates.first(where: {
                !(existing.scheme == "https" && $0.scheme != "https")
            }) else {
                continue
            }

            let storedPin = (existing.scheme == "https")
                ? identityStore.expectedFingerprint(forKey: existing.airconId)
                : nil
            let isMismatch: Bool
            let expectedPrefix: String?
            let actualPrefix: String?
            if existing.scheme == "https", let storedPin, !storedPin.isEmpty {
                let actualFP = candidate.tlsFingerprint ?? ""
                isMismatch = storedPin.caseInsensitiveCompare(actualFP) != .orderedSame
                expectedPrefix = isMismatch ? String(storedPin.prefix(12)) : nil
                actualPrefix = isMismatch ? (actualFP.isEmpty ? "none" : String(actualFP.prefix(12))) : nil
            } else {
                isMismatch = false
                expectedPrefix = nil
                actualPrefix = nil
            }

            let pending = PendingHostChange(
                unitID: existing.id,
                unitName: existing.name,
                oldHost: existing.host,
                newHost: candidate.host,
                port: existing.port,
                scheme: candidate.scheme == "https" ? "https" : existing.scheme,
                tlsFingerprint: candidate.tlsFingerprint,
                tlsFingerprintMismatch: isMismatch,
                expectedFingerprintPrefix: expectedPrefix,
                actualFingerprintPrefix: actualPrefix
            )
            pendingHostChanges[existing.id] = pending
            logger.warning(
                category: "app",
                unitHost: candidate.host,
                message: "Pending user confirmation for unverified IP change on \(existing.name): \(existing.host) -> \(candidate.host) (certMismatch=\(isMismatch))"
            )
        }
    }

    /// Applies a pending unauthenticated IP or same-IP HTTP->HTTPS change explicitly approved by the user (``, ``).
    public func approvePendingHostChange(for unitID: UUID) async {
        guard isHardwareAccessPermitted else { return }
        guard let pending = pendingHostChanges.removeValue(forKey: unitID),
              let idx = units.firstIndex(where: { $0.id == unitID }) else {
            return
        }
        let existing = units[idx]
        guard !(existing.scheme == "https" && pending.scheme != "https") else {
            return
        }
        let hostChanged = pending.newHost.caseInsensitiveCompare(existing.host) != .orderedSame
        if hostChanged && hasDuplicateEndpoint(host: pending.newHost, port: pending.port, excluding: unitID) {
            return
        }
        var updated = existing
        updated.host = pending.newHost
        if pending.scheme == "https" {
            updated.scheme = "https"
        }
        cancelPendingWritesAndPreemptGroup(for: existing, updated: updated)
        UnitHTTPTransport.clearTLS13Preference(host: existing.host, port: existing.port)
        UnitHTTPTransport.clearTLS13Preference(host: updated.host, port: updated.port)
        units[idx] = updated
        unitStates[unitID]?.config = updated
        if updated.scheme == "https", let fp = pending.tlsFingerprint, !fp.isEmpty, !updated.airconId.isEmpty {
            identityStore.storeFingerprint(fp, forKey: updated.airconId)
        }
        await clients[unitID]?.updateConfig(updated)
        persistAppConfigIfAllowed()
        setNotice(L10n.format("notice.ip_updated", pending.newHost), for: unitID)
        await refresh(unitID: unitID)
    }

    /// Applies a discovered IP onto an existing unit matching `airconId` (``):
    /// refuses `https -> http` downgrades, port changes, `airconId` mismatches, and
    /// routes conflicting TLS fingerprints into `pendingHostChanges` for explicit review.
    public func applyDiscoveredHost(_ device: DiscoveredDevice, for unitID: UUID) async {
        guard isHardwareAccessPermitted else { return }
        guard EndpointSecurityValidator.isValidDiscoveryLANHost(device.host),
              !NetworkDiscoveryService.isActiveLocalSubnetBoundaryAddress(device.host),
              (try? EndpointSecurityValidator.validateAirconId(device.airconId)) != nil,
              let idx = units.firstIndex(where: { $0.id == unitID }) else {
            return
        }
        let existing = units[idx]
        guard !existing.airconId.isEmpty,
              existing.airconId.caseInsensitiveCompare(device.airconId) == .orderedSame,
              device.port == existing.port,
              !hasDuplicateEndpoint(host: device.host, port: device.port, excluding: unitID) else {
            return
        }

        // Security invariant (``): never silently downgrade an HTTPS unit to HTTP.
        if existing.scheme == "https" && device.scheme != "https" {
            setNotice(L10n.format("dhcp.refused_http_downgrade", existing.name), for: unitID)
            logger.warning(
                category: "app",
                unitHost: device.host,
                message: "Refused HTTPS->HTTP downgrade during discovery adoption for \(existing.name)"
            )
            return
        }

        // Security invariant (``): never silently overwrite a mismatched TOFU TLS pin.
        if existing.scheme == "https",
           let storedPin = identityStore.expectedFingerprint(forKey: existing.airconId),
           !storedPin.isEmpty,
           storedPin.caseInsensitiveCompare(device.tlsFingerprint ?? "") != .orderedSame {
            let expectedPrefix = String(storedPin.prefix(12))
            let actualFP = device.tlsFingerprint ?? ""
            let actualPrefix = actualFP.isEmpty ? "none" : String(actualFP.prefix(12))
            pendingHostChanges[unitID] = PendingHostChange(
                unitID: unitID,
                unitName: existing.name,
                oldHost: existing.host,
                newHost: device.host,
                port: existing.port,
                tlsFingerprint: device.tlsFingerprint,
                tlsFingerprintMismatch: true,
                expectedFingerprintPrefix: expectedPrefix,
                actualFingerprintPrefix: actualPrefix
            )
            setNotice(L10n.format("dhcp.cert_mismatch_warning", expectedPrefix, actualPrefix), for: unitID)
            logger.warning(
                category: "app",
                unitHost: device.host,
                message: "Routed mismatched TLS certificate during IP adoption for \(existing.name) to PendingHostChange"
            )
            return
        }

        var updated = existing
        updated.host = device.host
        cancelPendingWritesAndPreemptGroup(for: existing, updated: updated)
        UnitHTTPTransport.clearTLS13Preference(host: existing.host, port: existing.port)
        UnitHTTPTransport.clearTLS13Preference(host: updated.host, port: updated.port)
        units[idx] = updated
        unitStates[unitID]?.config = updated
        pendingHostChanges.removeValue(forKey: unitID)
        if updated.scheme == "https",
           let fp = device.tlsFingerprint,
           !fp.isEmpty,
           !updated.airconId.isEmpty {
            identityStore.storeFingerprint(fp, forKey: updated.airconId)
        }
        await clients[unitID]?.updateConfig(updated)
        persistAppConfigIfAllowed()
        setNotice(L10n.format("notice.ip_updated", device.host), for: unitID)
        await refresh(unitID: unitID)
    }

    /// Cancels in-flight writes and preempts group transitions before applying a host change (``).
    private func cancelPendingWritesAndPreemptGroup(for previous: ACUnitConfig, updated: ACUnitConfig) {
        preemptGroupTransitionIfNeeded(forGroupKey: groupKey(for: previous))
        preemptGroupTransitionIfNeeded(forGroupKey: groupKey(for: updated))
        debounceTasks[previous.id]?.cancel()
        debounceTasks.removeValue(forKey: previous.id)
        activeFlushTasks[previous.id]?.cancel()
        activeFlushTasks.removeValue(forKey: previous.id)
        discardQueuedMutations(for: previous.id, keepingEmergencyOff: false, error: .externalOverrideDetected)
        unitStates[previous.id]?.isSyncing = false
    }

    /// Dismisses a pending IP-change prompt without changing the unit's configured host.
    public func dismissPendingHostChange(for unitID: UUID) {
        guard isHardwareAccessPermitted else { return }
        pendingHostChanges.removeValue(forKey: unitID)
    }

    private func checkBackgroundDHCPHeal() {
        let needsHeal = units.contains { unit in
            !unit.airconId.isEmpty && (unitStates[unit.id]?.consecutiveFailures ?? 0) >= 3
        }
        guard needsHeal else { return }

        let now = nowProvider()
        if let lastAttempt = lastAutoHealAttempt, now.timeIntervalSince(lastAttempt) < 600 {
            return
        }
        lastAutoHealAttempt = now
        logger.info(category: "app", message: "Triggering background DHCP drift discovery")
        startNetworkDiscovery(origin: .background)
    }

    // MARK: - HomeKit HAP-IP R2 Bridge Coordinator

    private func makeHAPDatabaseSnapshot() -> HAPDatabaseSnapshot {
        let bridgeState = try? pairingStore.loadOrCreate()
        return HAPDatabaseSnapshot(
            units: conservativeUnitStatuses(),
            outdoorSensors: homeKitExposeOutdoorSensors ? outdoorGroupSensorStatuses() : [],
            bridgeDeviceID: bridgeState?.bridgeDeviceID ?? "02:00:00:00:00:01",
            bridgeSerial: bridgeState?.bridgeSerial ?? "PB-BRIDGE-0001"
        )
    }

    private func syncHomeKitBridgeSnapshot() {
        guard let hapBridgeServer else { return }
        hapBridgeServer.updateSnapshot(makeHAPDatabaseSnapshot())
        applyHAPRuntimeInfo(hapBridgeServer.currentRuntimeInfo())
        if let state = try? pairingStore.loadOrCreate() {
            homeKitOutdoorDisplayNamesByKey = state.outdoorDisplayNamesByKey
        }
    }

    private func refreshPublishedHomeKitMetadataAndSecrets(allowCreate: Bool = true) {
        let stateOpt: HAPBridgeState? = allowCreate
            ? (try? pairingStore.loadOrCreate())
            : pairingStore.loadExistingIfPresent()
        guard let state = stateOpt else { return }
        let setupURI = HAPSetupPayload.setupURI(setupCode: state.setupCode, setupID: state.setupID)
        homeKitSetupCode = state.setupCode
        homeKitSetupID = state.setupID
        homeKitSetupURI = setupURI
        homeKitPairedControllerCount = state.pairings.count
        homeKitConfigurationNumber = state.configurationNumber
        homeKitOutdoorDisplayNamesByKey = state.outdoorDisplayNamesByKey

        // Register HomeKit secrets & PINs with zero-prefix scrubbing (``).
        logger.registerOpaqueSecretLiteral(state.setupCode)
        logger.registerOpaqueSecretLiteral(setupURI)
        logger.registerOpaqueSecretLiteral(state.bridgeSecretBase64)
        logger.registerOpaqueSecretLiteral(state.accessoryLTSKBase64)
    }

    private func applyHAPRuntimeInfo(_ info: HAPBridgeServer.HAPBridgeRuntimeInfo) {
        homeKitListeningPort = info.listeningPort
        homeKitPairedControllerCount = info.pairedControllerCount
        homeKitConnectedControllerCount = info.connectedControllerCount
        homeKitConfigurationNumber = info.configurationNumber
        homeKitSetupCode = info.setupCode
        homeKitSetupURI = info.setupURI
        homeKitSetupID = info.setupID
        sleepAssertionManager.updateHomeKitSleepAssertion(
            homeKitEnabled: homeKitEnabled,
            preventSleep: preventSleepWhenHomeKitActive,
            hasInstanceLock: appInstanceLock != nil && !appInstanceLockBlocked,
            isHomeKitBound: homeKitListeningPort != nil
        )
    }

    private func ensureHAPBridgeServer() -> HAPBridgeServer {
        if let existing = hapBridgeServer {
            return existing
        }
        let server = HAPBridgeServer(
            pairingStore: pairingStore,
            initialSnapshot: makeHAPDatabaseSnapshot(),
            writeExecutor: { [weak self] cmd in
                guard let self else {
                    return HAPWriteExecutionResult(hapStatus: .serviceCommunicationFailure, requiresRollbackEvent: false)
                }
                return await self.executeHomeKitWriteCommand(cmd)
            },
            identifyHandler: { [weak self] aid in
                Task { @MainActor [weak self] in
                    self?.handleHomeKitIdentify(aid: aid)
                }
            },
            stateObserver: { [weak self] info in
                Task { @MainActor [weak self] in
                    self?.applyHAPRuntimeInfo(info)
                }
            }
        )
        hapBridgeServer = server
        return server
    }

    private func executeHomeKitWriteCommand(_ cmd: HAPUnitWriteCommand) async -> HAPWriteExecutionResult {
        let detailed = await executeConservativeIntentDetailed(cmd.intent, for: cmd.unitID, source: .homeKit)
        syncHomeKitBridgeSnapshot()
        switch detailed.outcome {
        case .success:
            return HAPWriteExecutionResult(hapStatus: .success, requiresRollbackEvent: detailed.requiresRollbackEvent)
        case .failure(let err):
            let code = HAPStatusCode(rawValue: err.hapStatusCode) ?? .serviceCommunicationFailure
            return HAPWriteExecutionResult(hapStatus: code, requiresRollbackEvent: true)
        }
    }

    /// Returns all bridged HomeKit accessories (`aid >= 2`) in the exact `GET /accessories` order
    /// presented during Apple Home's multi-accessory setup flow.
    public func bridgedHomeKitAccessories() -> [HomeKitBridgedAccessoryInfo] {
        let unitStatuses = conservativeUnitStatuses()
        let outdoorStatuses = homeKitExposeOutdoorSensors ? outdoorGroupSensorStatuses() : []
        var items: [HomeKitBridgedAccessoryInfo] = []
        items.reserveCapacity(unitStatuses.count + outdoorStatuses.count)
        var orderIndex = 1

        for unit in unitStatuses {
            guard let aid = try? pairingStore.aid(forUnitID: unit.id) else { continue }
            items.append(
                HomeKitBridgedAccessoryInfo(
                    aid: aid,
                    setupOrderIndex: orderIndex,
                    name: unit.name,
                    kind: unit.isPaired ? .indoorHeaterCooler(unitID: unit.id) : .indoorTempSensor(unitID: unit.id)
                )
            )
            orderIndex += 1
        }
        for sensor in outdoorStatuses {
            guard let aid = try? pairingStore.aid(forOutdoorGroupKey: sensor.groupKey) else { continue }
            let displayName = homeKitOutdoorDisplayNamesByKey[sensor.groupKey] ?? sensor.defaultDisplayName
            items.append(
                HomeKitBridgedAccessoryInfo(
                    aid: aid,
                    setupOrderIndex: orderIndex,
                    name: displayName,
                    kind: .outdoorTempSensor(groupKey: sensor.groupKey)
                )
            )
            orderIndex += 1
        }
        return items
    }

    /// Surfaces a visual spotlight across HomeKit Settings, Dashboard, and Menu Bar Popover (plus a
    /// gentle macOS chime) whenever the user taps "Identify" (`iid = 2`) in Apple Home.
    public func handleHomeKitIdentify(
        aid: UInt64,
        playSound: Bool = true,
        autoClearAfter: Duration = .seconds(12)
    ) {
        let resolved: HomeKitBridgedAccessoryInfo
        if aid == 1 {
            resolved = HomeKitBridgedAccessoryInfo(
                aid: 1,
                setupOrderIndex: nil,
                name: HAPAccessoryDatabase.bridgeModel,
                kind: .bridge
            )
        } else if let match = bridgedHomeKitAccessories().first(where: { $0.aid == aid }) {
            resolved = match
        } else {
            resolved = HomeKitBridgedAccessoryInfo(
                aid: aid,
                setupOrderIndex: nil,
                name: "\(HAPAccessoryDatabase.bridgeModel) #\(aid)",
                kind: .bridge
            )
        }

        logger.info(
            category: "homekit",
            message: "HomeKit Identify triggered for aid=\(aid) (\(resolved.name))"
        )
        activeHomeKitIdentify = resolved

        if enableLocalServices && playSound {
            (NSSound(named: NSSound.Name("Glass")) ?? NSSound(named: NSSound.Name("Ping")))?.play()
        }

        homeKitIdentifyClearTask?.cancel()
        homeKitIdentifyClearTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: autoClearAfter)
            guard !Task.isCancelled, let self, self.activeHomeKitIdentify == resolved else { return }
            self.activeHomeKitIdentify = nil
        }
    }

    public func dismissHomeKitIdentify() {
        homeKitIdentifyClearTask?.cancel()
        homeKitIdentifyClearTask = nil
        activeHomeKitIdentify = nil
    }

    private func updateHomeKitLifecycle() {
        guard enableLocalServices, appInstanceLock != nil else {
            sleepAssertionManager.updateHomeKitSleepAssertion(
                homeKitEnabled: false,
                preventSleep: false,
                hasInstanceLock: false,
                isHomeKitBound: false
            )
            return
        }
        if homeKitEnabled && !appInstanceLockBlocked && !requiresRiskDisclaimerAcceptance {
            restartHomeKitBridge()
        } else {
            homeKitIdentifyClearTask?.cancel()
            homeKitIdentifyClearTask = nil
            activeHomeKitIdentify = nil
            hapLifecycleTask?.cancel()
            hapLifecycleTask = nil
            hapBridgeServer?.stop()
            homeKitListeningPort = nil
            homeKitConnectedControllerCount = 0
        }
        sleepAssertionManager.updateHomeKitSleepAssertion(
            homeKitEnabled: homeKitEnabled,
            preventSleep: preventSleepWhenHomeKitActive,
            hasInstanceLock: appInstanceLock != nil && !appInstanceLockBlocked,
            isHomeKitBound: homeKitListeningPort != nil
        )
    }

    private func restartHomeKitBridge() {
        hapLifecycleTask?.cancel()
        let port = homeKitPort
        let server = ensureHAPBridgeServer()
        homeKitStatusError = nil
        hapLifecycleTask = Task { @MainActor [weak self] in
            do {
                _ = try await server.start(configuredPort: port)
                guard let self, !Task.isCancelled else { return }
                self.applyHAPRuntimeInfo(server.currentRuntimeInfo())
                self.syncHomeKitBridgeSnapshot()
            } catch {
                guard let self, !Task.isCancelled else { return }
                self.homeKitListeningPort = nil
                self.homeKitStatusError = error.localizedDescription
                self.sleepAssertionManager.updateHomeKitSleepAssertion(
                    homeKitEnabled: self.homeKitEnabled,
                    preventSleep: self.preventSleepWhenHomeKitActive,
                    hasInstanceLock: self.appInstanceLock != nil && !self.appInstanceLockBlocked,
                    isHomeKitBound: false
                )
                self.logger.error(category: "homekit", message: "HomeKit bridge start failed: \(error.localizedDescription)")
            }
        }
    }

    private func installWakeAndNetworkObservers() {
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if self.homeKitEnabled && !self.requiresRiskDisclaimerAcceptance {
                    await self.hapBridgeServer?.handleWakeOrNetworkChange(configuredPort: self.homeKitPort)
                }
                if !self.units.isEmpty && self.isHardwareAccessPermitted {
                    await self.refreshAll()
                }
            }
        }

        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard path.status == .satisfied else { return }
            Task { @MainActor [weak self] in
                guard let self else { return }
                if self.homeKitEnabled && !self.requiresRiskDisclaimerAcceptance {
                    await self.hapBridgeServer?.handleWakeOrNetworkChange(configuredPort: self.homeKitPort)
                }
            }
        }
        monitor.start(queue: DispatchQueue(label: "io.github.kepz62.polarbar.nwpath"))
        pathMonitor = monitor
    }

    /// Resets all Apple Home pairings, rotates bridge keys/PIN/setupID, and restarts Bonjour (``, `§5.1`).
    public func resetHomeKitPairings() {
        guard isHardwareAccessPermitted else { return }
        do {
            if let server = hapBridgeServer {
                _ = try server.resetPairings()
                refreshPublishedHomeKitMetadataAndSecrets()
                applyHAPRuntimeInfo(server.currentRuntimeInfo())
            } else {
                _ = try pairingStore.resetHomeKitPairings()
                refreshPublishedHomeKitMetadataAndSecrets()
            }
            logger.info(category: "homekit", message: "HomeKit pairings reset and fresh setup credentials generated")
        } catch {
            homeKitStatusError = error.localizedDescription
            logger.error(category: "homekit", message: "Failed resetting HomeKit pairings: \(error.localizedDescription)")
        }
    }

    /// Stops local HAP/IPC/sleep services and cancels all background tasks BEFORE releasing `app.lock` (``).
    public func shutdownLocalServices() {
        localServicesTask?.cancel()
        localServicesTask = nil
        hapLifecycleTask?.cancel()
        hapLifecycleTask = nil
        pollingTask?.cancel()
        pollingTask = nil
        discoveryTask?.cancel()
        discoveryTask = nil
        removedUnitUndoTask?.cancel()
        removedUnitUndoTask = nil
        recentlyRemovedUnit = nil
        recentlyRemovedUnitPin = nil
        for task in debounceTasks.values { task.cancel() }
        debounceTasks.removeAll()
        for task in activeFlushTasks.values { task.cancel() }
        activeFlushTasks.removeAll()
        for taskMap in groupDwellTasks.values {
            for task in taskMap.values { task.cancel() }
        }
        groupDwellTasks.removeAll()
        for task in groupTransitionTasks.values { task.cancel() }
        groupTransitionTasks.removeAll()
        for task in pendingClientConfigSyncTasks.values { task.cancel() }
        pendingClientConfigSyncTasks.removeAll()
        pendingClientConfigSyncTokens.removeAll()
        for task in inPlacePhase1OffTasks.values { task.cancel() }
        inPlacePhase1OffTasks.removeAll()
        inPlaceReversingToCycle.removeAll()
        discardAllPendingWaiters(error: .externalOverrideDetected)

        pathMonitor?.cancel()
        pathMonitor = nil
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
            self.wakeObserver = nil
        }
        if let terminateObserver {
            NotificationCenter.default.removeObserver(terminateObserver)
            self.terminateObserver = nil
        }

        hapBridgeServer?.stop()
        homeKitListeningPort = nil
        homeKitConnectedControllerCount = 0
        controlIPCServer?.stop()
        controlIPCServer = nil
        sleepAssertionManager.shutdown()
        appInstanceLock?.release()
        appInstanceLock = nil
    }

    private func discardAllPendingWaiters(error: ConservativeWriteError) {
        stagedDebounceMutations.removeAll()
        readyMutations.removeAll()
        let pending = pendingMutationWaiters
        pendingMutationWaiters.removeAll()
        for waiters in pending.values {
            for cont in waiters {
                cont.resume(returning: .failure(error))
            }
        }
    }

    private func seedRuntimeState(_ loadedRuntime: SharedHVACRuntimeState, for currentUnits: [ACUnitConfig]) {
        cachedRuntimeState = loadedRuntime
        let now = nowProvider()
        lastCompressorStopAtByGroup.removeAll()
        for (gKey, _) in loadedRuntime.lastCompressorStopAtByGroup {
            if let clamped = loadedRuntime.clampedCompressorStopDate(forGroup: gKey, now: now) {
                lastCompressorStopAtByGroup[gKey] = clamped
            }
        }
        lastCycleReleaseByGroup = loadedRuntime.lastCycleReleaseByGroup
        wasGroupCompressorRunning.removeAll()
        let grouped = Dictionary(grouping: currentUnits) { groupKey(for: $0) }
        for (gKey, members) in grouped {
            if members.contains(where: { loadedRuntime.lastKnownCompressorRunning(for: $0) == true }) {
                wasGroupCompressorRunning[gKey] = true
            }
        }
    }

    private func reloadStoresAfterLockAcquisition() {
        identityStore.invalidateCache()
        let freshIdentity = identityStore.loadOrCreate()
        operatorId = freshIdentity.operatorId
        deviceId = freshIdentity.deviceId
        pairedAirconIds = Set(freshIdentity.pairedAirconIds.map { $0.lowercased() })
        identityRecoveryNotice = identityStore.recoveryNotice
        logger.registerSensitiveLiteral(freshIdentity.operatorId)
        logger.registerSensitiveLiteral(freshIdentity.deviceId)

        pairingStore.invalidateCache()
        refreshPublishedHomeKitMetadataAndSecrets()

        if let loadedRuntime = try? runtimeStore.load() {
            seedRuntimeState(loadedRuntime, for: units)
        }

        if let reloadedConfig = try? configStore.load() {
            // Clear existing clients so rebuildClientsAndStates seeds fresh ownLockUntil & identity.
            clients.removeAll()
            applyLoadedConfiguration(reloadedConfig)
            if let loadedRuntime = try? runtimeStore.load() {
                seedRuntimeState(loadedRuntime, for: reloadedConfig.units)
            }
        }
    }

    private func startLocalServicesCoordinator() {
        let stateDirectoryURL = configStore.fileURL.deletingLastPathComponent()
        terminateObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            if Thread.isMainThread {
                MainActor.assumeIsolated {
                    self?.shutdownLocalServices()
                }
            } else {
                DispatchQueue.main.sync {
                    MainActor.assumeIsolated {
                        self?.shutdownLocalServices()
                    }
                }
            }
        }

        localServicesTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let deadline = ContinuousClock.now + self.appLockAcquireTimeout
            var acquiredLock: AppInstanceLock?

            while !Task.isCancelled {
                if let candidate = try? AppInstanceLock.acquireBlockingOrTry(stateDirectoryURL: stateDirectoryURL) {
                    acquiredLock = candidate
                    break
                }
                if ContinuousClock.now >= deadline {
                    break
                }
                try? await Task.sleep(for: .milliseconds(100))
            }

            guard !Task.isCancelled else {
                acquiredLock?.release()
                return
            }

            guard let heldLock = acquiredLock else {
                self.appInstanceLockBlocked = true
                self.sleepAssertionManager.shutdown()
                self.logger.warning(
                    category: "app",
                    message: "Another PolarBar instance holds app.lock after timeout; skipping control.sock, HomeKit, and LAN polling."
                )
                return
            }

            self.appInstanceLock = heldLock
            self.appInstanceLockBlocked = false
            self.sleepAssertionManager.activateAppNapPrevention()
            self.reloadStoresAfterLockAcquisition()

            let ipcServer = ControlIPCServer(stateDirectoryURL: stateDirectoryURL) { [weak self] request in
                guard let self else {
                    return ControlIPCResponse(exitCode: 1, errorMessage: "Service unavailable")
                }
                return await self.handleControlIPCRequest(request)
            }
            do {
                try ipcServer.start()
                self.controlIPCServer = ipcServer
            } catch {
                self.logger.error(category: "ipc", message: "Failed starting control.sock IPC server: \(error.localizedDescription)")
            }

            self.installWakeAndNetworkObservers()
            self.updateHomeKitLifecycle()
            if !self.requiresRiskDisclaimerAcceptance {
                if self.configLoadError == nil && self.units.isEmpty {
                    self.startNetworkDiscovery(origin: .onboarding)
                }
                if self.autoStartPolling && !self.units.isEmpty {
                    self.restartPollingLoop()
                }
            }
        }
    }

    internal func handleControlIPCRequestForTesting(_ request: ControlIPCRequest) async -> ControlIPCResponse {
        await handleControlIPCRequest(request)
    }

    private func resolveIPCUnit(
        unitQuery: String,
        rawUnitQuery: String?
    ) -> Result<ACUnitConfig, CLIArgumentParser.UnitResolutionError> {
        let primary = CLIArgumentParser.resolveUnit(query: unitQuery, configuredUnits: units)
        if case .success = primary {
            return primary
        }
        if let rawUnitQuery, rawUnitQuery != unitQuery {
            return CLIArgumentParser.resolveUnit(query: rawUnitQuery, configuredUnits: units)
        }
        return primary
    }

    private func handleControlIPCRequest(_ request: ControlIPCRequest) async -> ControlIPCResponse {
        let didReloadConfig = reloadConfigIfModifiedExternally()
        if requiresRiskDisclaimerAcceptance {
            return ControlIPCResponse(
                exitCode: 77,
                errorMessage: StandaloneCLIRunner.disclaimerNotAcceptedMessage
            )
        }
        switch request.command {
        case .status:
            if lastGlobalRefresh == nil {
                await refreshAll()
            } else if didReloadConfig {
                let unpolledIDs = units.filter { unitStates[$0.id]?.lastUpdated == nil }.map(\.id)
                if !unpolledIDs.isEmpty {
                    await withTaskGroup(of: Void.self) { group in
                        for uid in unpolledIDs {
                            group.addTask { [weak self] in
                                await self?.refresh(unitID: uid)
                            }
                        }
                    }
                }
            }
            if let query = request.unitQuery {
                switch resolveIPCUnit(unitQuery: query, rawUnitQuery: request.rawUnitQuery) {
                case .success(let matched):
                    let list = conservativeUnitStatus(for: matched.id).map { [$0] } ?? []
                    let targetSensorGroupKey = matched.isStandaloneGroup
                        ? "standalone:\(matched.id.uuidString.lowercased())"
                        : "group:\(matched.normalizedOutdoorGroupID)"
                    let filteredSensors = outdoorGroupSensorStatuses().filter { $0.groupKey == targetSensorGroupKey }
                    return ControlIPCResponse(
                        exitCode: 0,
                        unitStatuses: list,
                        outdoorSensors: filteredSensors
                    )
                case .failure(let err):
                    return ControlIPCResponse(exitCode: 64, errorMessage: err.message)
                }
            }
            return ControlIPCResponse(
                exitCode: 0,
                unitStatuses: conservativeUnitStatuses(),
                outdoorSensors: outdoorGroupSensorStatuses()
            )

        case .allOff:
            let results = await executeConservativeAllOff()
            let anyFailed = results.contains { $0.failed }
            return ControlIPCResponse(
                exitCode: anyFailed ? 1 : 0,
                allOffResults: results,
                errorMessage: anyFailed ? "One or more units failed to turn off." : nil
            )

        case .on, .off, .heat, .cool, .temp:
            if lastGlobalRefresh == nil {
                await refreshAll()
            }
            guard let query = request.unitQuery else {
                return ControlIPCResponse(exitCode: 64, errorMessage: "Missing <unit> selector.")
            }
            let target: ACUnitConfig
            switch resolveIPCUnit(unitQuery: query, rawUnitQuery: request.rawUnitQuery) {
            case .success(let matched):
                target = matched
            case .failure(let err):
                return ControlIPCResponse(exitCode: 64, errorMessage: err.message)
            }

            if didReloadConfig {
                var idsToRefresh: [UUID] = []
                if unitStates[target.id]?.lastUpdated == nil {
                    idsToRefresh.append(target.id)
                }
                if !target.isStandaloneGroup {
                    let gID = target.normalizedOutdoorGroupID
                    for sibling in units where sibling.id != target.id && !sibling.isStandaloneGroup && sibling.normalizedOutdoorGroupID == gID {
                        if unitStates[sibling.id]?.lastUpdated == nil {
                            idsToRefresh.append(sibling.id)
                        }
                    }
                }
                if !idsToRefresh.isEmpty {
                    await withTaskGroup(of: Void.self) { group in
                        for uid in idsToRefresh {
                            group.addTask { [weak self] in
                                await self?.refresh(unitID: uid)
                            }
                        }
                    }
                }
            }

            let intent: ConservativeClimateIntent
            switch request.command {
            case .on: intent = .turnOn
            case .off: intent = .turnOff
            case .heat: intent = .setMode(.heat, tempCelsius: request.tempCelsius)
            case .cool: intent = .setMode(.cool, tempCelsius: request.tempCelsius)
            case .temp:
                guard let t = request.tempCelsius else {
                    return ControlIPCResponse(exitCode: 64, errorMessage: "Missing temperature value.")
                }
                intent = .setTemperature(t)
            case .status, .allOff:
                return ControlIPCResponse(exitCode: 64, errorMessage: "Unsupported command.")
            }

            let res = await executeConservativeIntent(intent, for: target.id, source: .cliIPC)
            syncHomeKitBridgeSnapshot()
            switch res {
            case .success(let status):
                return ControlIPCResponse(exitCode: 0, updatedUnit: status)
            case .failure(let err):
                return ControlIPCResponse(exitCode: err.cliExitCode, errorMessage: err.cliMessage)
            }
        }
    }

    /// Starts the real loopback/LAN `HAPBridgeServer` synchronously for integration testing.
    public func startHomeKitBridgeForTesting() async throws {
        let server = ensureHAPBridgeServer()
        _ = try await server.start(configuredPort: homeKitPort)
        applyHAPRuntimeInfo(server.currentRuntimeInfo())
        syncHomeKitBridgeSnapshot()
    }

    /// Stops `HAPBridgeServer` cleanly after integration testing.
    public func stopHomeKitBridgeForTesting() {
        hapLifecycleTask?.cancel()
        hapLifecycleTask = nil
        hapBridgeServer?.stop()
        homeKitListeningPort = nil
        homeKitConnectedControllerCount = 0
    }
}
