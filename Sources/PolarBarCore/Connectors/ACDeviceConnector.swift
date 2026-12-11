// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ACDeviceConnector.swift — Modular AC Device Connector & Capability Contracts
//
// Decouples PolarBar's generic climate planner, SwiftUI presentation/views,
// Apple HomeKit HAP bridge, and `polarbar` CLI from device-specific wire
// protocols, ports, binary bitmasks, and controller pairing mechanisms.
//
// Adding support for another local-LAN AC family requires implementing
// `ACDeviceConnector` and `ACUnitSessionProtocol` under `Connectors/<Name>/`
// and registering the connector in `ACConnectorRegistry`.
// ============================================================================

import Foundation

/// Pairing mechanism used by an AC connector family.
public enum ACPairingModel: Equatable, Codable, Sendable {
    /// Device accepts local LAN commands without account registration.
    case none
    /// Device maintains a fixed-size hardware controller slot table (e.g., 4 slots).
    case slotBased(maxSlots: Int)
    /// Device authenticates via a single local token or API key.
    case tokenBased

    /// Maximum concurrent controller slots if slot-bounded, otherwise `nil`.
    public var maxSlots: Int? {
        if case .slotBased(let count) = self {
            return count
        }
        return nil
    }
}

/// Dynamic hardware and protocol capabilities reported by a connector for a unit.
public struct ACUnitCapabilities: Equatable, Codable, Sendable {
    public let supportedModes: [ACMode]
    public let supportedFanSpeeds: [FanSpeed]
    public let verticalVaneCount: Int
    public let horizontalVaneCount: Int
    public let supports3DAuto: Bool
    public let supportsSelfClean: Bool
    public let supportsFrostProtection: Bool
    public let supportsVacantMode: Bool
    public let pairingModel: ACPairingModel
    public let hasWriteLeaseLock: Bool
    public let reportsCycleEnergy: Bool
    public let reportsOutdoorTemp: Bool
    public let standardSetpointRange: ClosedRange<Double>
    public let setpointStepCelsius: Double
    public let minimumRequestSpacingMilliseconds: Int
    public let compressorProtectionDwellSeconds: Int
    public let crossCycleReversalDwellSeconds: Double

    public var supportsVerticalVane: Bool { verticalVaneCount > 0 }
    public var supportsHorizontalVane: Bool { horizontalVaneCount > 0 }

    public init(
        supportedModes: [ACMode] = ACMode.uiOrder,
        supportedFanSpeeds: [FanSpeed] = FanSpeed.allCases,
        verticalVaneCount: Int = 4,
        horizontalVaneCount: Int = 7,
        supports3DAuto: Bool = true,
        supportsSelfClean: Bool = true,
        supportsFrostProtection: Bool = true,
        supportsVacantMode: Bool = true,
        pairingModel: ACPairingModel = .slotBased(maxSlots: 4),
        hasWriteLeaseLock: Bool = true,
        reportsCycleEnergy: Bool = true,
        reportsOutdoorTemp: Bool = true,
        standardSetpointRange: ClosedRange<Double> = 18.0...30.0,
        setpointStepCelsius: Double = 0.5,
        minimumRequestSpacingMilliseconds: Int = 1100,
        compressorProtectionDwellSeconds: Int = 180,
        crossCycleReversalDwellSeconds: Double = 4.0
    ) {
        self.supportedModes = supportedModes
        self.supportedFanSpeeds = supportedFanSpeeds
        self.verticalVaneCount = max(0, verticalVaneCount)
        self.horizontalVaneCount = max(0, horizontalVaneCount)
        self.supports3DAuto = supports3DAuto && horizontalVaneCount > 0
        self.supportsSelfClean = supportsSelfClean
        self.supportsFrostProtection = supportsFrostProtection
        self.supportsVacantMode = supportsVacantMode
        self.pairingModel = pairingModel
        self.hasWriteLeaseLock = hasWriteLeaseLock
        self.reportsCycleEnergy = reportsCycleEnergy
        self.reportsOutdoorTemp = reportsOutdoorTemp
        self.standardSetpointRange = standardSetpointRange
        self.setpointStepCelsius = setpointStepCelsius
        self.minimumRequestSpacingMilliseconds = max(0, minimumRequestSpacingMilliseconds)
        self.compressorProtectionDwellSeconds = max(0, compressorProtectionDwellSeconds)
        self.crossCycleReversalDwellSeconds = max(0, crossCycleReversalDwellSeconds)
    }
}

/// Per-unit serialized session contract implemented by connector actors.
public protocol ACUnitSessionProtocol: Actor {
    func currentConfig() -> ACUnitConfig
    func cachedSnapshot() -> UnitSnapshot?
    func updateConfig(_ newConfig: ACUnitConfig) async
    func fetchStatus() async throws -> UnitSnapshot
    @discardableResult
    func pair(timezone: String?) async throws -> UnitSnapshot
    func unpair() async throws
    func applyChange(_ mutate: @escaping @Sendable (inout ACState) -> Void) async throws -> UnitSnapshot
    func applyMutations(_ mutations: [@Sendable (inout ACState) -> Void]) async throws -> UnitSnapshot
}

/// Pluggable device connector encapsulating a local-network AC protocol family.
public protocol ACDeviceConnector: Sendable {
    /// Stable kebab-case identifier persisted in `ACUnitConfig.connectorID`.
    var id: String { get }
    /// Human-readable connector title for Settings and Unit Editor UI.
    var displayName: String { get }
    /// Default TCP/UDP port used by this AC protocol family.
    var defaultPort: Int { get }
    /// Default transport scheme (`"https"` or `"http"`).
    var defaultScheme: String { get }
    /// Pairing model enforced by hardware using this connector.
    var pairingModel: ACPairingModel { get }

    /// Derives unit capabilities from the latest decoded `ACState` (or safe defaults before first poll).
    func capabilities(for state: ACState?) -> ACUnitCapabilities

    /// Creates a serialized per-unit session actor for `config`.
    func makeSession(
        config: ACUnitConfig,
        operatorId: String,
        deviceId: String,
        initiallyPaired: Bool,
        initialOwnLockUntil: Int?,
        transport: UnitHTTPTransportProtocol?,
        pinStore: TLSPinStore?,
        knownPairedAirconIDsProvider: (@Sendable () -> Set<String>)?,
        minInterval: Duration?,
        nowProvider: @escaping @Sendable () -> Date,
        onOwnLockUpdated: (@Sendable (Int, String, String, Int) -> Void)?,
        logger: DiagnosticLogger
    ) -> any ACUnitSessionProtocol

    /// Discovers compatible devices on the local LAN and optional custom RFC-1918 `/24` subnet.
    func discoverDevices(
        excludedReachableHosts: Set<String>,
        customSubnetPrefix: String?,
        port: Int?,
        pinStore: TLSPinStore?,
        logger: DiagnosticLogger
    ) async -> [DiscoveredDevice]

    /// External protocol, firmware, and hardware-safety references credited by this connector.
    var sourceAttributions: [SourceAttribution] { get }
}

public extension ACDeviceConnector {
    var sourceAttributions: [SourceAttribution] { [] }
}

/// Thread-safe registry of available `ACDeviceConnector` implementations.
public final class ACConnectorRegistry: @unchecked Sendable {
    public static let defaultConnectorID = LocalRACConnector.connectorIdentifier
    public static let shared = ACConnectorRegistry()

    private let lock = NSLock()
    private var connectorsByID: [String: any ACDeviceConnector]
    private var orderedIDs: [String]

    public init(connectors: [any ACDeviceConnector] = [LocalRACConnector()]) {
        var dict: [String: any ACDeviceConnector] = [:]
        var order: [String] = []
        for c in connectors {
            let key = c.id.lowercased()
            if dict[key] == nil {
                order.append(key)
            }
            dict[key] = c
        }
        self.connectorsByID = dict
        self.orderedIDs = order
    }

    /// Registers or replaces a device connector at runtime or in tests.
    public func register(_ connector: any ACDeviceConnector) {
        let key = connector.id.lowercased()
        lock.withLock {
            if connectorsByID[key] == nil {
                orderedIDs.append(key)
            }
            connectorsByID[key] = connector
        }
    }

    /// All registered connectors in deterministic registration order.
    public var registeredConnectors: [any ACDeviceConnector] {
        lock.withLock {
            orderedIDs.compactMap { connectorsByID[$0] }
        }
    }

    /// Looks up a connector by ID, falling back to the default first-party connector if unknown.
    public func connector(for id: String) -> any ACDeviceConnector {
        let normalized = id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lock.withLock {
            if let match = connectorsByID[normalized] {
                return match
            }
            if let fallback = connectorsByID[Self.defaultConnectorID] {
                return fallback
            }
            return LocalRACConnector()
        }
    }

    /// Convenience helper resolving `ACUnitCapabilities` for a unit config and optional state.
    public func capabilities(for config: ACUnitConfig, state: ACState?) -> ACUnitCapabilities {
        connector(for: config.connectorID).capabilities(for: state)
    }
}
