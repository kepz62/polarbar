// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ConservativeClimateModels.swift — Shared HomeKit / CLI Read & Write Models
//
// Defines the ultra-conservative read/write surface shared identically across
// Apple HomeKit (`HAPAccessoryDatabase`/`HAPBridgeServer`) and the `polarbar`
// SSH CLI (`ControlIPCServer` + `StandaloneCLIRunner`):
//   - Power (`Off` / `On`)
//   - Conservative Target Mode (`Heat` / `Cool` — omitting `Auto`)
//   - Single Setpoint (`18.0...30.0 °C` in `0.5 °C` steps)
//   - Live Indoor / Outdoor Group Temperatures & Compressor Activity
//   - Strictly excludes pairing, discovery, fan speed, louvers, and 3D-Auto.
// ============================================================================

import Foundation

/// Conservative target mode exposed over HomeKit `HeaterCooler` (`1 = Heat`, `2 = Cool`) and `polarbar`.
public enum ConservativeTargetMode: Int, Codable, Equatable, Sendable {
    case heat = 1
    case cool = 2

    public var acMode: ACMode {
        switch self {
        case .heat: return .heat
        case .cool: return .cool
        }
    }

    public var cycleGroup: CycleGroup {
        switch self {
        case .heat: return .heating
        case .cool: return .cooling
        }
    }

    public var cliName: String {
        switch self {
        case .heat: return "heat"
        case .cool: return "cool"
        }
    }
}

/// Live activity status matching HAP `CurrentHeaterCoolerState` (`0..3`).
public enum ConservativeActivityState: Int, Codable, Equatable, Sendable {
    case inactive = 0
    case idle = 1
    case heating = 2
    case cooling = 3

    public var cliName: String {
        switch self {
        case .inactive: return "inactive"
        case .idle: return "idle"
        case .heating: return "heating"
        case .cooling: return "cooling"
        }
    }
}

/// Conservative read-only projection of one indoor AC unit.
public struct ConservativeUnitStatus: Codable, Equatable, Sendable, Identifiable {
    public let id: UUID
    public let name: String
    public let airconId: String
    public let outdoorGroupID: String
    public let isStandaloneGroup: Bool
    public let isPaired: Bool
    public let isReachable: Bool
    public let power: Bool?
    public let actualMode: ACMode?
    public let conservativeTargetMode: ConservativeTargetMode?
    public let activityState: ConservativeActivityState
    public let presetTempCelsius: Double?
    public let homeKitClampedSetpointCelsius: Double
    public let isFrostProtectionActive: Bool
    public let indoorTempCelsius: Double?
    public let outdoorTempCelsius: Double?
    public let faultCode: String?
    public let activeHardwareFaultCode: String?
    public let externalLockSeconds: Int
    public let isSelfCleanDrying: Bool

    public init(
        id: UUID,
        name: String,
        airconId: String = "",
        outdoorGroupID: String,
        isStandaloneGroup: Bool,
        isPaired: Bool,
        isReachable: Bool,
        power: Bool?,
        actualMode: ACMode?,
        conservativeTargetMode: ConservativeTargetMode?,
        activityState: ConservativeActivityState,
        presetTempCelsius: Double?,
        homeKitClampedSetpointCelsius: Double,
        isFrostProtectionActive: Bool,
        indoorTempCelsius: Double?,
        outdoorTempCelsius: Double?,
        faultCode: String?,
        activeHardwareFaultCode: String?,
        externalLockSeconds: Int,
        isSelfCleanDrying: Bool = false
    ) {
        self.id = id
        self.name = name
        self.airconId = airconId
        self.outdoorGroupID = outdoorGroupID
        self.isStandaloneGroup = isStandaloneGroup
        self.isPaired = isPaired
        self.isReachable = isReachable
        self.power = power
        self.actualMode = actualMode
        self.conservativeTargetMode = conservativeTargetMode
        self.activityState = activityState
        self.presetTempCelsius = presetTempCelsius
        self.homeKitClampedSetpointCelsius = homeKitClampedSetpointCelsius
        self.isFrostProtectionActive = isFrostProtectionActive
        self.indoorTempCelsius = indoorTempCelsius
        self.outdoorTempCelsius = outdoorTempCelsius
        self.faultCode = faultCode
        self.activeHardwareFaultCode = activeHardwareFaultCode
        self.externalLockSeconds = externalLockSeconds
        self.isSelfCleanDrying = isSelfCleanDrying
    }
}

/// Aggregated outdoor condenser temperature sensor.
public struct OutdoorGroupSensorStatus: Codable, Equatable, Sendable {
    /// `"group:<normalizedOutdoorGroupID>"` or `"standalone:<uuid-lowercase>"`.
    public let groupKey: String
    public let normalizedOutdoorGroupID: String
    public let isStandalone: Bool
    public let defaultDisplayName: String
    public let outdoorTempCelsius: Double?
    public let isReachable: Bool
    public let hasFault: Bool

    public init(
        groupKey: String,
        normalizedOutdoorGroupID: String,
        isStandalone: Bool,
        defaultDisplayName: String,
        outdoorTempCelsius: Double?,
        isReachable: Bool,
        hasFault: Bool
    ) {
        self.groupKey = groupKey
        self.normalizedOutdoorGroupID = normalizedOutdoorGroupID
        self.isStandalone = isStandalone
        self.defaultDisplayName = defaultDisplayName
        self.outdoorTempCelsius = outdoorTempCelsius
        self.isReachable = isReachable
        self.hasFault = hasFault
    }
}

/// Conservative write intent originating from HomeKit or `polarbar` CLI.
public enum ConservativeClimateIntent: Equatable, Sendable {
    case turnOn
    case turnOff
    case setMode(ConservativeTargetMode, tempCelsius: Double?)
    case setTemperature(Double)
    case homeKitComposite(
        active: Bool?,
        targetState: ConservativeTargetMode?,
        heatingThreshold: Double?,
        coolingThreshold: Double?
    )
}

/// Source surface for audit logging and debounce/immediate routing.
public enum ConservativeWriteSource: String, Codable, Equatable, Sendable {
    case homeKit
    case cliIPC
    case cliStandalone
}

/// Typed conservative write rejection errors mapped cleanly to HAP status codes and CLI exit codes.
public enum ConservativeWriteError: Error, LocalizedError, Codable, Equatable, Sendable {
    case unitNotPaired
    case unitUnreachable
    case hardwareFaultBlocked(code: String)
    case invalidSetpoint(Double)
    case temperatureUnsupportedInFanMode
    case multiSplitConflict(reason: String)
    case groupTransitionActive
    case lockedByAnotherRemote(seconds: Int)
    case externalOverrideDetected
    case transportFailed(String)

    public var errorDescription: String? {
        switch self {
        case .unitNotPaired:
            return L10n.errorUnitNotPaired
        case .unitUnreachable:
            return L10n.string("status.unreachable")
        case .hardwareFaultBlocked(let code):
            return L10n.format("safety.hardware_fault_blocked", code)
        case .invalidSetpoint(let temp):
            return String(format: "Setpoint %.1f °C is outside 18.0...30.0 °C.", temp)
        case .temperatureUnsupportedInFanMode:
            return "Setpoint temperature cannot be changed while unit is in Fan mode."
        case .multiSplitConflict(let reason):
            return reason
        case .groupTransitionActive:
            return L10n.string("conflict.group_transition_active")
        case .lockedByAnotherRemote(let seconds):
            return L10n.errorLockedOtherRemote(seconds: seconds)
        case .externalOverrideDetected:
            return L10n.string("error.external_override")
        case .transportFailed(let details):
            return details
        }
    }

    /// Invariant English CLI error message independent of process-global `L10n.currentLanguage` (``).
    public var cliMessage: String {
        switch self {
        case .unitNotPaired:
            return L10n.string("error.unit_not_paired", language: .en)
        case .unitUnreachable:
            return L10n.string("status.unreachable", language: .en)
        case .hardwareFaultBlocked(let code):
            return L10n.format("safety.hardware_fault_blocked", language: .en, code)
        case .invalidSetpoint(let temp):
            return String(format: "Setpoint %.1f °C is outside 18.0...30.0 °C.", temp)
        case .temperatureUnsupportedInFanMode:
            return "Setpoint temperature cannot be changed while unit is in Fan mode."
        case .multiSplitConflict(let reason):
            return reason
        case .groupTransitionActive:
            return L10n.string("conflict.group_transition_active", language: .en)
        case .lockedByAnotherRemote(let seconds):
            return L10n.format("error.locked_other_remote", language: .en, seconds)
        case .externalOverrideDetected:
            return L10n.string("error.external_override", language: .en)
        case .transportFailed(let details):
            return details
        }
    }

    /// Recommended HAP status code (`0xFFFF...` negative integer) when triggered over HomeKit.
    public var hapStatusCode: Int {
        switch self {
        case .unitNotPaired:
            return -70404 // ReadOnlyWrite
        case .invalidSetpoint:
            return -70410 // InvalidValueInWrite
        case .unitUnreachable, .hardwareFaultBlocked, .temperatureUnsupportedInFanMode,
             .multiSplitConflict, .groupTransitionActive, .lockedByAnotherRemote,
             .externalOverrideDetected, .transportFailed:
            return -70402 // ServiceCommunicationFailure
        }
    }

    /// Exit code returned by `polarbar` CLI.
    public var cliExitCode: Int32 {
        switch self {
        case .invalidSetpoint:
            return 64
        case .unitNotPaired, .temperatureUnsupportedInFanMode, .multiSplitConflict:
            return 2
        case .unitUnreachable, .hardwareFaultBlocked, .groupTransitionActive,
             .lockedByAnotherRemote, .externalOverrideDetected, .transportFailed:
            return 1
        }
    }
}

/// Result of one unit in `polarbar all-off` / `executeConservativeAllOff`.
public struct ConservativeAllOffUnitResult: Codable, Equatable, Sendable {
    public let unitID: UUID
    public let name: String
    public let status: String
    public let changed: Bool
    public let skippedReadOnly: Bool
    public let failed: Bool
    public let errorMessage: String?

    public init(
        unitID: UUID,
        name: String,
        status: String,
        changed: Bool,
        skippedReadOnly: Bool,
        failed: Bool,
        errorMessage: String? = nil
    ) {
        self.unitID = unitID
        self.name = name
        self.status = status
        self.changed = changed
        self.skippedReadOnly = skippedReadOnly
        self.failed = failed
        self.errorMessage = errorMessage
    }
}

/// Pure read projection helpers.
public enum ConservativeClimateProjection {
    public static func projectedTargetMode(for state: ACState) -> ConservativeTargetMode {
        switch state.mode {
        case .heat:
            return .heat
        case .cool, .dry, .fan:
            return .cool
        case .auto:
            if let autoHeating = state.autoHeating {
                return autoHeating ? .heat : .cool
            }
            if let indoor = state.indoorTemp {
                return indoor < state.presetTemp ? .heat : .cool
            }
            return state.coolHotJudge ? .heat : .cool
        }
    }

    public static func clampHomeKitSetpoint(_ rawCelsius: Double) -> Double {
        guard rawCelsius.isFinite else { return 22.0 }
        let clamped = min(30.0, max(18.0, rawCelsius))
        return (clamped * 2.0).rounded() / 2.0
    }

    public static func clampSensorTemp(_ rawCelsius: Double?) -> Double? {
        guard let rawCelsius, rawCelsius.isFinite else { return nil }
        return min(100.0, max(-50.0, rawCelsius))
    }

    public static func unitStatus(
        config: ACUnitConfig,
        isPaired: Bool,
        isReachable: Bool,
        state: ACState?,
        operatingSubstate: OperatingSubstate = .off,
        activeHardwareFaultCode: String?,
        externalLockSeconds: Int
    ) -> ConservativeUnitStatus {
        let isSelfCleanDrying = state.map { !$0.power && $0.selfClean } ?? (operatingSubstate == .selfCleanDrying)
        let projected: ConservativeTargetMode? = state.map { projectedTargetMode(for: $0) }
        let activity: ConservativeActivityState = {
            guard let state, state.power else { return .inactive }
            guard state.compressorRunning, state.mode != .fan else { return .idle }
            return projected == .heat ? .heating : .cooling
        }()

        let presetCelsius: Double? = {
            guard let state, state.mode != .fan else { return nil }
            return state.presetTemp
        }()

        let hkSetpoint: Double = {
            guard let state, state.mode != .fan else { return 22.0 }
            return clampHomeKitSetpoint(state.presetTemp)
        }()

        let isFrost: Bool = {
            guard let state else { return false }
            return state.mode == .heat && abs(state.presetTemp - 10.0) < 0.01
        }()

        return ConservativeUnitStatus(
            id: config.id,
            name: config.name,
            airconId: config.airconId,
            outdoorGroupID: config.normalizedOutdoorGroupID,
            isStandaloneGroup: config.isStandaloneGroup,
            isPaired: isPaired,
            isReachable: isReachable,
            power: state?.power,
            actualMode: state?.mode,
            conservativeTargetMode: projected,
            activityState: activity,
            presetTempCelsius: presetCelsius,
            homeKitClampedSetpointCelsius: hkSetpoint,
            isFrostProtectionActive: isFrost,
            indoorTempCelsius: clampSensorTemp(state?.indoorTemp),
            outdoorTempCelsius: clampSensorTemp(state?.outdoorTemp),
            faultCode: state?.errorCode,
            activeHardwareFaultCode: activeHardwareFaultCode ?? state?.activeHardwareFaultCode,
            externalLockSeconds: externalLockSeconds,
            isSelfCleanDrying: isSelfCleanDrying
        )
    }

    /// Aggregates one `OutdoorGroupSensorStatus` per physical outdoor condenser.
    public static func outdoorSensors(
        from entries: [(config: ACUnitConfig, isReachable: Bool, state: ACState?, lastUpdated: Date?)]
    ) -> [OutdoorGroupSensorStatus] {
        var orderedKeys: [String] = []
        var grouped: [String: [(config: ACUnitConfig, isReachable: Bool, state: ACState?, lastUpdated: Date?)]] = [:]

        for entry in entries {
            let key = entry.config.isStandaloneGroup
                ? "standalone:\(entry.config.id.uuidString.lowercased())"
                : "group:\(entry.config.normalizedOutdoorGroupID)"
            if grouped[key] == nil {
                orderedKeys.append(key)
            }
            grouped[key, default: []].append(entry)
        }

        return orderedKeys.compactMap { key in
            guard let members = grouped[key], let first = members.first else { return nil }
            let isStandalone = first.config.isStandaloneGroup
            let defaultName = isStandalone
                ? "\(first.config.name) Outdoor"
                : "Outdoor (\(first.config.normalizedOutdoorGroupID))"

            let reachableWithOutdoor = members.filter {
                $0.isReachable && clampSensorTemp($0.state?.outdoorTemp) != nil
            }
            let poweredCandidates = reachableWithOutdoor.filter { $0.state?.power == true }
            let preferredPool = poweredCandidates.isEmpty ? reachableWithOutdoor : poweredCandidates
            let best = preferredPool.max { lhs, rhs in
                (lhs.lastUpdated ?? .distantPast) < (rhs.lastUpdated ?? .distantPast)
            }
            let temp = clampSensorTemp(best?.state?.outdoorTemp)
            let hasFault = members.contains {
                $0.isReachable && ($0.state?.activeHardwareFaultCode != nil)
            }

            return OutdoorGroupSensorStatus(
                groupKey: key,
                normalizedOutdoorGroupID: first.config.normalizedOutdoorGroupID,
                isStandalone: isStandalone,
                defaultDisplayName: defaultName,
                outdoorTempCelsius: temp,
                isReachable: temp != nil,
                hasFault: hasFault
            )
        }
    }
}
