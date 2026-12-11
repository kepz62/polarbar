// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ACState.swift — HVAC Domain Models, Multi-Split Rules & Substate Telemetry
//
// Represents decoded compatible split-AC indoor unit state, physical Multi-Split
// refrigerant cycle compatibility rules (SCM-ZS 2-pipe outdoor units),
// operating substate derivation (including the 180 s compressor anti-short-cycle
// lockout), and per-step user mutation semantics.
// ============================================================================

import Foundation

/// Refrigerant cycle groups enforced by split-AC SCM-ZS 2-pipe Multi-Split condensers.
///
/// A 2-pipe outdoor unit can pump refrigerant in only one thermal direction at a
/// time: either cooling/dehumidifying or heating. Indoor units in the same
/// `outdoorGroupID` must belong to the same `CycleGroup` whenever powered ON.
public enum CycleGroup: String, Codable, Equatable, Sendable {
    /// Automatic heat/cool changeover (exclusive against manual heat/cool siblings).
    case auto
    /// Cooling, dehumidifying, and fan-only circulation are mutually compatible.
    case cooling
    /// Heating is exclusive; cannot run concurrently with cooling/dry/fan siblings.
    case heating
}

/// Primary operating modes supported by the compatible split-AC binary protocol.
public enum ACMode: Int, CaseIterable, Codable, Sendable, Identifiable {
    case auto = 0
    case cool = 1
    case heat = 2
    case fan = 3
    case dry = 4

    public var id: Int { rawValue }

    /// Invariant English name used in technical logs and diagnostics (`Auto`, `Cool`, `Heat`, `Fan`, `Dry`).
    public var logName: String {
        switch self {
        case .auto: return "Auto"
        case .cool: return "Cool"
        case .heat: return "Heat"
        case .fan: return "Fan"
        case .dry: return "Dry"
        }
    }

    /// Localized display name for a specific `AppLanguage` (or `L10n.currentLanguage` when `nil`).
    public func localizedName(language: AppLanguage? = nil) -> String {
        switch self {
        case .auto: return L10n.string("mode.auto", language: language)
        case .cool: return L10n.string("mode.cool", language: language)
        case .heat: return L10n.string("mode.heat", language: language)
        case .fan: return L10n.string("mode.fan", language: language)
        case .dry: return L10n.string("mode.dry", language: language)
        }
    }

    /// Localized display name respecting `L10n.currentLanguage`.
    public var localizedName: String {
        localizedName(language: nil)
    }

    /// Backwards-compatible alias for localized display name.
    public var displayName: String { localizedName }

    /// SF Symbol representing this mode.
    public var sfSymbolName: String {
        switch self {
        case .auto: return "a.circle"
        case .cool: return "snowflake"
        case .heat: return "flame.fill"
        case .fan: return "fanblades.fill"
        case .dry: return "drop.fill"
        }
    }

    /// Refrigerant cycle group for Multi-Split compatibility checks.
    public var cycleGroup: CycleGroup {
        switch self {
        case .auto: return .auto
        case .cool, .dry, .fan: return .cooling
        case .heat: return .heating
        }
    }

    /// Returns `true` if `self` can run simultaneously with all currently powered-ON
    /// sibling units sharing the same Multi-Split outdoor condenser.
    public func isCompatible(withActiveSiblingModes siblingModes: [ACMode]) -> Bool {
        siblingModes.allSatisfy { $0.cycleGroup == self.cycleGroup }
    }

    /// UI display order (`Auto`, `Cool`, `Heat`, `Dry`, `Fan`).
    public static let uiOrder: [ACMode] = [.auto, .cool, .heat, .dry, .fan]

    /// split-AC SRK-ZS hardware locks fan speed to `Auto` while dehumidifying (`.dry`).
    public var allowsManualFanSpeed: Bool {
        self != .dry
    }

    /// split-AC `3D AUTO` louver swing is supported only in Auto, Cool, and Heat.
    public var supports3DAuto: Bool {
        self == .auto || self == .cool || self == .heat
    }
}

/// Fan speed settings (`airFlow`) encoded in WF-RAC frames.
public enum FanSpeed: Int, CaseIterable, Codable, Sendable, Identifiable {
    case auto = 0
    case quiet = 1
    case low = 2
    case medium = 3
    case high = 4

    public var id: Int { rawValue }

    /// Invariant English name for logs.
    public var logName: String {
        switch self {
        case .auto: return "Auto"
        case .quiet: return "1"
        case .low: return "2"
        case .medium: return "3"
        case .high: return "4"
        }
    }

    /// Localized pill text (`Auto` / `1`–`4`).
    public var shortLabel: String {
        switch self {
        case .auto: return L10n.string("fan.auto")
        case .quiet: return L10n.string("fan.1")
        case .low: return L10n.string("fan.2")
        case .medium: return L10n.string("fan.3")
        case .high: return L10n.string("fan.4")
        }
    }

    /// Localized descriptive tooltip explaining the fan speed level.
    public var tooltip: String {
        switch self {
        case .auto: return L10n.string("fan.tooltip.auto")
        case .quiet: return L10n.string("fan.tooltip.1")
        case .low: return L10n.string("fan.tooltip.2")
        case .medium: return L10n.string("fan.tooltip.3")
        case .high: return L10n.string("fan.tooltip.4")
        }
    }

    /// Localized descriptive display name.
    public var displayName: String { tooltip }
}

/// Fine-grained operational status derived from unit telemetry and outdoor
/// condenser compressor history.
public enum OperatingSubstate: Equatable, Sendable {
    /// Unit is powered OFF.
    case off
    /// Compressor is actively running or fan-only circulation is active.
    case active
    /// Room temperature has reached or passed the target setpoint.
    case setpointReached
    /// Outdoor unit is in its ~180-second anti-short-cycle lockout window.
    case compressorProtection(remainingSeconds: Int)
    /// Heating unit is in coil preheat (Hot-Keep cold-draft prevention) or waiting for compressor heating start.
    case heatingWarmstart
    /// Heating unit is in reverse-cycle outdoor heat-exchanger defrost pause.
    case defrost
    /// Generic powered-ON standby.
    case standby
    /// Hardware `M`-code mode conflict standby (e.g., `"M00"`).
    case modeConflictStandby(code: String)
    /// Non-`M` hardware fault code reported by the indoor unit.
    case hardwareFault(code: String)
    /// Unit powered off while ~2-hour post-cooling Self-Clean coil drying continues (`!power && selfClean`).
    case selfCleanDrying

    /// Evaluates the operational substate in strict priority order.
    ///
    /// Priority when `state.power == false`: `.selfCleanDrying` when `selfClean == true`, else `.off`.
    /// Priority when `state.power == true`:
    /// 1. `M`-code mode conflict (`M00`, etc.)
    /// 2. Hardware error code (`E5`, etc.)
    /// 3. Active outdoor reverse-cycle defrost (`defrostActive`)
    /// 4. Active indoor coil preheat / Hot-Keep (`preheatActive`)
    /// 5. Active (`compressorRunning == true` or `mode == .fan`)
    /// 6. Setpoint reached (`.heat` with `indoor >= preset`, `.cool` with `indoor <= preset`)
    /// 7. Compressor anti-short-cycle lockout (`< 180 s` since `lastGroupCompressorStopAt`)
    /// 8. Heating warmstart (`.heat`)
    /// 9. Generic standby
    public static func evaluate(
        state: ACState,
        lastGroupCompressorStopAt: Date?,
        now: Date = Date()
    ) -> OperatingSubstate {
        if !state.power {
            return state.selfClean ? .selfCleanDrying : .off
        }

        if let errorCode = state.errorCode, !errorCode.isEmpty {
            if errorCode.uppercased().hasPrefix("M") {
                return .modeConflictStandby(code: errorCode)
            }
            return .hardwareFault(code: errorCode)
        }

        if state.defrostActive && (state.mode == .heat || state.mode == .auto) {
            return .defrost
        }

        if state.preheatActive && (state.mode == .heat || state.mode == .auto) {
            return .heatingWarmstart
        }

        if state.compressorRunning || state.mode == .fan {
            return .active
        }

        if let indoor = state.indoorTemp {
            if state.mode == .heat && indoor >= state.presetTemp {
                return .setpointReached
            }
            if state.mode == .cool && indoor <= state.presetTemp {
                return .setpointReached
            }
        }

        if let lastStop = lastGroupCompressorStopAt {
            let elapsed = now.timeIntervalSince(lastStop)
            if elapsed >= 0 && elapsed < 180.0 {
                let remaining = max(1, Int((180.0 - elapsed).rounded(.up)))
                return .compressorProtection(remainingSeconds: remaining)
            }
        }

        if state.mode == .heat {
            return .heatingWarmstart
        }

        return .standby
    }
}

/// Complete decoded state of a single split-AC indoor air conditioner unit.
public struct ACState: Equatable, Codable, Sendable {
    public var power: Bool
    public var mode: ACMode
    public var presetTemp: Double
    public var airFlow: FanSpeed
    public var windUD: Int
    public var windLR: Int
    /// 3D Auto airflow flag (encoded in protocol bitfields; displayed as "3D-Auto" / "3D Auto").
    public var entrust: Bool
    /// Internal firmware judge bit preserved verbatim across encode/decode round trips.
    public var coolHotJudge: Bool
    public var modelNrRaw: UInt8
    public var modelNr: Int
    public var vacant: Bool
    public var selfClean: Bool
    public var compressorRunning: Bool
    /// `true` while the indoor unit holds back heating airflow until the indoor heat exchanger is warm (Hot-Start / Hot-Keep).
    public var preheatActive: Bool
    /// `true` while the outdoor unit is executing a reverse-cycle defrost during heating.
    public var defrostActive: Bool
    public var hasLeftRightVane: Bool
    public var autoHeating: Bool?
    public var errorCode: String?
    public var indoorTemp: Double?
    public var outdoorTemp: Double?
    public var runCycleKWh: Double?

    /// Active non-`M` hardware fault code (e.g., `"E36"`), blocking power-ON writes while
    /// permitting emergency `OFF` (``).
    public var activeHardwareFaultCode: String? {
        guard let code = errorCode?.trimmingCharacters(in: .whitespacesAndNewlines),
              !code.isEmpty,
              !code.uppercased().hasPrefix("M") else {
            return nil
        }
        return code
    }

    public init(
        power: Bool = false,
        mode: ACMode = .auto,
        presetTemp: Double = 24.0,
        airFlow: FanSpeed = .auto,
        windUD: Int = 0,
        windLR: Int = 0,
        entrust: Bool = false,
        coolHotJudge: Bool = true,
        modelNrRaw: UInt8 = 1,
        modelNr: Int = 1,
        vacant: Bool = false,
        selfClean: Bool = false,
        compressorRunning: Bool = false,
        preheatActive: Bool = false,
        defrostActive: Bool = false,
        hasLeftRightVane: Bool = true,
        autoHeating: Bool? = nil,
        errorCode: String? = nil,
        indoorTemp: Double? = nil,
        outdoorTemp: Double? = nil,
        runCycleKWh: Double? = nil
    ) {
        self.power = power
        self.mode = mode
        self.presetTemp = presetTemp
        self.airFlow = airFlow
        self.windUD = windUD
        self.windLR = windLR
        self.entrust = entrust
        self.coolHotJudge = coolHotJudge
        self.modelNrRaw = modelNrRaw
        self.modelNr = modelNr
        self.vacant = vacant
        self.selfClean = selfClean
        self.compressorRunning = compressorRunning
        self.preheatActive = preheatActive
        self.defrostActive = defrostActive
        self.hasLeftRightVane = hasLeftRightVane
        self.autoHeating = autoHeating
        self.errorCode = errorCode
        self.indoorTemp = indoorTemp
        self.outdoorTemp = outdoorTemp
        self.runCycleKWh = runCycleKWh
    }

    /// Applies one user mutation step normalized against connector `ACUnitCapabilities`
    /// (`3D-Auto` louver precedence, `.dry` automatic fan lock, `.fan` setpoint lock,
    /// `10.0 °C` Frost-Protection / Vacant preservation, single-axis vane & `selfClean`
    /// capability gating, louver bounds, and standard setpoint bounds).
    public mutating func applyingUserMutation(
        _ mutate: (inout ACState) -> Void,
        capabilities: ACUnitCapabilities? = nil
    ) {
        let originalMode = mode
        let originalTemp = presetTemp
        let originalWindUD = windUD
        let originalWindLR = windLR
        let originalEntrust = entrust

        mutate(&self)

        let caps = capabilities
            ?? ACConnectorRegistry.shared
                .connector(for: ACConnectorRegistry.defaultConnectorID)
                .capabilities(for: self)
        let stdRange = caps.standardSetpointRange
        let step = caps.setpointStepCelsius > 0 ? caps.setpointStepCelsius : 0.5
        let roundToStep: (Double) -> Double = { val in
            (val / step).rounded() * step
        }

        // Preserve Vacant / Frost-Protection setpoints (`10.0...17.5` Heat / `30.5...33.0` Cool) when unchanged,
        // clear `vacant = false` on mode change or explicit standard-range setpoint change, and normalize `.fan`.
        let presetChanged = abs(presetTemp - originalTemp) > 0.01
        let modeChanged = (mode != originalMode)
        if mode == .fan {
            presetTemp = (originalTemp.isFinite && stdRange.contains(originalTemp))
                ? roundToStep(originalTemp)
                : 24.0
            vacant = false
        } else if !presetChanged && !modeChanged && (
            (mode == .heat && caps.supportsFrostProtection && (10.0..<stdRange.lowerBound).contains(originalTemp))
            || (mode == .cool && (stdRange.upperBound < originalTemp && originalTemp <= 33.0))
        ) {
            presetTemp = roundToStep(originalTemp)
        } else {
            presetTemp = presetTemp.isFinite
                ? min(stdRange.upperBound, max(stdRange.lowerBound, roundToStep(presetTemp)))
                : 24.0
            if modeChanged || (presetChanged && stdRange.contains(presetTemp)) {
                vacant = false
            }
        }

        let supportsLR = caps.supportsHorizontalVane
        let maxUD = max(0, caps.verticalVaneCount)
        let maxLR = max(0, caps.horizontalVaneCount)
        windUD = caps.supportsVerticalVane ? min(maxUD, max(0, windUD)) : 0
        windLR = supportsLR ? min(maxLR, max(0, windLR)) : 0

        let vanesChanged = (windUD != originalWindUD) || (windLR != originalWindLR)
        let turnedEntrustOn = !originalEntrust && entrust
        if vanesChanged && !turnedEntrustOn {
            entrust = false
        }

        // Dehumidify (.dry) locks fan speed to Auto.
        if mode == .dry {
            airFlow = .auto
        }

        // 3D-Auto requires mode support AND motorized horizontal vanes.
        if !mode.supports3DAuto || !caps.supports3DAuto || !supportsLR {
            entrust = false
        }

        // Vacant mode requires capability support and Heat/Cool thermal mode.
        if !caps.supportsVacantMode || (mode != .heat && mode != .cool) {
            vacant = false
        }

        // Self-Clean requires capability support.
        if !caps.supportsSelfClean {
            selfClean = false
        }
    }

    /// Returns `true` when mutable control settings match `other`, ignoring live
    /// thermistor (`indoorTemp`, `outdoorTemp`), `runCycleKWh`, and `compressorRunning` drift
    /// (plus `presetTemp` when both states are in Fan-only `.fan` mode, ``).
    public func hasSameControlSettings(as other: ACState) -> Bool {
        let sameTemp: Bool = (mode == .fan && other.mode == .fan)
            ? true
            : abs(presetTemp - other.presetTemp) < 0.01
        return power == other.power
            && mode == other.mode
            && sameTemp
            && airFlow == other.airFlow
            && windUD == other.windUD
            && windLR == other.windLR
            && entrust == other.entrust
            && selfClean == other.selfClean
            && vacant == other.vacant
    }

    /// Localized label for a vertical louver position (`0...4`).
    public static func windUDShortLabel(_ value: Int) -> String {
        value == 0 ? L10n.louverSwing : "\(value)"
    }

    /// Localized label for a vertical louver position (`0...4`).
    public static func windUDLabel(_ value: Int) -> String {
        windUDShortLabel(value)
    }

    /// Localized label for a horizontal louver position (`0...7`).
    public static func windLRShortLabel(_ value: Int) -> String {
        switch value {
        case 0: return L10n.louverSwing
        case 6: return L10n.louverWide
        case 7: return L10n.louverSpot
        default: return "\(value)"
        }
    }

    /// Localized label for a horizontal louver position (`0...7`).
    public static func windLRLabel(_ value: Int) -> String {
        windLRShortLabel(value)
    }
}
