// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// UnitCardPresentation.swift — Deterministic Unit Card View-State & Tooltip Model
//
// Translates raw UnitViewState, OperatingSubstate, and Multi-Split conflict
// dictionaries into pure, unit-tested presentation properties and rich
// context-aware hover hints consumed by UnitDetailCardView, UnitCompactCardView,
// and UnitDetailsPopoverView.
// ============================================================================

import Foundation
import PolarBarCore
import SwiftUI

/// Inline user-facing explanation shown on a unit card whenever the hardware is executing
/// a non-obvious automatic protective phase (coil preheating / defrost blinking, 3-minute
/// compressor pressure equalization, or post-cooling Self-Clean coil drying).
public struct HardwareBehaviorCallout: Equatable, Sendable {
    public let symbolName: String
    public let text: String
    public let hint: String
    public let isWarmAccent: Bool

    public init(symbolName: String, text: String, hint: String, isWarmAccent: Bool) {
        self.symbolName = symbolName
        self.text = text
        self.hint = hint
        self.isWarmAccent = isWarmAccent
    }
}

/// Pure presentation model for an indoor unit card in both Dashboard and Popover.
public struct UnitCardPresentation: Equatable, Sendable {
    public let unitID: UUID
    public let name: String
    public let endpointString: String
    public let heroSubtitle: String
    public let heroSymbolName: String?
    public let heroIsWarning: Bool

    public let canControl: Bool
    public let usesActiveModeTint: Bool
    public let isPoweredOn: Bool
    public let currentMode: ACMode
    public let presetTemp: Double
    public let setpointLabel: String
    public let showsTemperatureSteppers: Bool
    public let fanOnlyText: String
    public let allowsManualFanSpeed: Bool
    public let supports3DAuto: Bool
    public let capabilities: ACUnitCapabilities
    public var supportsHorizontalVane: Bool { capabilities.supportsHorizontalVane }
    public var supportsSelfClean: Bool { capabilities.supportsSelfClean }
    public let louverSummaryText: String
    public let manualLouversDimmed: Bool
    public let modeConflictReasons: [ACMode: String]
    public let compressorBadgeValue: String
    public let lastSourceText: String
    public let reachabilityIssue: UnitReachabilityIssue?
    /// Non-nil when an automatic hardware protection/comfort phase is active and should be explained inline.
    public let behaviorCallout: HardwareBehaviorCallout?
    /// `true` while an external controller/IR lock lease countdown is active.
    public let hasActiveLockCountdown: Bool
    /// `true` while the 180 s compressor anti-short-cycle protection countdown is active.
    public let hasCompressorProtectionCountdown: Bool
    /// `true` only while an external lock expiry or compressor-protection
    /// countdown is active, allowing cards to suppress 1 Hz `TimelineView`
    /// redraws during steady-state operation so hover tracking stays crisp.
    public let hasActiveCountdown: Bool

    private let expires: Int
    private let lockedForSeconds: Int
    private let updatedBy: String?
    private let language: AppLanguage
    private let resolvedLocale: Locale
    private let temperatureUnit: TemperatureDisplayUnit
    private let operatingSubstate: OperatingSubstate
    private let currentState: ACState?
    private let isReachable: Bool
    private let isPaired: Bool
    private let hasState: Bool
    private let hasLeftRightVaneHardware: Bool
    private let compressorRunning: Bool
    private let needsModeAlignmentOnPowerOn: Bool

    public init(
        unitState: UnitViewState,
        operatingSubstate: OperatingSubstate,
        modeConflictReasons: [ACMode: String],
        locale: Locale? = nil,
        language: AppLanguage? = nil,
        temperatureUnit: TemperatureDisplayUnit? = nil
    ) {
        let lang = language ?? L10n.currentLanguage
        let resolvedLocale = locale ?? lang.locale
        let resolvedTempUnit = temperatureUnit ?? DisplayFormatters.currentTemperatureUnit

        self.language = lang
        self.resolvedLocale = resolvedLocale
        self.temperatureUnit = resolvedTempUnit
        self.operatingSubstate = operatingSubstate
        self.unitID = unitState.id
        self.name = unitState.config.name
        self.endpointString = DisplayFormatters.endpoint(
            scheme: unitState.config.scheme,
            host: unitState.config.host,
            port: unitState.config.port
        )

        let state = unitState.displayedState
        let snapshot = unitState.snapshot
        self.currentState = state

        self.isReachable = unitState.isReachable
        self.isPaired = snapshot?.isPaired == true
        self.hasState = state != nil
        self.compressorRunning = state?.compressorRunning ?? false
        self.canControl = unitState.isReachable && (snapshot?.isPaired == true)
        self.isPoweredOn = state?.power ?? false
        self.usesActiveModeTint = (state?.power == true)
        let resolvedMode = state?.mode ?? .auto
        let resolvedCapabilities = ACConnectorRegistry.shared.capabilities(for: unitState.config, state: state)
        self.capabilities = resolvedCapabilities
        let supportsLR = resolvedCapabilities.supportsHorizontalVane
        self.hasLeftRightVaneHardware = supportsLR
        self.currentMode = resolvedMode
        self.presetTemp = state?.presetTemp ?? 24.0
        self.setpointLabel = (state?.power == true)
            ? L10n.string("setpoint.target", language: lang)
            : L10n.string("setpoint.preset", language: lang)
        self.showsTemperatureSteppers = resolvedMode != .fan
        self.fanOnlyText = L10n.string("setpoint.fan_only", language: lang)
        self.allowsManualFanSpeed = resolvedMode.allowsManualFanSpeed
        self.supports3DAuto = resolvedCapabilities.supports3DAuto && resolvedMode.supports3DAuto
        if let state {
            if state.entrust && self.supports3DAuto {
                self.louverSummaryText = L10n.string("toggle.3d_auto", language: lang)
            } else if supportsLR {
                self.louverSummaryText = "\(ACState.windUDShortLabel(state.windUD)) · \(ACState.windLRShortLabel(state.windLR))"
            } else {
                self.louverSummaryText = ACState.windUDShortLabel(state.windUD)
            }
        } else {
            self.louverSummaryText = "—"
        }
        self.manualLouversDimmed = state?.entrust ?? false
        self.reachabilityIssue = unitState.reachabilityIssue
        self.modeConflictReasons = modeConflictReasons
        // Alignment is only possible when at least one mode remains conflict-free and no E* fault blocks ON (``).
        self.needsModeAlignmentOnPowerOn = !(state?.power ?? false)
            && state?.activeHardwareFaultCode == nil
            && modeConflictReasons[resolvedMode] != nil
            && ACMode.allCases.contains(where: { modeConflictReasons[$0] == nil })

        self.expires = snapshot?.expires ?? 0
        self.lockedForSeconds = snapshot?.lockedForSeconds ?? 0
        self.updatedBy = snapshot?.updatedBy
        let hasCompressorCountdown: Bool
        if case .compressorProtection = operatingSubstate {
            hasCompressorCountdown = true
        } else {
            hasCompressorCountdown = false
        }
        self.hasActiveLockCountdown = self.lockedForSeconds > 0
        self.hasCompressorProtectionCountdown = hasCompressorCountdown
        self.hasActiveCountdown = self.hasActiveLockCountdown || self.hasCompressorProtectionCountdown

        if let state {
            if !state.power {
                self.compressorBadgeValue = L10n.string("telemetry.compressor.off", language: lang)
            } else {
                self.compressorBadgeValue = state.compressorRunning
                    ? L10n.string("telemetry.compressor.active", language: lang)
                    : L10n.string("telemetry.compressor.standby", language: lang)
            }
        } else {
            self.compressorBadgeValue = "—"
        }

        switch snapshot?.updatedBy?.lowercased() {
        case "aircon":
            self.lastSourceText = L10n.string("details.source.ir", language: lang)
        case "local":
            self.lastSourceText = L10n.string("details.source.local", language: lang)
        case .some(let value) where !value.isEmpty:
            self.lastSourceText = L10n.string("details.source.cloud", language: lang)
        default:
            self.lastSourceText = L10n.string("details.source.unknown", language: lang)
        }

        // Derive hero subtitle from live reachability, pairing state, and operating substate.
        if !unitState.isReachable {
            self.heroSubtitle = L10n.string("status.unreachable", language: lang)
            self.heroSymbolName = "exclamationmark.triangle.fill"
            self.heroIsWarning = true
        } else if snapshot?.isPaired == false {
            let shortRO = L10n.string("status.read_only_short", language: lang)
            let indoorWord = L10n.string("telemetry.indoor", language: lang)
            if let indoor = state?.indoorTemp {
                let indoorText = DisplayFormatters.temperature(indoor, locale: resolvedLocale, unit: resolvedTempUnit)
                self.heroSubtitle = "\(shortRO) · \(indoorWord) \(indoorText)"
            } else {
                self.heroSubtitle = shortRO
            }
            self.heroSymbolName = "lock.fill"
            self.heroIsWarning = true
        } else if let state, !state.power {
            let offLead: String
            let offSymbol: String?
            if case .selfCleanDrying = operatingSubstate {
                offLead = L10n.string("status.self_clean_drying", language: lang)
                offSymbol = "wind"
            } else {
                offLead = L10n.string("status.off", language: lang)
                offSymbol = nil
            }
            var parts: [String] = [offLead]
            if let indoor = state.indoorTemp {
                parts.append("\(L10n.string("telemetry.indoor", language: lang)) \(DisplayFormatters.temperature(indoor, locale: resolvedLocale, unit: resolvedTempUnit))")
            }
            if let outdoor = state.outdoorTemp {
                parts.append("\(L10n.string("telemetry.outdoor", language: lang)) \(DisplayFormatters.temperature(outdoor, locale: resolvedLocale, unit: resolvedTempUnit))")
            }
            self.heroSubtitle = parts.joined(separator: " · ")
            self.heroSymbolName = offSymbol
            self.heroIsWarning = false
        } else if let state {
            let primary = Self.substateHeadline(
                substate: operatingSubstate,
                state: state,
                locale: resolvedLocale,
                language: lang,
                temperatureUnit: resolvedTempUnit
            )
            if let indoor = state.indoorTemp {
                let indoorText = DisplayFormatters.temperature(indoor, locale: resolvedLocale, unit: resolvedTempUnit)
                self.heroSubtitle = "\(primary) · \(L10n.string("telemetry.indoor", language: lang)) \(indoorText)"
            } else {
                self.heroSubtitle = primary
            }
            if case .hardwareFault = operatingSubstate {
                self.heroSymbolName = "exclamationmark.octagon.fill"
                self.heroIsWarning = true
            } else if case .modeConflictStandby = operatingSubstate {
                self.heroSymbolName = "exclamationmark.triangle.fill"
                self.heroIsWarning = true
            } else if case .heatingWarmstart = operatingSubstate {
                self.heroSymbolName = "thermometer.sun.fill"
                self.heroIsWarning = false
            } else if case .defrost = operatingSubstate {
                self.heroSymbolName = "thermometer.snowflake"
                self.heroIsWarning = false
            } else {
                self.heroSymbolName = nil
                self.heroIsWarning = false
            }
        } else {
            self.heroSubtitle = L10n.string("popover.syncing", language: lang)
            self.heroSymbolName = nil
            self.heroIsWarning = false
        }

        self.behaviorCallout = Self.makeBehaviorCallout(
            isReachable: self.isReachable,
            isPaired: self.isPaired,
            hasState: self.hasState,
            substate: operatingSubstate,
            language: lang
        )
    }

    /// Dynamically formats the hero subtitle for a freshly evaluated `OperatingSubstate`
    /// so `~Xs` compressor-protection countdowns tick live at 1 Hz without rebuilding controls (``).
    public func heroSubtitle(for liveSubstate: OperatingSubstate) -> String {
        guard isReachable, isPaired, let state = currentState, state.power else {
            return heroSubtitle
        }
        let primary = Self.substateHeadline(
            substate: liveSubstate,
            state: state,
            locale: resolvedLocale,
            language: language,
            temperatureUnit: temperatureUnit
        )
        if let indoor = state.indoorTemp {
            let indoorText = DisplayFormatters.temperature(indoor, locale: resolvedLocale, unit: temperatureUnit)
            return "\(primary) · \(L10n.string("telemetry.indoor", language: language)) \(indoorText)"
        }
        return primary
    }

    /// Dynamically evaluates the inline hardware behavior callout for a freshly evaluated `OperatingSubstate`
    /// so `1 Hz` compressor-protection countdown transitions update the callout seamlessly.
    public func behaviorCallout(for liveSubstate: OperatingSubstate) -> HardwareBehaviorCallout? {
        Self.makeBehaviorCallout(
            isReachable: isReachable,
            isPaired: isPaired,
            hasState: hasState,
            substate: liveSubstate,
            language: language
        )
    }

    // MARK: - Colors & Live Lock Countdown

    /// Semantic tint color for an `ACMode` when active (`.mint` for `.fan`, never `.secondary`).
    public func modeTint(for mode: ACMode) -> Color {
        switch mode {
        case .auto: return .green
        case .cool: return .blue
        case .heat: return .orange
        case .dry: return .teal
        case .fan: return .mint
        }
    }

    /// Live countdown string when an external controller or IR remote holds the 60s write lease.
    public func lockNotice(at now: Date) -> String? {
        guard lockedForSeconds > 0 else { return nil }
        let nowUnix = Int(now.timeIntervalSince1970)
        // Use overflow-safe 64-bit subtraction when computing remaining lease seconds (``).
        let diff = Int64(expires).subtractingReportingOverflow(Int64(nowUnix)).partialValue
        let remaining = expires > 0 ? Int(max(0, min(diff, Int64(Int.max)))) : lockedForSeconds
        guard remaining > 0 else { return nil }

        if updatedBy?.lowercased() == "aircon" {
            return L10n.format("lock.ir_remote", language: language, remaining)
        }
        return L10n.format("lock.other_remote", language: language, remaining)
    }

    // MARK: - Universal Hover Hints (§9.4 #1)

    /// Explains the colored header status dot (Green / Blue / Gray / Red).
    public var statusDotHint: String {
        if !isReachable || !hasState {
            return L10n.string("hint.status_dot.unreachable", language: language)
        }
        if compressorRunning {
            switch operatingSubstate {
            case .heatingWarmstart:
                return L10n.string("hint.substate.heating_warmstart", language: language)
            case .defrost:
                return L10n.string("hint.substate.defrost", language: language)
            default:
                return L10n.string("hint.status_dot.compressor", language: language)
            }
        }
        return isPoweredOn
            ? L10n.string("hint.status_dot.on", language: language)
            : L10n.string("hint.status_dot.off", language: language)
    }

    /// Explains the current live operating substate or read-only/offline state.
    public var heroSubtitleHint: String {
        if !isReachable {
            return L10n.string("hint.substate.unreachable", language: language)
        }
        if !isPaired {
            return L10n.string("hint.substate.unpaired", language: language)
        }
        if !hasState {
            return L10n.string("hint.substate.syncing", language: language)
        }
        if !isPoweredOn {
            if case .selfCleanDrying = operatingSubstate {
                return L10n.string("hint.substate.self_clean_drying", language: language)
            }
            return L10n.string("hint.substate.off", language: language)
        }

        switch operatingSubstate {
        case .off:
            return L10n.string("hint.substate.off", language: language)
        case .selfCleanDrying:
            return L10n.string("hint.substate.self_clean_drying", language: language)
        case .active:
            return currentMode == .fan
                ? L10n.string("hint.substate.active_fan", language: language)
                : L10n.string("hint.substate.active", language: language)
        case .setpointReached:
            return L10n.string("hint.substate.setpoint_reached", language: language)
        case .compressorProtection(let remaining):
            return L10n.format("hint.substate.compressor_protection", language: language, remaining)
        case .heatingWarmstart:
            return L10n.string("hint.substate.heating_warmstart", language: language)
        case .defrost:
            return L10n.string("hint.substate.defrost", language: language)
        case .standby:
            return L10n.string("hint.substate.standby", language: language)
        case .modeConflictStandby(let code):
            return L10n.format("hint.substate.mode_conflict", language: language, code)
        case .hardwareFault(let code):
            return L10n.format("hint.substate.hardware_fault", language: language, code)
        }
    }

    /// Explains the inline sync progress spinner while a command is in flight.
    public var syncSpinnerHint: String {
        L10n.string("hint.sync_spinner", language: language)
    }

    /// Context-aware hint for the main Power switch (handles unreachable, unpaired, E* fault, OFF->ON alignment, ON->OFF).
    public var powerToggleHint: String {
        if !isReachable {
            return L10n.string("hint.power.unreachable", language: language)
        }
        if !isPaired {
            return L10n.string("hint.power.unpaired", language: language)
        }
        if isPoweredOn {
            return L10n.string("hint.power.turn_off", language: language)
        }
        if let fault = currentState?.activeHardwareFaultCode {
            return L10n.format("safety.hardware_fault_blocked", language: language, fault)
        }
        return needsModeAlignmentOnPowerOn
            ? L10n.string("hint.power.turn_on_aligned", language: language)
            : L10n.string("hint.power.turn_on", language: language)
    }

    public var isFrostProtectionActive: Bool {
        currentMode == .heat && abs(presetTemp - 10.0) < 0.01
    }

    public var vacantOrFrostBadgeText: String? {
        if isFrostProtectionActive {
            return DisplayFormatters.adaptLocalizedTemperatureProse(
                L10n.string("setpoint.frost_protection", language: language),
                locale: resolvedLocale,
                unit: temperatureUnit
            )
        }
        let range = capabilities.standardSetpointRange
        if presetTemp < range.lowerBound || presetTemp > range.upperBound {
            return L10n.string("setpoint.vacant_property", language: language)
        }
        return nil
    }

    public var setpointHint: String {
        let raw = isPoweredOn
            ? L10n.string("hint.setpoint.active", language: language)
            : L10n.string("hint.setpoint.preset", language: language)
        return DisplayFormatters.adaptLocalizedTemperatureProse(raw, locale: resolvedLocale, unit: temperatureUnit)
    }

    public var decrementTempHint: String {
        let raw: String
        if !isReachable {
            raw = L10n.string("hint.power.unreachable", language: language)
        } else if !isPaired {
            raw = L10n.string("hint.power.unpaired", language: language)
        } else if presetTemp < capabilities.standardSetpointRange.lowerBound {
            raw = L10n.string("hint.temp.frost_protection_min", language: language)
        } else if presetTemp <= capabilities.standardSetpointRange.lowerBound {
            raw = L10n.string("hint.temp.decrement_min", language: language)
        } else {
            raw = L10n.string("hint.temp.decrement", language: language)
        }
        return DisplayFormatters.adaptLocalizedTemperatureProse(raw, locale: resolvedLocale, unit: temperatureUnit)
    }

    public var incrementTempHint: String {
        let raw: String
        if !isReachable {
            raw = L10n.string("hint.power.unreachable", language: language)
        } else if !isPaired {
            raw = L10n.string("hint.power.unpaired", language: language)
        } else if presetTemp < capabilities.standardSetpointRange.lowerBound {
            raw = L10n.string("hint.temp.exit_frost_protection", language: language)
        } else if presetTemp > capabilities.standardSetpointRange.upperBound {
            raw = L10n.string("setpoint.vacant_property", language: language)
        } else if presetTemp >= capabilities.standardSetpointRange.upperBound {
            raw = L10n.string("hint.temp.increment_max", language: language)
        } else {
            raw = L10n.string("hint.temp.increment", language: language)
        }
        return DisplayFormatters.adaptLocalizedTemperatureProse(raw, locale: resolvedLocale, unit: temperatureUnit)
    }

    public var fanOnlyHint: String {
        L10n.string("hint.temp.fan_only", language: language)
    }

    /// Rich explanation for each `ACMode` pill—never echoes just the 1-word label.
    public func modeHint(for mode: ACMode) -> String {
        if let conflict = modeConflictReasons[mode] {
            return L10n.format("hint.mode.conflict_wrap", language: language, conflict)
        }

        let key: String
        switch mode {
        case .auto: key = "hint.mode.auto"
        case .cool: key = "hint.mode.cool"
        case .heat: key = "hint.mode.heat"
        case .dry: key = "hint.mode.dry"
        case .fan: key = "hint.mode.fan"
        }

        var text = L10n.string(key, language: language)
        if !canControl {
            text += L10n.string("hint.mode.suffix_readonly", language: language)
        } else if !isPoweredOn {
            text += L10n.string("hint.mode.suffix_direct_on", language: language)
        }
        return text
    }

    /// Rich explanation for each fan speed pill (`Auto`, `1`...`4`).
    public func fanSpeedHint(for speed: FanSpeed) -> String {
        if !allowsManualFanSpeed && speed != .auto {
            return L10n.string("hint.fan.dry_locked", language: language)
        }
        let key: String
        switch speed {
        case .auto: key = "hint.fan.auto"
        case .quiet: key = "hint.fan.1"
        case .low: key = "hint.fan.2"
        case .medium: key = "hint.fan.3"
        case .high: key = "hint.fan.4"
        }

        var text = L10n.string(key, language: language)
        if !canControl {
            text += L10n.string("hint.fan.suffix_readonly", language: language)
        } else if !isPoweredOn {
            text += L10n.string("hint.fan.suffix_preset", language: language)
        }
        return text
    }

    /// Rich explanation for vertical louver position (`0...4`), including 3D-Auto / OFF context.
    public func louverUDHint(for value: Int) -> String {
        let clamped = (0...4).contains(value) ? value : 0
        var text = L10n.string("hint.louver.ud.\(clamped)", language: language)
        text += louverSuffix()
        return text
    }

    /// Rich explanation for horizontal louver position (`0...7`), including 3D-Auto / OFF context.
    public func louverLRHint(for value: Int) -> String {
        let clamped = (0...7).contains(value) ? value : 0
        var text = L10n.string("hint.louver.lr.\(clamped)", language: language)
        text += louverSuffix()
        return text
    }

    private func louverSuffix() -> String {
        var suffix = ""
        if manualLouversDimmed {
            suffix += L10n.string("hint.louver.suffix_3d_auto", language: language)
        }
        if !canControl {
            suffix += L10n.string("hint.louver.suffix_readonly", language: language)
        } else if !isPoweredOn {
            suffix += L10n.string("hint.louver.suffix_preset", language: language)
        }
        return suffix
    }

    public var louverDisclosureHint: String {
        L10n.string("hint.louver.disclosure", language: language)
    }

    public var louverUDHeaderHint: String {
        L10n.string("hint.louver.ud.header", language: language)
    }

    public var louverLRHeaderHint: String {
        L10n.string("hint.louver.lr.header", language: language)
    }

    public var entrust3DAutoHint: String {
        if !hasLeftRightVaneHardware {
            return L10n.string("hint.toggle.3d_auto.no_lr", language: language)
        }
        if !currentMode.supports3DAuto {
            return L10n.string("hint.toggle.3d_auto.unsupported_mode", language: language)
        }
        return L10n.string("hint.toggle.3d_auto", language: language)
    }

    /// Connector-derived Self-Clean tooltip without exposing hardware bitmasks to UI views.
    public var activeSelfCleanHint: String {
        capabilities.supportsSelfClean
            ? L10n.string("hint.toggle.self_clean.supported", language: language)
            : L10n.string("hint.toggle.self_clean.unsupported", language: language)
    }

    /// Explains coil drying Self-Clean cycle—or why the toggle is disabled for non-supporting unit capabilities.
    public func selfCleanHint(supportsSelfClean: Bool) -> String {
        supportsSelfClean
            ? L10n.string("hint.toggle.self_clean.supported", language: language)
            : L10n.string("hint.toggle.self_clean.unsupported", language: language)
    }

    public var indoorTelemetryHint: String {
        L10n.string("hint.telemetry.indoor", language: language)
    }

    public var outdoorTelemetryHint: String {
        L10n.string("hint.telemetry.outdoor", language: language)
    }

    public var compressorTelemetryHint: String {
        if !isPoweredOn || !hasState {
            return L10n.string("hint.telemetry.compressor.off", language: language)
        }
        return compressorRunning
            ? L10n.string("hint.telemetry.compressor.active", language: language)
            : L10n.string("hint.telemetry.compressor.standby", language: language)
    }

    public var energyTelemetryHint: String {
        L10n.string("hint.telemetry.energy", language: language)
    }

    public var lockBannerHint: String {
        L10n.string("hint.lock_banner", language: language)
    }

    public var pairingCalloutHint: String {
        L10n.string("hint.pairing.callout", language: language)
    }

    public var detailsButtonHint: String {
        L10n.string("hint.details.button", language: language)
    }

    public func errorBannerHint(errorCode: String) -> String {
        errorCode.uppercased().hasPrefix("M")
            ? L10n.string("hint.error_banner.conflict", language: language)
            : L10n.string("hint.error_banner.fault", language: language)
    }

    // MARK: - UnitDetailsPopover Row Hints

    public var endpointDetailHint: String { L10n.string("hint.details.endpoint", language: language) }
    public var airconIdDetailHint: String { L10n.string("hint.details.aircon_id", language: language) }
    public var firmwareDetailHint: String { L10n.string("hint.details.firmware", language: language) }
    public var outdoorGroupDetailHint: String { L10n.string("hint.details.group", language: language) }
    public var pairingDetailHint: String { L10n.string("hint.details.pairing", language: language) }
    public var slotsDetailHint: String { L10n.string("hint.details.slots", language: language) }
    public var lastSourceDetailHint: String { L10n.string("hint.details.last_source", language: language) }

    // MARK: - Substate Headline Formatting

    private static func substateHeadline(
        substate: OperatingSubstate,
        state: ACState,
        locale: Locale,
        language: AppLanguage,
        temperatureUnit: TemperatureDisplayUnit
    ) -> String {
        switch substate {
        case .off:
            return L10n.string("status.off", language: language)
        case .modeConflictStandby(let code):
            return L10n.format("status.mode_conflict_standby", language: language, code)
        case .hardwareFault(let code):
            return L10n.format("status.hardware_fault", language: language, code)
        case .active:
            let tempStr = DisplayFormatters.temperature(state.presetTemp, locale: locale, unit: temperatureUnit)
            switch state.mode {
            case .heat: return L10n.format("status.heating_to", language: language, tempStr)
            case .cool: return L10n.format("status.cooling_to", language: language, tempStr)
            case .dry: return L10n.format("status.drying_to", language: language, tempStr)
            case .auto: return L10n.format("status.auto_to", language: language, tempStr)
            case .fan: return L10n.string("status.fan_active", language: language)
            }
        case .setpointReached:
            return L10n.string("status.setpoint_reached", language: language)
        case .compressorProtection(let remaining):
            return L10n.format("status.compressor_protection", language: language, remaining)
        case .heatingWarmstart:
            return L10n.string("status.heating_warmstart", language: language)
        case .defrost:
            return L10n.string("status.defrost", language: language)
        case .standby:
            return L10n.string("status.standby", language: language)
        case .selfCleanDrying:
            return L10n.string("status.self_clean_drying", language: language)
        }
    }

    private static func makeBehaviorCallout(
        isReachable: Bool,
        isPaired: Bool,
        hasState: Bool,
        substate: OperatingSubstate,
        language: AppLanguage
    ) -> HardwareBehaviorCallout? {
        guard isReachable, isPaired, hasState else {
            return nil
        }
        switch substate {
        case .heatingWarmstart:
            return HardwareBehaviorCallout(
                symbolName: "thermometer.sun.fill",
                text: L10n.string("behavior.heating_warmstart", language: language),
                hint: L10n.string("hint.substate.heating_warmstart", language: language),
                isWarmAccent: true
            )
        case .defrost:
            return HardwareBehaviorCallout(
                symbolName: "thermometer.snowflake",
                text: L10n.string("behavior.defrost", language: language),
                hint: L10n.string("hint.substate.defrost", language: language),
                isWarmAccent: false
            )
        case .compressorProtection(let remaining):
            return HardwareBehaviorCallout(
                symbolName: "timer",
                text: L10n.string("behavior.compressor_protection", language: language),
                hint: L10n.format("hint.substate.compressor_protection", language: language, remaining),
                isWarmAccent: false
            )
        case .selfCleanDrying:
            return HardwareBehaviorCallout(
                symbolName: "wind",
                text: L10n.string("behavior.self_clean_drying", language: language),
                hint: L10n.string("hint.substate.self_clean_drying", language: language),
                isWarmAccent: false
            )
        case .off, .active, .setpointReached, .standby, .modeConflictStandby, .hardwareFault:
            return nil
        }
    }
}
