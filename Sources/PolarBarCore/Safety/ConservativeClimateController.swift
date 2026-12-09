// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ConservativeClimateController.swift — Anti-Clobber Write Planner (`..`)
//
// Pure, deterministic planner validating and translating HomeKit and `polarbar`
// intents into safe `ACState` mutations while preserving:
//   - Unconditional Emergency OFF priority (``)
//   - Paired & reachable guards (``)
//   - Active `E*` hardware fault blocking (``)
//   - Setpoint bounds (`18.0...30.0 °C` rounded to `0.5 °C`, ``)
//   - `.fan` atomic setpoint rejection, `.dry`/`.fan`/`.auto` mode preservation,
//     `10.0 °C` Frost-Protection echo guard, and zero fan/louver/3D-Auto
//     clobbering (``)
//   - `targetState == nil` auto-alignment vs `targetState != nil` fail-closed
//     Multi-Split cycle checking (``).
// ============================================================================

import Foundation

/// Sibling state snapshot used for shared-group Multi-Split cycle safety checks.
public struct ConservativeSiblingSnapshot: Sendable {
    public let unit: ACUnitConfig
    public let isReachable: Bool
    public let state: ACState?
    public let displayedState: ACState?
    public let lastUpdated: Date?
    public let hasInFlightOff: Bool

    public init(
        unit: ACUnitConfig,
        isReachable: Bool,
        state: ACState?,
        displayedState: ACState?,
        lastUpdated: Date?,
        hasInFlightOff: Bool = false
    ) {
        self.unit = unit
        self.isReachable = isReachable
        self.state = state
        self.displayedState = displayedState
        self.lastUpdated = lastUpdated
        self.hasInFlightOff = hasInFlightOff
    }
}

/// Validated, side-effect-free write plan produced by `ConservativeClimatePlanner`.
public struct ConservativeWritePlan: Equatable, Sendable {
    public let isEmergencyOff: Bool
    public let power: Bool
    public let targetMode: ACMode
    public let targetCycleGroup: CycleGroup
    public let targetSetpointCelsius: Double?
    public let alignedFromMode: ACMode?
    public let alignedSiblingName: String?
    public let immediate: Bool
    public let requiresHomeKitRollbackEvent: Bool
    public let mutate: @Sendable (inout ACState) -> Void

    public static func == (lhs: ConservativeWritePlan, rhs: ConservativeWritePlan) -> Bool {
        lhs.isEmergencyOff == rhs.isEmergencyOff
            && lhs.power == rhs.power
            && lhs.targetMode == rhs.targetMode
            && lhs.targetCycleGroup == rhs.targetCycleGroup
            && lhs.targetSetpointCelsius == rhs.targetSetpointCelsius
            && lhs.alignedFromMode == rhs.alignedFromMode
            && lhs.alignedSiblingName == rhs.alignedSiblingName
            && lhs.immediate == rhs.immediate
            && lhs.requiresHomeKitRollbackEvent == rhs.requiresHomeKitRollbackEvent
    }
}

/// Pure write-validation & anti-clobber planner shared across GUI, HomeKit, and `polarbar`.
public enum ConservativeClimatePlanner {

    public static func planWrite(
        intent: ConservativeClimateIntent,
        unit: ACUnitConfig,
        isPaired: Bool,
        isReachable: Bool,
        currentState: ACState?,
        confirmedState: ACState?,
        siblings: [ConservativeSiblingSnapshot],
        now: Date = Date(),
        language: AppLanguage? = nil
    ) -> Result<ConservativeWritePlan, ConservativeWriteError> {
        // 1. Unpaired & Offline guards (``)
        guard isPaired else {
            return .failure(.unitNotPaired)
        }
        guard isReachable, let state = currentState else {
            return .failure(.unitUnreachable)
        }

        // 2. Unconditional Emergency OFF priority (``):
        // Short-circuit ALL mode/temp/fault/conflict checks whenever OFF is requested.
        if case .turnOff = intent {
            return .success(makeOffPlan(state: state))
        }
        if case .homeKitComposite(let active, _, _, _) = intent, active == false {
            return .success(makeOffPlan(state: state))
        }

        // 3. Active E* hardware fault guard (``, ``)
        if let fault = state.activeHardwareFaultCode ?? confirmedState?.activeHardwareFaultCode {
            return .failure(.hardwareFaultBlocked(code: fault))
        }

        // 4. Decode intent requirements
        let requestedTargetState: ConservativeTargetMode?
        let wantsPowerOn: Bool
        let immediate: Bool
        let hasAnyThreshold: Bool
        let heatingThreshold: Double?
        let coolingThreshold: Double?
        let explicitTemp: Double?

        switch intent {
        case .turnOn:
            requestedTargetState = nil
            wantsPowerOn = true
            immediate = true
            hasAnyThreshold = false
            heatingThreshold = nil
            coolingThreshold = nil
            explicitTemp = nil
        case .turnOff:
            return .success(makeOffPlan(state: state))
        case .setMode(let mode, let tempCelsius):
            requestedTargetState = mode
            wantsPowerOn = true
            immediate = true
            hasAnyThreshold = (tempCelsius != nil)
            heatingThreshold = (mode == .heat) ? tempCelsius : nil
            coolingThreshold = (mode == .cool) ? tempCelsius : nil
            explicitTemp = tempCelsius
        case .setTemperature(let tempCelsius):
            requestedTargetState = nil
            wantsPowerOn = state.power
            immediate = true
            hasAnyThreshold = true
            heatingThreshold = nil
            coolingThreshold = nil
            explicitTemp = tempCelsius
        case .homeKitComposite(let active, let targetState, let hThresh, let cThresh):
            requestedTargetState = targetState
            wantsPowerOn = (active == true) || state.power
            let powerTurningOn = (active == true && !state.power)
            let modeChanging = targetState != nil && targetState != ConservativeClimateProjection.projectedTargetMode(for: state)
            immediate = powerTurningOn || modeChanging
            hasAnyThreshold = (hThresh != nil) || (cThresh != nil)
            heatingThreshold = hThresh
            coolingThreshold = cThresh
            explicitTemp = nil
        }

        // 5. Validate numeric setpoint bounds upfront (``)
        for candidateTemp in [explicitTemp, heatingThreshold, coolingThreshold].compactMap({ $0 }) {
            guard candidateTemp.isFinite, (18.0...30.0).contains(candidateTemp) else {
                return .failure(.invalidSetpoint(candidateTemp))
            }
        }

        // 6. Resolve target ACMode & Multi-Split compatibility (``, ``)
        var resolvedMode = state.mode
        var alignedFromMode: ACMode?
        var alignedSiblingName: String?
        let shouldCheckConflict: Bool = {
            if !wantsPowerOn { return false }
            guard let confirmed = confirmedState, confirmed.power else { return true }
            return false
        }()

        if let reqMode = requestedTargetState {
            let currentProjected = ConservativeClimateProjection.projectedTargetMode(for: state)
            if reqMode == currentProjected && (state.mode == .dry || state.mode == .fan) {
                // Preserve `.dry` and `.fan` only; `.auto` resolves explicitly to `.heat`/`.cool` (``).
                resolvedMode = state.mode
            } else {
                resolvedMode = reqMode.acMode
            }
            let needsConflictCheck = wantsPowerOn && (
                !(confirmedState?.power == true && confirmedState?.mode.cycleGroup == resolvedMode.cycleGroup)
            )
            if needsConflictCheck,
               let conflict = siblingConflictReason(candidate: resolvedMode, unit: unit, siblings: siblings, now: now, language: language) {
                return .failure(.multiSplitConflict(reason: conflict))
            }
        } else if wantsPowerOn {
            if !state.power && !unit.isStandaloneGroup {
                if let initialConflict = siblingConflictReason(candidate: resolvedMode, unit: unit, siblings: siblings, now: now, language: language) {
                    // Auto-align ONLY when targetState == nil (``), selecting `.heat` or `.cool` matching
                    // the active sibling cycle, and failing closed if sibling is `.auto` or unpolled.
                    if let aligned = autoAlignConservativeMode(unit: unit, siblings: siblings, now: now),
                       siblingConflictReason(candidate: aligned.mode, unit: unit, siblings: siblings, now: now, language: language) == nil {
                        alignedFromMode = resolvedMode
                        alignedSiblingName = aligned.siblingName
                        resolvedMode = aligned.mode
                    } else {
                        return .failure(.multiSplitConflict(reason: initialConflict))
                    }
                }
            } else if shouldCheckConflict,
                      let conflict = siblingConflictReason(candidate: resolvedMode, unit: unit, siblings: siblings, now: now, language: language) {
                return .failure(.multiSplitConflict(reason: conflict))
            }
        }

        // 7. Reject `.fan` threshold/temp writes atomically (``)
        if resolvedMode == .fan && hasAnyThreshold {
            return .failure(.temperatureUnsupportedInFanMode)
        }

        // 8. Select strictly the active-mode HomeKit threshold (``) while preserving `10.0 °C` Frost Protection on OFF -> ON (``)
        let activeThreshold: Double? = (resolvedMode == .heat) ? heatingThreshold : coolingThreshold
        let inactiveThreshold: Double? = (resolvedMode == .heat) ? coolingThreshold : heatingThreshold
        let requestedRawTemp: Double? = explicitTemp ?? activeThreshold

        var needsHomeKitRollbackEvent = false
        if explicitTemp == nil {
            if inactiveThreshold != nil && activeThreshold == nil {
                needsHomeKitRollbackEvent = true
            } else if let a = activeThreshold, let b = inactiveThreshold, abs(a - b) > 0.01 {
                needsHomeKitRollbackEvent = true
            }
        }

        let roundedTemp: Double? = requestedRawTemp.map { ($0 * 2.0).rounded() / 2.0 }
        let isFrost = (state.mode == .heat && abs(state.presetTemp - 10.0) < 0.01)

        let finalSetpoint: Double?
        if resolvedMode == .fan {
            finalSetpoint = nil
        } else if let roundedTemp {
            if resolvedMode == .heat && isFrost && !state.power && wantsPowerOn && roundedTemp == 18.0 && explicitTemp == nil {
                // HomeKit clamped 10.0 °C -> 18.0 °C echo on OFF -> ON: preserve 10.0 °C Frost Protection (``)
                finalSetpoint = nil
            } else {
                finalSetpoint = roundedTemp
            }
        } else {
            finalSetpoint = nil
        }

        let capturedPower: Bool? = wantsPowerOn ? true : nil
        let capturedMode = resolvedMode
        let capturedTemp = finalSetpoint

        let plan = ConservativeWritePlan(
            isEmergencyOff: false,
            power: capturedPower ?? state.power,
            targetMode: capturedMode,
            targetCycleGroup: capturedMode.cycleGroup,
            targetSetpointCelsius: capturedTemp,
            alignedFromMode: alignedFromMode,
            alignedSiblingName: alignedSiblingName,
            immediate: immediate,
            requiresHomeKitRollbackEvent: needsHomeKitRollbackEvent,
            mutate: { s in
                if let capturedPower {
                    s.power = capturedPower
                }
                if s.mode != capturedMode {
                    s.mode = capturedMode
                }
                if let capturedTemp, s.mode != .fan {
                    s.presetTemp = capturedTemp
                }
            }
        )
        return .success(plan)
    }

    private static func makeOffPlan(state: ACState) -> ConservativeWritePlan {
        ConservativeWritePlan(
            isEmergencyOff: true,
            power: false,
            targetMode: state.mode,
            targetCycleGroup: state.mode.cycleGroup,
            targetSetpointCelsius: nil,
            alignedFromMode: nil,
            alignedSiblingName: nil,
            immediate: true,
            requiresHomeKitRollbackEvent: false,
            mutate: { s in
                let wasSelfCleanDrying = !s.power && s.selfClean
                s.power = false
                if wasSelfCleanDrying {
                    s.selfClean = false
                }
            }
        )
    }

    /// Evaluates Multi-Split sibling compatibility for a candidate mode (``, ``, ``).
    public static func siblingConflictReason(
        candidate: ACMode,
        unit: ACUnitConfig,
        siblings: [ConservativeSiblingSnapshot],
        now: Date = Date(),
        language: AppLanguage? = nil
    ) -> String? {
        guard !unit.isStandaloneGroup else { return nil }
        let targetGroup = unit.normalizedOutdoorGroupID

        for sibling in siblings where sibling.unit.id != unit.id && sibling.unit.normalizedOutdoorGroupID == targetGroup {
            if sibling.hasInFlightOff {
                // Sibling currently has an in-flight OFF flush (``); drainReadyMutations will
                // await its completion and abort ON if that OFF fails.
                continue
            }
            if sibling.state == nil && sibling.displayedState == nil {
                return L10n.format("conflict.stale_sibling_lock", language: language, sibling.unit.name)
            }

            let isRecentlySeen = sibling.isReachable
                || (sibling.lastUpdated.map { now.timeIntervalSince($0) <= 120.0 } ?? false)
            let activeModes = [sibling.state, sibling.displayedState]
                .compactMap { $0 }
                .filter(\.power)
                .map(\.mode)

            if isRecentlySeen {
                for mode in activeModes {
                    if mode == .auto || candidate == .auto || !candidate.isCompatible(withActiveSiblingModes: [mode]) {
                        return L10n.format("conflict.locked_by_sibling", language: language, sibling.unit.name, mode.localizedName(language: language))
                    }
                }
            } else if !activeModes.isEmpty {
                if candidate == .auto || activeModes.contains(.auto) || !candidate.isCompatible(withActiveSiblingModes: activeModes) {
                    return L10n.format("conflict.stale_sibling_lock", language: language, sibling.unit.name)
                }
            }
        }
        return nil
    }

    /// Auto-aligns ONLY to `.heat` or `.cool` matching the active sibling cycle.
    /// Fails closed (returns `nil`) if any sibling is unpolled or running `.auto`.
    private static func autoAlignConservativeMode(
        unit: ACUnitConfig,
        siblings: [ConservativeSiblingSnapshot],
        now: Date
    ) -> (mode: ACMode, siblingName: String?)? {
        guard !unit.isStandaloneGroup else { return nil }
        let targetGroup = unit.normalizedOutdoorGroupID
        var activePairs: [(name: String, mode: ACMode)] = []

        for sibling in siblings where sibling.unit.id != unit.id && sibling.unit.normalizedOutdoorGroupID == targetGroup {
            if sibling.hasInFlightOff {
                // Sibling currently has an in-flight OFF flush (``); drainReadyMutations will
                // await its completion and abort ON if that OFF fails.
                continue
            }
            if sibling.state == nil && sibling.displayedState == nil {
                return nil
            }
            let isRecentlySeen = sibling.isReachable
                || (sibling.lastUpdated.map { now.timeIntervalSince($0) <= 120.0 } ?? false)
            let modes = [sibling.state, sibling.displayedState]
                .compactMap { $0 }
                .filter(\.power)
                .map(\.mode)
            if !isRecentlySeen && !modes.isEmpty {
                for m in modes { activePairs.append((sibling.unit.name, m)) }
            } else {
                for m in modes { activePairs.append((sibling.unit.name, m)) }
            }
        }

        guard !activePairs.isEmpty else { return nil }
        let groups = Set(activePairs.map(\.mode.cycleGroup))
        guard groups.count == 1, let singleGroup = groups.first else {
            return nil
        }
        switch singleGroup {
        case .heating:
            return (.heat, activePairs.first?.name)
        case .cooling:
            return (.cool, activePairs.first?.name)
        case .auto:
            // Never auto-align into `.auto` or across `.auto` siblings on conservative interfaces.
            return nil
        }
    }
}
