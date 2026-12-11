// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// MenuBarSummaryPresentation.swift — Notch-Safe Menu Bar Label & Popover Layout
//
// Produces adaptive status symbols, compact status text, two-line room-stack
// rows, and universal tooltips for the macOS menu bar across four styles:
//   1. `.smart` (default): quiet icon when idle; mode/protective symbol +
//      current→target (or active count) when running; alert badge on faults.
//   2. `.roomStack`: two-line compact room matrix (`WZ ❄ 26▸23°` / `SZ —`).
//   3. `.compactCount`: mode/status symbol + active unit count (`1`, `2`, ...).
//   4. `.iconOnly`: dynamic status/mode/alert symbol without label text.
//
// Layout Invariant:
//   - `usesScrollContainer`: `false` for 0–2 units, `true` for 3+ units.
//     Why: Inside MenuBarExtra(.window), NSHostingController computes sizing from
//     `fittingSize` (`idealHeight`), so wrapping 1–2 cards in an unbounded
//     ScrollView collapses them to 0 pt and shows an empty gray popover.
// ============================================================================

import Foundation
import PolarBarCore

/// One horizontal row rendered inside the two-line `.roomStack` menu bar status image.
public struct MenuBarStackRow: Equatable, Sendable {
    public let label: String
    public let symbolName: String?
    public let valueText: String
    public let isEmphasized: Bool

    public init(
        label: String,
        symbolName: String?,
        valueText: String,
        isEmphasized: Bool
    ) {
        self.label = label
        self.symbolName = symbolName
        self.valueText = valueText
        self.isEmphasized = isEmphasized
    }
}

/// Pure presentation model for the `MenuBarExtra` label and popover scroll layout.
public struct MenuBarSummaryPresentation: Equatable, Sendable {
    public let style: MenuBarDisplayStyle
    public let anyPoweredOn: Bool
    public let symbolName: String
    public let text: String?
    public let stackRows: [MenuBarStackRow]
    public let usesScrollContainer: Bool
    public let hoverHint: String

    private struct UnitEntry {
        let unit: ACUnitConfig
        let isReachable: Bool
        let hasReachabilityAlert: Bool
        let hasTLSMismatch: Bool
        let state: ACState?
        let substate: OperatingSubstate
        let faultOrConflictCode: String?
    }

    public init(
        units: [ACUnitConfig],
        unitStates: [UUID: UnitViewState],
        style: MenuBarDisplayStyle = .smart,
        lastCompressorStopAtByGroup: [String: Date] = [:],
        now: Date = Date(),
        language: AppLanguage? = nil,
        temperatureUnit: TemperatureDisplayUnit? = nil
    ) {
        let lang = language ?? L10n.currentLanguage
        let tempUnit = temperatureUnit ?? DisplayFormatters.currentTemperatureUnit
        self.style = style
        // Disable ScrollView entirely for 0–2 units so MenuBarExtra(.window)
        // never collapses compact cards to idealHeight == 0.
        self.usesScrollContainer = units.count >= 3

        let entries: [UnitEntry] = units.map { unit in
            let viewState = unitStates[unit.id]
            let isReachable = viewState?.isReachable == true
            // Project confirmed snapshot?.state ahead of optimistic displayedState.
            let effectiveState: ACState? = isReachable
                ? (viewState?.snapshot?.state ?? viewState?.displayedState)
                : nil
            let hasTLSMismatch: Bool
            if case .tlsCertificateMismatch = viewState?.reachabilityIssue {
                hasTLSMismatch = true
            } else {
                hasTLSMismatch = false
            }
            let hasReachabilityAlert = !isReachable
                && ((viewState?.consecutiveFailures ?? 0) > 0 || viewState?.reachabilityIssue != nil)

            let substate: OperatingSubstate
            if let effectiveState {
                let groupKey = SharedHVACRuntimeState.canonicalRuntimeGroupKey(for: unit)
                substate = OperatingSubstate.evaluate(
                    state: effectiveState,
                    lastGroupCompressorStopAt: lastCompressorStopAtByGroup[groupKey],
                    now: now
                )
            } else {
                substate = .off
            }

            let faultOrConflictCode: String?
            if let hwFault = effectiveState?.activeHardwareFaultCode {
                faultOrConflictCode = hwFault
            } else if case .modeConflictStandby(let conflictCode) = substate {
                faultOrConflictCode = conflictCode
            } else {
                faultOrConflictCode = nil
            }

            return UnitEntry(
                unit: unit,
                isReachable: isReachable,
                hasReachabilityAlert: hasReachabilityAlert,
                hasTLSMismatch: hasTLSMismatch,
                state: effectiveState,
                substate: substate,
                faultOrConflictCode: faultOrConflictCode
            )
        }

        let activeEntries = entries.filter { $0.state?.power == true }
        let activeCount = activeEntries.count
        self.anyPoweredOn = activeCount > 0

        let temps = entries.compactMap { $0.state?.indoorTemp }
        let tempSummaryForHint: String
        if temps.isEmpty {
            tempSummaryForHint = ""
        } else {
            let avgCelsius = temps.reduce(0.0, +) / Double(temps.count)
            let avgRounded = DisplayFormatters.roundedIntegerTemperature(avgCelsius, unit: tempUnit)
            let unitSym = DisplayFormatters.temperatureUnitSymbol(unit: tempUnit)
            tempSummaryForHint = " (Ø \(avgRounded) \(unitSym))"
        }

        if units.isEmpty {
            self.hoverHint = L10n.string("hint.menubar.summary_empty", language: lang)
        } else {
            self.hoverHint = L10n.format("hint.menubar.summary", language: lang, activeCount, units.count, tempSummaryForHint)
        }

        let firstFaultEntry = entries.first { $0.faultOrConflictCode != nil }
        let anyReachabilityAlert = entries.contains { $0.hasReachabilityAlert }
        let anyTLSMismatch = entries.contains { $0.hasTLSMismatch }
        let anySelfCleanDrying = entries.contains { $0.substate == .selfCleanDrying }

        let resolvedSymbol: String
        if firstFaultEntry != nil || anyTLSMismatch {
            resolvedSymbol = "exclamationmark.triangle.fill"
        } else if activeEntries.count == 1, let only = activeEntries.first, let state = only.state {
            resolvedSymbol = Self.symbolForActiveUnit(state: state, substate: only.substate)
        } else if activeEntries.count >= 2 {
            resolvedSymbol = Self.symbolForMultipleActiveUnits(activeEntries)
        } else if anySelfCleanDrying {
            resolvedSymbol = "sparkles"
        } else if anyReachabilityAlert {
            resolvedSymbol = "exclamationmark.triangle.fill"
        } else {
            resolvedSymbol = "fanblades"
        }
        self.symbolName = resolvedSymbol

        guard !units.isEmpty else {
            self.text = nil
            self.stackRows = []
            return
        }

        let roomLabels = Self.abbreviatedRoomLabels(for: units)

        switch style {
        case .iconOnly:
            self.text = nil
            self.stackRows = []

        case .compactCount:
            self.stackRows = []
            if let faultCode = firstFaultEntry?.faultOrConflictCode {
                self.text = faultCode
            } else if activeCount > 0 {
                self.text = "\(activeCount)"
            } else {
                self.text = nil
            }

        case .smart:
            self.stackRows = []
            if let faultEntry = firstFaultEntry, let faultCode = faultEntry.faultOrConflictCode {
                if units.count >= 2, let roomCode = roomLabels[faultEntry.unit.id] {
                    self.text = "\(roomCode) \(faultCode)"
                } else {
                    self.text = faultCode
                }
            } else if activeEntries.count == 1, let only = activeEntries.first, let state = only.state {
                let prefix = units.count >= 2 ? "\(roomLabels[only.unit.id] ?? "") " : ""
                self.text = Self.smartSingleActiveText(
                    state: state,
                    substate: only.substate,
                    prefix: prefix,
                    roomOnlyFallback: units.count >= 2 ? roomLabels[only.unit.id] : nil,
                    tempUnit: tempUnit
                )
            } else if activeEntries.count >= 2 {
                self.text = Self.smartMultiActiveText(
                    activeEntries: activeEntries,
                    totalUnits: units.count,
                    tempUnit: tempUnit
                )
            } else {
                self.text = nil
            }

        case .roomStack:
            self.text = nil
            self.stackRows = Self.buildStackRows(
                entries: entries,
                roomLabels: roomLabels,
                globalActiveSymbol: resolvedSymbol,
                tempUnit: tempUnit
            )
        }
    }

    // MARK: - Symbol & Text Helpers

    private static func symbolForActiveUnit(state: ACState, substate: OperatingSubstate) -> String {
        switch substate {
        case .hardwareFault, .modeConflictStandby:
            return "exclamationmark.triangle.fill"
        case .defrost:
            return "thermometer.snowflake"
        case .compressorProtection:
            return "hourglass"
        case .heatingWarmstart:
            return state.preheatActive ? "hourglass" : state.mode.sfSymbolName
        default:
            return state.mode.sfSymbolName
        }
    }

    private static func symbolForMultipleActiveUnits(_ activeEntries: [UnitEntry]) -> String {
        if activeEntries.contains(where: { $0.substate == .defrost }) {
            return "thermometer.snowflake"
        }
        let allWaiting = activeEntries.allSatisfy { entry in
            if case .compressorProtection = entry.substate { return true }
            if entry.substate == .heatingWarmstart && (entry.state?.preheatActive == true) { return true }
            return false
        }
        if allWaiting {
            return "hourglass"
        }
        let modes = Set(activeEntries.compactMap { $0.state?.mode })
        if modes.count == 1, let singleMode = modes.first {
            return singleMode.sfSymbolName
        }
        if modes.allSatisfy({ $0.cycleGroup == .cooling }) {
            if modes.contains(.cool) { return ACMode.cool.sfSymbolName }
            if modes.contains(.dry) { return ACMode.dry.sfSymbolName }
            return ACMode.fan.sfSymbolName
        }
        return "fanblades.fill"
    }

    private static func smartSingleActiveText(
        state: ACState,
        substate: OperatingSubstate,
        prefix: String,
        roomOnlyFallback: String?,
        tempUnit: TemperatureDisplayUnit
    ) -> String? {
        if state.mode == .fan {
            if let indoor = state.indoorTemp {
                let inDeg = DisplayFormatters.roundedIntegerTemperature(indoor, unit: tempUnit)
                return "\(prefix)\(inDeg)°"
            }
            return roomOnlyFallback
        }

        let targetDeg = DisplayFormatters.roundedIntegerTemperature(state.presetTemp, unit: tempUnit)
        if substate == .setpointReached {
            return "\(prefix)\(targetDeg)° ✓"
        }
        if let indoor = state.indoorTemp {
            let inDeg = DisplayFormatters.roundedIntegerTemperature(indoor, unit: tempUnit)
            if inDeg != targetDeg {
                return "\(prefix)\(inDeg)°→\(targetDeg)°"
            }
        }
        return "\(prefix)\(targetDeg)°"
    }

    private static func smartMultiActiveText(
        activeEntries: [UnitEntry],
        totalUnits: Int,
        tempUnit: TemperatureDisplayUnit
    ) -> String {
        let thermalStates = activeEntries.compactMap(\.state).filter { $0.mode != .fan }
        guard !thermalStates.isEmpty else {
            return "\(activeEntries.count)/\(totalUnits)"
        }
        let roundedTargets = thermalStates.map {
            DisplayFormatters.roundedIntegerTemperature($0.presetTemp, unit: tempUnit)
        }
        if Set(roundedTargets).count == 1, let commonTarget = roundedTargets.first {
            return "\(activeEntries.count)/\(totalUnits) · \(commonTarget)°"
        }
        let avgCelsius = thermalStates.map(\.presetTemp).reduce(0.0, +) / Double(thermalStates.count)
        let avgTarget = DisplayFormatters.roundedIntegerTemperature(avgCelsius, unit: tempUnit)
        return "\(activeEntries.count)/\(totalUnits) · Ø \(avgTarget)°"
    }

    // MARK: - Room Stack Builder

    private static func buildStackRows(
        entries: [UnitEntry],
        roomLabels: [UUID: String],
        globalActiveSymbol: String,
        tempUnit: TemperatureDisplayUnit
    ) -> [MenuBarStackRow] {
        guard !entries.isEmpty else { return [] }

        if entries.count == 1, let only = entries.first {
            let single = makeStackRow(
                for: only,
                label: roomLabels[only.unit.id] ?? "AC",
                tempUnit: tempUnit
            )
            return [
                MenuBarStackRow(
                    label: single.label,
                    symbolName: nil,
                    valueText: "",
                    isEmphasized: single.isEmphasized
                ),
                MenuBarStackRow(
                    label: "",
                    symbolName: single.symbolName,
                    valueText: single.valueText.isEmpty && single.symbolName == nil ? "—" : single.valueText,
                    isEmphasized: single.isEmphasized
                )
            ]
        }

        if entries.count == 2 {
            return entries.map { entry in
                makeStackRow(
                    for: entry,
                    label: roomLabels[entry.unit.id] ?? "AC",
                    tempUnit: tempUnit
                )
            }
        }

        // 3+ units: surface emphasized (fault / alert / active / Self-Clean) units within 2 rows.
        let emphasized = entries.filter { entry in
            entry.faultOrConflictCode != nil
                || entry.hasReachabilityAlert
                || entry.state?.power == true
                || entry.substate == .selfCleanDrying
        }

        if emphasized.isEmpty {
            let first = makeStackRow(
                for: entries[0],
                label: roomLabels[entries[0].unit.id] ?? "AC",
                tempUnit: tempUnit
            )
            let second = MenuBarStackRow(
                label: "+\(entries.count - 1)",
                symbolName: nil,
                valueText: "—",
                isEmphasized: false
            )
            return [first, second]
        }

        if emphasized.count == 1 {
            let top = makeStackRow(
                for: emphasized[0],
                label: roomLabels[emphasized[0].unit.id] ?? "AC",
                tempUnit: tempUnit
            )
            let bottom = MenuBarStackRow(
                label: "+\(entries.count - 1)",
                symbolName: nil,
                valueText: "—",
                isEmphasized: false
            )
            return [top, bottom]
        }

        if emphasized.count == 2 {
            return emphasized.map { entry in
                makeStackRow(
                    for: entry,
                    label: roomLabels[entry.unit.id] ?? "AC",
                    tempUnit: tempUnit
                )
            }
        }

        // 3+ simultaneously active/alerting units: show top unit + summarized overflow row.
        let top = makeStackRow(
            for: emphasized[0],
            label: roomLabels[emphasized[0].unit.id] ?? "AC",
            tempUnit: tempUnit
        )
        let remainingEmphasized = Array(emphasized.dropFirst())
        let remainingThermal = remainingEmphasized.compactMap(\.state).filter { $0.power && $0.mode != .fan }
        let overflowValue: String
        if let fault = remainingEmphasized.compactMap(\.faultOrConflictCode).first {
            overflowValue = fault
        } else if !remainingThermal.isEmpty {
            let avgCelsius = remainingThermal.map(\.presetTemp).reduce(0.0, +) / Double(remainingThermal.count)
            let avgTarget = DisplayFormatters.roundedIntegerTemperature(avgCelsius, unit: tempUnit)
            overflowValue = "Ø \(avgTarget)°"
        } else {
            overflowValue = "\(emphasized.count)/\(entries.count)"
        }
        let overflowSymbol: String? = remainingEmphasized.contains(where: { $0.faultOrConflictCode != nil || $0.hasReachabilityAlert })
            ? "exclamationmark.triangle.fill"
            : globalActiveSymbol

        let bottom = MenuBarStackRow(
            label: "+\(remainingEmphasized.count)",
            symbolName: overflowSymbol,
            valueText: overflowValue,
            isEmphasized: true
        )
        return [top, bottom]
    }

    private static func makeStackRow(
        for entry: UnitEntry,
        label: String,
        tempUnit: TemperatureDisplayUnit
    ) -> MenuBarStackRow {
        if let fault = entry.faultOrConflictCode {
            return MenuBarStackRow(
                label: label,
                symbolName: "exclamationmark.triangle.fill",
                valueText: fault,
                isEmphasized: true
            )
        }
        if entry.hasReachabilityAlert {
            return MenuBarStackRow(
                label: label,
                symbolName: "exclamationmark.triangle.fill",
                valueText: "—",
                isEmphasized: true
            )
        }
        if let state = entry.state, state.power {
            let sym = symbolForActiveUnit(state: state, substate: entry.substate)
            let valueText: String
            if state.mode == .fan {
                if let indoor = state.indoorTemp {
                    valueText = "\(DisplayFormatters.roundedIntegerTemperature(indoor, unit: tempUnit))°"
                } else {
                    valueText = ""
                }
            } else if entry.substate == .setpointReached {
                let targetDeg = DisplayFormatters.roundedIntegerTemperature(state.presetTemp, unit: tempUnit)
                valueText = "\(targetDeg)°✓"
            } else {
                let targetDeg = DisplayFormatters.roundedIntegerTemperature(state.presetTemp, unit: tempUnit)
                if let indoor = state.indoorTemp {
                    let inDeg = DisplayFormatters.roundedIntegerTemperature(indoor, unit: tempUnit)
                    valueText = (inDeg != targetDeg) ? "\(inDeg)▸\(targetDeg)°" : "\(targetDeg)°"
                } else {
                    valueText = "\(targetDeg)°"
                }
            }
            return MenuBarStackRow(
                label: label,
                symbolName: sym,
                valueText: valueText,
                isEmphasized: true
            )
        }
        if entry.substate == .selfCleanDrying {
            return MenuBarStackRow(
                label: label,
                symbolName: "sparkles",
                valueText: "",
                isEmphasized: true
            )
        }
        return MenuBarStackRow(
            label: label,
            symbolName: nil,
            valueText: "—",
            isEmphasized: false
        )
    }

    // MARK: - Deterministic Room Abbreviations

    /// Derives unique, 2–3 character notch-safe room codes across DE, EN, and JA room names.
    public static func abbreviatedRoomLabels(for units: [ACUnitConfig]) -> [UUID: String] {
        var baseByID: [UUID: String] = [:]
        var extendedByID: [UUID: String] = [:]

        for unit in units {
            let (base, extended) = deriveAbbreviationCandidates(for: unit.name)
            baseByID[unit.id] = base
            extendedByID[unit.id] = extended
        }

        // Disambiguate colliding base codes while preserving original order.
        var countsByBase: [String: Int] = [:]
        for unit in units {
            if let base = baseByID[unit.id] {
                countsByBase[base, default: 0] += 1
            }
        }

        var candidateByID: [UUID: String] = [:]
        for unit in units {
            let base = baseByID[unit.id] ?? "AC"
            if (countsByBase[base] ?? 0) > 1 {
                candidateByID[unit.id] = extendedByID[unit.id] ?? base
            } else {
                candidateByID[unit.id] = base
            }
        }

        // Final numeric disambiguation if extended prefixes still collide (e.g. identical room prefixes).
        var countsByCandidate: [String: Int] = [:]
        for unit in units {
            if let cand = candidateByID[unit.id] {
                countsByCandidate[cand, default: 0] += 1
            }
        }

        var nextIndexByBase: [String: Int] = [:]
        var resolved: [UUID: String] = [:]
        for unit in units {
            let cand = candidateByID[unit.id] ?? "AC"
            if (countsByCandidate[cand] ?? 0) > 1 {
                let base = baseByID[unit.id] ?? "AC"
                let idx = (nextIndexByBase[base] ?? 0) + 1
                nextIndexByBase[base] = idx
                resolved[unit.id] = "\(base)\(idx)"
            } else {
                resolved[unit.id] = cand
            }
        }
        return resolved
    }

    private static func deriveAbbreviationCandidates(for rawName: String) -> (base: String, extended: String) {
        let trimmed = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return ("AC", "AC") }

        if trimmed.range(of: #"[\p{Han}\p{Hiragana}\p{Katakana}]"#, options: .regularExpression) != nil {
            let compact = trimmed.filter { !$0.isWhitespace }
            let base = String(compact.prefix(2))
            let ext = String(compact.prefix(3))
            return (base.isEmpty ? "AC" : base, ext.isEmpty ? base : ext)
        }

        let tokens = trimmed
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }

        guard !tokens.isEmpty else {
            let fallback = String(trimmed.prefix(2)).uppercased()
            return (fallback, String(trimmed.prefix(3)).uppercased())
        }

        if tokens.count >= 2 {
            let firstLead = String(tokens[0].prefix(1)).uppercased()
            let secondToken = tokens[1]
            let secondPart: String
            if secondToken.allSatisfy(\.isNumber) {
                secondPart = String(secondToken.prefix(2))
            } else {
                secondPart = String(secondToken.prefix(1)).uppercased()
            }
            let base = "\(firstLead)\(secondPart)"
            let ext: String
            if tokens.count >= 3 {
                ext = "\(base)\(String(tokens[2].prefix(1)).uppercased())"
            } else {
                ext = "\(String(tokens[0].prefix(2)).uppercased())\(secondPart)"
            }
            return (base, ext)
        }

        let word = tokens[0]
        let lower = word.lowercased()
        let compoundSuffixes: [(suffix: String, code: String)] = [
            ("zimmer", "Z"),
            ("raum", "R"),
            ("geschoss", "G"),
            ("küche", "K"),
            ("kueche", "K")
        ]
        for item in compoundSuffixes where lower.count > item.suffix.count && lower.hasSuffix(item.suffix) {
            let prefixLen = word.count - item.suffix.count
            let stem = String(word.prefix(prefixLen))
            let base = "\(String(stem.prefix(1)).uppercased())\(item.code)"
            let ext = "\(String(stem.prefix(2)).uppercased())\(item.code)"
            return (base, ext)
        }

        let base = String(word.prefix(2)).uppercased()
        let ext = String(word.prefix(3)).uppercased()
        return (base, ext)
    }
}
