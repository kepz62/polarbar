// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// MenuBarSummaryPresentation.swift — Notch-Safe Menu Bar Label & Popover Layout
//
// Produces compact status text and universal tooltips for the macOS menu bar:
//   - Filters strictly to reachable units so offline units never skew averages.
//   - 0 units or disabled preference -> icon only (`text == nil`).
//   - 1–2 units -> "25°" or "25° · 26°".
//   - 3+ units -> compact average ("1/3 · Ø 26°" or "Ø 26°") that fits safely
//     beside the MacBook camera notch without clipping.
//   - `usesScrollContainer`: `false` for 0–2 units, `true` for 3+ units.
//     Why: Inside MenuBarExtra(.window), NSHostingController computes sizing from
//     `fittingSize` (`idealHeight`), so wrapping 1–2 cards in an unbounded
//     ScrollView collapses them to 0 pt and shows an empty gray popover.
// ============================================================================

import Foundation
import PolarBarCore

/// Pure presentation model for the `MenuBarExtra` label and popover scroll layout.
public struct MenuBarSummaryPresentation: Equatable, Sendable {
    public let anyPoweredOn: Bool
    public let symbolName: String
    public let text: String?
    public let usesScrollContainer: Bool
    public let hoverHint: String

    public init(
        units: [ACUnitConfig],
        unitStates: [UUID: UnitViewState],
        showTempsInMenuBar: Bool,
        language: AppLanguage? = nil,
        temperatureUnit: TemperatureDisplayUnit? = nil
    ) {
        let lang = language ?? L10n.currentLanguage
        let tempUnit = temperatureUnit ?? DisplayFormatters.currentTemperatureUnit
        // Disable ScrollView entirely for 0–2 units so MenuBarExtra(.window)
        // never collapses compact cards to idealHeight == 0.
        self.usesScrollContainer = units.count >= 3

        let reachableStates = units.compactMap { unit -> UnitViewState? in
            guard let st = unitStates[unit.id], st.isReachable else { return nil }
            return st
        }

        let activeCount = reachableStates.filter { st in
            let s = st.snapshot?.state ?? st.displayedState
            return s?.power == true
        }.count
        self.anyPoweredOn = activeCount > 0
        self.symbolName = anyPoweredOn ? "fanblades.fill" : "fanblades"

        let temps = reachableStates.compactMap { ($0.snapshot?.state ?? $0.displayedState)?.indoorTemp }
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

        guard !units.isEmpty, showTempsInMenuBar else {
            self.text = nil
            return
        }

        if units.count <= 2 {
            if temps.isEmpty {
                self.text = nil
            } else {
                self.text = temps.map { "\(DisplayFormatters.roundedIntegerTemperature($0, unit: tempUnit))°" }.joined(separator: " · ")
            }
        } else {
            if !temps.isEmpty {
                let avgCelsius = temps.reduce(0.0, +) / Double(temps.count)
                let avg = DisplayFormatters.roundedIntegerTemperature(avgCelsius, unit: tempUnit)
                self.text = activeCount > 0 ? "\(activeCount)/\(units.count) · Ø \(avg)°" : "Ø \(avg)°"
            } else if activeCount > 0 {
                self.text = "\(activeCount)/\(units.count)"
            } else {
                self.text = nil
            }
        }
    }
}
