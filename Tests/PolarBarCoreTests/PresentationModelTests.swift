// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// PresentationModelTests.swift — Suite 9: Pure UI Presentation Models
//
// Validates deterministic view-state mapping without mounting SwiftUI windows:
//   - UnitCardPresentation: muted monochrome OFF state, .mint tint on Fan mode,
//     3D-Auto louver dimming, Fan-only stepper hiding, and hero subtitles.
//   - SettingsPairingRowPresentation: mutually exclusive Pair / Unpair buttons
//     and offline / slot-full disabled guards.
//   - MenuBarSummaryPresentation: 0, 1-2, and 3+ unit formatting, unreachable
//     filtering, and zero-NaN safety when all units are offline.
// ============================================================================

import Foundation
import SwiftUI
import Testing
@testable import PolarBarCore
@testable import PolarBarUI

@Suite("Pure UI Presentation Model Tests")
struct PresentationModelTests {
    private func makeUnit(name: String = "Test Room", host: String = "192.0.2.10") -> ACUnitConfig {
        ACUnitConfig(name: name, host: host, port: 51443, scheme: "https", airconId: "aabbccddeeff")
    }

    @Test("UnitCardPresentation enforces monochrome OFF state, .mint Fan tint, 3D-Auto dimming, and Fan-only hides steppers")
    func unitCardPresentationRules() {
        let previousLang = L10n.currentLanguage
        L10n.currentLanguage = .de
        defer { L10n.currentLanguage = previousLang }

        let unit = makeUnit()

        // 1. Powered OFF paired unit -> monochrome, "Vorwahl"
        var offViewState = UnitViewState(config: unit)
        offViewState.isReachable = true
        offViewState.snapshot = UnitSnapshot(
            state: ACState(power: false, mode: .heat, presetTemp: 24.0, indoorTemp: 25.2, outdoorTemp: -0.6),
            airconId: "aabbccddeeff",
            numOfAccount: 2,
            isPaired: true
        )
        offViewState.displayedState = offViewState.snapshot?.state

        let offPres = UnitCardPresentation(
            unitState: offViewState,
            operatingSubstate: .off,
            modeConflictReasons: [:],
            locale: Locale(identifier: "de_DE")
        )
        #expect(offPres.usesActiveModeTint == false)
        #expect(offPres.setpointLabel == "Vorwahl")
        #expect(offPres.heroSubtitle.contains("Aus"))
        #expect(offPres.heroSubtitle.contains("25,2 °C"))

        // 2. Powered ON in .fan mode -> usesActiveModeTint == true, .mint != .secondary, hides steppers, "Nur Lüftung"
        var fanViewState = offViewState
        fanViewState.displayedState = ACState(power: true, mode: .fan, presetTemp: 24.0, entrust: true, indoorTemp: 23.0)
        let fanPres = UnitCardPresentation(
            unitState: fanViewState,
            operatingSubstate: .active,
            modeConflictReasons: [:],
            locale: Locale(identifier: "de_DE")
        )
        #expect(fanPres.usesActiveModeTint == true)
        #expect(fanPres.modeTint(for: .fan) == .mint)
        #expect(fanPres.modeTint(for: .fan) != .secondary)
        #expect(fanPres.showsTemperatureSteppers == false)
        #expect(fanPres.fanOnlyText == "Nur Lüftung")
        #expect(fanPres.manualLouversDimmed == true)
    }

    @Test("SettingsPairingRowPresentation shows mutually exclusive Pair and Unpair actions")
    func settingsPairingRowMutuallyExclusive() {
        let unit = makeUnit()

        // Unpaired, reachable, 1/4 slots -> shows only Pair Now (enabled)
        var unpaired = UnitViewState(config: unit)
        unpaired.isReachable = true
        unpaired.snapshot = UnitSnapshot(state: ACState(), airconId: "aabbccddeeff", numOfAccount: 1, isPaired: false)
        let p1 = SettingsPairingRowPresentation(unitState: unpaired)
        #expect(p1.showsPairButton == true)
        #expect(p1.showsUnpairButton == false)
        #expect(p1.pairButtonDisabled == false)

        // Unpaired, 4/4 slots full -> Pair Now disabled
        var fullSlots = unpaired
        fullSlots.snapshot?.numOfAccount = 4
        let p2 = SettingsPairingRowPresentation(unitState: fullSlots)
        #expect(p2.showsPairButton == true)
        #expect(p2.showsUnpairButton == false)
        #expect(p2.pairButtonDisabled == true)

        // Paired, reachable -> shows only Unpair (enabled)
        var paired = unpaired
        paired.snapshot?.isPaired = true
        let p3 = SettingsPairingRowPresentation(unitState: paired)
        #expect(p3.showsPairButton == false)
        #expect(p3.showsUnpairButton == true)
        #expect(p3.unpairButtonDisabled == false)

        // Unreachable -> disabled
        var offline = paired
        offline.isReachable = false
        let p4 = SettingsPairingRowPresentation(unitState: offline)
        #expect(p4.unpairButtonDisabled == true)
    }

    @Test("MenuBarSummaryPresentation formats 0, 1-2, and 3+ units without NaN when offline")
    func menuBarSummaryFormatting() {
        // 0 units -> nil
        let empty = MenuBarSummaryPresentation(units: [], unitStates: [:], showTempsInMenuBar: true)
        #expect(empty.text == nil)
        #expect(empty.anyPoweredOn == false)

        // 2 units (1 reachable, 1 offline) -> only reachable temp shown
        let u1 = makeUnit(name: "Room 1", host: "192.0.2.11")
        let u2 = makeUnit(name: "Room 2", host: "192.0.2.12")
        var s1 = UnitViewState(config: u1)
        s1.isReachable = true
        s1.displayedState = ACState(power: true, indoorTemp: 25.0)
        var s2 = UnitViewState(config: u2)
        s2.isReachable = false
        s2.displayedState = ACState(power: false, indoorTemp: 19.0)

        let twoUnits = MenuBarSummaryPresentation(
            units: [u1, u2],
            unitStates: [u1.id: s1, u2.id: s2],
            showTempsInMenuBar: true
        )
        #expect(twoUnits.text == "25°")
        #expect(twoUnits.anyPoweredOn == true)

        // 3 units (2 reachable, 1 offline) -> compact notch-safe average
        let u3 = makeUnit(name: "Room 3", host: "192.0.2.13")
        var s3 = UnitViewState(config: u3)
        s3.isReachable = true
        s3.displayedState = ACState(power: false, indoorTemp: 27.0)

        let threeUnits = MenuBarSummaryPresentation(
            units: [u1, u2, u3],
            unitStates: [u1.id: s1, u2.id: s2, u3.id: s3],
            showTempsInMenuBar: true
        )
        #expect(threeUnits.text == "1/3 · Ø 26°")

        // 3 units all offline -> zero-NaN safety -> nil
        var off1 = s1; off1.isReachable = false
        var off3 = s3; off3.isReachable = false
        let allOffline = MenuBarSummaryPresentation(
            units: [u1, u2, u3],
            unitStates: [u1.id: off1, u2.id: s2, u3.id: off3],
            showTempsInMenuBar: true
        )
        #expect(allOffline.text == nil)
        #expect(allOffline.anyPoweredOn == false)
    }

    @Test("UnitCardPresentation surfaces concise single-line behaviorCallout for preheating, defrost, compressor protection, and Self-Clean drying across DE/EN/JA")
    func unitCardBehaviorCalloutsAcrossLanguages() {
        let unit = makeUnit()

        for lang in [AppLanguage.de, .en, .ja] {
            var heatState = UnitViewState(config: unit)
            heatState.isReachable = true
            heatState.snapshot = UnitSnapshot(
                state: ACState(
                    power: true,
                    mode: .heat,
                    presetTemp: 26.0,
                    compressorRunning: true,
                    preheatActive: true,
                    indoorTemp: 24.0,
                    outdoorTemp: 0.5
                ),
                airconId: "aabbccddeeff",
                numOfAccount: 1,
                isPaired: true
            )
            heatState.displayedState = heatState.snapshot?.state

            let warmstartPres = UnitCardPresentation(
                unitState: heatState,
                operatingSubstate: .heatingWarmstart,
                modeConflictReasons: [:],
                locale: lang.locale,
                language: lang
            )
            #expect(warmstartPres.heroSymbolName == "thermometer.sun.fill")
            #expect(warmstartPres.heroIsWarning == false)
            #expect(warmstartPres.behaviorCallout != nil)
            #expect(warmstartPres.behaviorCallout?.isWarmAccent == true)
            #expect((warmstartPres.behaviorCallout?.text.count ?? 999) <= 70)
            #expect(warmstartPres.behaviorCallout?.text.contains("RUN") == false)
            #expect((warmstartPres.behaviorCallout?.hint.count ?? 0) >= 15)

            let defrostPres = UnitCardPresentation(
                unitState: heatState,
                operatingSubstate: .defrost,
                modeConflictReasons: [:],
                locale: lang.locale,
                language: lang
            )
            #expect(defrostPres.heroSymbolName == "thermometer.snowflake")
            #expect(defrostPres.behaviorCallout?.symbolName == "thermometer.snowflake")
            #expect(defrostPres.behaviorCallout?.isWarmAccent == false)
            #expect((defrostPres.behaviorCallout?.text.count ?? 999) <= 70)
            #expect(defrostPres.behaviorCallout?.text.contains("RUN") == false)

            // Steady-state active heating -> zero callout clutter
            let activePres = UnitCardPresentation(
                unitState: heatState,
                operatingSubstate: .active,
                modeConflictReasons: [:],
                locale: lang.locale,
                language: lang
            )
            #expect(activePres.behaviorCallout == nil)

            // Compressor protection -> timer callout that clears dynamically when liveSubstate becomes .active
            let compLockPres = UnitCardPresentation(
                unitState: heatState,
                operatingSubstate: .compressorProtection(remainingSeconds: 120),
                modeConflictReasons: [:],
                locale: lang.locale,
                language: lang
            )
            #expect(compLockPres.behaviorCallout?.symbolName == "timer")
            #expect(compLockPres.behaviorCallout?.isWarmAccent == false)
            #expect((compLockPres.behaviorCallout?.text.count ?? 999) <= 70)
            #expect(compLockPres.behaviorCallout(for: .active) == nil)

            // Post-cooling Self-Clean drying while powered OFF -> wind symbol & callout
            var dryOffState = heatState
            dryOffState.snapshot?.state = ACState(power: false, mode: .cool, presetTemp: 23.0, selfClean: true, indoorTemp: 24.0)
            dryOffState.displayedState = dryOffState.snapshot?.state
            let selfCleanPres = UnitCardPresentation(
                unitState: dryOffState,
                operatingSubstate: .selfCleanDrying,
                modeConflictReasons: [:],
                locale: lang.locale,
                language: lang
            )
            #expect(selfCleanPres.heroSymbolName == "wind")
            #expect(selfCleanPres.behaviorCallout?.symbolName == "wind")
            #expect((selfCleanPres.behaviorCallout?.text.count ?? 999) <= 70)

            // Unpaired or unreachable units never stack behavior callouts
            var unpairedState = heatState
            unpairedState.snapshot?.isPaired = false
            let unpairedPres = UnitCardPresentation(
                unitState: unpairedState,
                operatingSubstate: .heatingWarmstart,
                modeConflictReasons: [:],
                locale: lang.locale,
                language: lang
            )
            #expect(unpairedPres.behaviorCallout == nil)
        }
    }
}
