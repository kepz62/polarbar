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

import AppKit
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

    @Test("MenuBarSummaryPresentation formats Smart, RoomStack, CompactCount, and IconOnly across states without NaN when offline")
    func menuBarSummaryFormatting() {
        // 0 units -> nil & idle symbol across styles
        let empty = MenuBarSummaryPresentation(units: [], unitStates: [:], style: .smart)
        #expect(empty.text == nil)
        #expect(empty.stackRows.isEmpty)
        #expect(empty.symbolName == "fanblades")
        #expect(empty.anyPoweredOn == false)

        let u1 = makeUnit(name: "Wohnzimmer", host: "192.0.2.11")
        let u2 = makeUnit(name: "Room 2", host: "192.0.2.12")

        // All reachable units OFF -> Smart & CompactCount stay completely quiet (nil text), no false alerts
        var offA = UnitViewState(config: u1)
        offA.isReachable = true
        offA.displayedState = ACState(power: false, mode: .cool, presetTemp: 23.0, indoorTemp: 25.0)
        var offB = UnitViewState(config: u2)
        offB.isReachable = true
        offB.displayedState = ACState(power: false, mode: .cool, presetTemp: 23.0, indoorTemp: 26.0)

        let idleSmart = MenuBarSummaryPresentation(units: [u1, u2], unitStates: [u1.id: offA, u2.id: offB], style: .smart)
        #expect(idleSmart.text == nil)
        #expect(idleSmart.symbolName == "fanblades")
        #expect(idleSmart.anyPoweredOn == false)

        // Post-cooling Self-Clean drying while powered OFF -> sparkles icon, quiet text
        var dryingA = offA
        dryingA.displayedState = ACState(power: false, mode: .cool, presetTemp: 23.0, selfClean: true, indoorTemp: 24.0)
        let selfCleanSmart = MenuBarSummaryPresentation(units: [u1, u2], unitStates: [u1.id: dryingA, u2.id: offB], style: .smart)
        #expect(selfCleanSmart.symbolName == "sparkles")
        #expect(selfCleanSmart.text == nil)

        // 1 unit home: active cooling (26° -> 23°) and setpoint reached (23° ✓)
        var s1 = UnitViewState(config: u1)
        s1.isReachable = true
        s1.displayedState = ACState(power: true, mode: .cool, presetTemp: 23.0, compressorRunning: true, indoorTemp: 26.0)
        let singleCooling = MenuBarSummaryPresentation(units: [u1], unitStates: [u1.id: s1], style: .smart)
        #expect(singleCooling.symbolName == "snowflake")
        #expect(singleCooling.text == "26°→23°")
        #expect(singleCooling.anyPoweredOn == true)

        var sReached = s1
        sReached.displayedState = ACState(power: true, mode: .cool, presetTemp: 23.0, compressorRunning: false, indoorTemp: 23.0)
        let singleReached = MenuBarSummaryPresentation(units: [u1], unitStates: [u1.id: sReached], style: .smart)
        #expect(singleReached.symbolName == "snowflake")
        #expect(singleReached.text == "23° ✓")

        // Preheat / Defrost / Compressor protection symbols
        var sPreheat = s1
        sPreheat.displayedState = ACState(power: true, mode: .heat, presetTemp: 24.0, compressorRunning: true, preheatActive: true, indoorTemp: 20.0)
        let preheatBar = MenuBarSummaryPresentation(units: [u1], unitStates: [u1.id: sPreheat], style: .smart)
        #expect(preheatBar.symbolName == "hourglass")
        #expect(preheatBar.text == "20°→24°")

        var sDefrost = s1
        sDefrost.displayedState = ACState(power: true, mode: .heat, presetTemp: 24.0, compressorRunning: true, defrostActive: true, indoorTemp: 20.0)
        let defrostBar = MenuBarSummaryPresentation(units: [u1], unitStates: [u1.id: sDefrost], style: .smart)
        #expect(defrostBar.symbolName == "thermometer.snowflake")
        #expect(defrostBar.text == "20°→24°")

        // 2 units (1 reachable active, 1 unpolled offline) -> includes room code prefix in Smart, count in CompactCount, nil in IconOnly
        var s2 = UnitViewState(config: u2)
        s2.isReachable = false
        s2.displayedState = ACState(power: false, indoorTemp: 19.0)

        let twoUnits = MenuBarSummaryPresentation(
            units: [u1, u2],
            unitStates: [u1.id: s1, u2.id: s2],
            style: .smart
        )
        #expect(twoUnits.text == "WZ 26°→23°")
        #expect(twoUnits.symbolName == "snowflake")
        #expect(twoUnits.anyPoweredOn == true)

        let compactTwo = MenuBarSummaryPresentation(
            units: [u1, u2],
            unitStates: [u1.id: s1, u2.id: s2],
            style: .compactCount
        )
        #expect(compactTwo.text == "1")
        #expect(compactTwo.symbolName == "snowflake")

        let iconOnlyTwo = MenuBarSummaryPresentation(
            units: [u1, u2],
            unitStates: [u1.id: s1, u2.id: s2],
            style: .iconOnly
        )
        #expect(iconOnlyTwo.text == nil)
        #expect(iconOnlyTwo.symbolName == "snowflake")

        // 3 units (2 active with distinct targets 23° & 25°, 1 off) -> "2/3 · Ø 24°"
        let u3 = makeUnit(name: "Studio", host: "192.0.2.13")
        var s2Active = UnitViewState(config: u2)
        s2Active.isReachable = true
        s2Active.displayedState = ACState(power: true, mode: .cool, presetTemp: 25.0, compressorRunning: true, indoorTemp: 27.0)
        var s3 = UnitViewState(config: u3)
        s3.isReachable = true
        s3.displayedState = ACState(power: false, indoorTemp: 27.0)

        let threeUnits = MenuBarSummaryPresentation(
            units: [u1, u2, u3],
            unitStates: [u1.id: s1, u2.id: s2Active, u3.id: s3],
            style: .smart
        )
        #expect(threeUnits.text == "2/3 · Ø 24°")
        #expect(threeUnits.symbolName == "snowflake")

        // Hardware fault surfaces warning icon and fault code
        var faultState = s1
        faultState.displayedState = ACState(power: true, mode: .cool, presetTemp: 23.0, errorCode: "E36", indoorTemp: 26.0)
        let faultSmart = MenuBarSummaryPresentation(units: [u1, u2], unitStates: [u1.id: faultState, u2.id: offB], style: .smart)
        #expect(faultSmart.symbolName == "exclamationmark.triangle.fill")
        #expect(faultSmart.text == "WZ E36")

        // 3 units all unpolled at launch -> zero false warning, nil text
        var unpolled1 = s1; unpolled1.isReachable = false
        var unpolled3 = s3; unpolled3.isReachable = false
        let allUnpolled = MenuBarSummaryPresentation(
            units: [u1, u2, u3],
            unitStates: [u1.id: unpolled1, u2.id: s2, u3.id: unpolled3],
            style: .smart
        )
        #expect(allUnpolled.text == nil)
        #expect(allUnpolled.symbolName == "fanblades")
        #expect(allUnpolled.anyPoweredOn == false)

        // Confirmed offline failure (consecutiveFailures > 0) when idle -> warning icon, nil text
        var failed1 = unpolled1
        failed1.consecutiveFailures = 2
        let confirmedOffline = MenuBarSummaryPresentation(
            units: [u1],
            unitStates: [u1.id: failed1],
            style: .smart
        )
        #expect(confirmedOffline.symbolName == "exclamationmark.triangle.fill")
        #expect(confirmedOffline.text == nil)
    }

    @Test("RoomStack builds disambiguated DE/EN/JA room rows and renders a Retina-ready template NSImage")
    func roomStackRowsAbbreviationsAndImageRendering() throws {
        let u1 = makeUnit(name: "Wohnzimmer", host: "192.0.2.21")
        let u2 = makeUnit(name: "Living Room", host: "192.0.2.22")
        let u3 = makeUnit(name: "Studio", host: "192.0.2.23")
        let u4 = makeUnit(name: "Stube", host: "192.0.2.24")
        let u5 = makeUnit(name: "Flur", host: "192.0.2.25")
        let u6 = makeUnit(name: "Flügel", host: "192.0.2.26")
        let uJa = makeUnit(name: "リビング", host: "192.0.2.27")

        let labels = MenuBarSummaryPresentation.abbreviatedRoomLabels(for: [u1, u2, u3, u4, u5, u6, uJa])
        #expect(labels[u1.id] == "WZ")
        #expect(labels[u2.id] == "LR")
        #expect(labels[u3.id] == "ST1")
        #expect(labels[u4.id] == "ST2")
        #expect(labels[u5.id] == "FLU")
        #expect(labels[u6.id] == "FLÜ")
        #expect(labels[uJa.id] == "リビ")

        var st1 = UnitViewState(config: u1)
        st1.isReachable = true
        st1.displayedState = ACState(power: true, mode: .cool, presetTemp: 23.0, compressorRunning: true, indoorTemp: 26.0)

        var st2 = UnitViewState(config: u2)
        st2.isReachable = true
        st2.displayedState = ACState(power: false, mode: .cool, presetTemp: 23.0, indoorTemp: 24.0)

        let stack2 = MenuBarSummaryPresentation(
            units: [u1, u2],
            unitStates: [u1.id: st1, u2.id: st2],
            style: .roomStack
        )
        #expect(stack2.text == nil)
        #expect(stack2.stackRows == [
            MenuBarStackRow(label: "WZ", symbolName: "snowflake", valueText: "26▸23°", isEmphasized: true),
            MenuBarStackRow(label: "LR", symbolName: nil, valueText: "—", isEmphasized: false)
        ])

        let img = MenuBarStackedImageRenderer.render(rows: stack2.stackRows)
        #expect(img.isTemplate == true)
        #expect(img.size.height == 22.0)
        #expect(img.size.width >= 24.0 && img.size.width <= 96.0)
        let tiff = try #require(img.tiffRepresentation)
        let bitmap = try #require(NSBitmapImageRep(data: tiff))
        #expect(bitmap.pixelsHigh >= 22)
        // Verify non-zero alpha ink was actually drawn into the template image.
        var nonTransparentPixels = 0
        for y in 0..<bitmap.pixelsHigh {
            for x in 0..<bitmap.pixelsWide {
                if (bitmap.colorAt(x: x, y: y)?.alphaComponent ?? 0) > 0.05 {
                    nonTransparentPixels += 1
                }
            }
        }
        #expect(nonTransparentPixels > 20)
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
