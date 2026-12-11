// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HoverHintsAndPopoverTests.swift — Suite 10: Menu Bar Layout, Quick Scenes
//                                   & Universal Hover Hints (v2.0.1)
//
// Strict TDD suite written first for v2.0.1:
//   1. MenuBarSummaryPresentation.usesScrollContainer layout invariant
//      (false for 0...2 units so MenuBarExtra(.window) never collapses to 0 pt;
//       true for 3+ units).
//   2. AppModel.applyQuickScene(mode:) multi-unit 1-click commands, safe skipping
//      of unpaired/offline units, and shared-group abort when an external lock
//      exceeds 15 seconds.
//   3. 4-way localization parity across on-disk Resources/{de,en}.lproj strings
//      and compiled L10n fallback tables, plus hint.* richness (>= 15 chars).
//   4. Exhaustive hover-hint coverage across UnitCardPresentation,
//      SettingsPairingRowPresentation, and MenuBarSummaryPresentation in both
//      German (.de) and English (.en).
// ============================================================================

import Foundation
import Testing
@testable import PolarBarCore
@testable import PolarBarUI

@Suite("Hover Hints, Menu Bar Quick Shortcuts & Localization Tests")
struct HoverHintsAndPopoverTests {
    private let foreignCloudID = "00000000-1111-2222-3333-444444444444"

    private var resourcesRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Resources", isDirectory: true)
    }

    @MainActor
    private func makeIsolatedContext(
        units: [ACUnitConfig],
        devicesByHost: [String: SimulatedACDevice]
    ) throws -> (model: AppModel, tempDir: URL, suiteName: String) {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarHoverQuickTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let configURL = tempDir.appendingPathComponent("config.json")
        let store = AppConfigStore(fileURL: configURL, seedFileURLs: [])
        try store.save(AppConfig(units: units))

        let suiteName = "io.github.kepz62.polarbar.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        let logger = DiagnosticLogger(enableFileLogging: false)

        let model = AppModel(
            configStore: store,
            userDefaults: defaults,
            transportFactory: { cfg in
                devicesByHost[cfg.host] ?? SimulatedACDevice(airconId: cfg.airconId)
            },
            logger: logger,
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(50),
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        return (model, tempDir, suiteName)
    }

    private func cleanup(tempDir: URL, suiteName: String) {
        try? FileManager.default.removeItem(at: tempDir)
        UserDefaults.standard.removePersistentDomain(forName: suiteName)
    }

    private func makeUnit(
        name: String = "Living Room",
        host: String = "192.0.2.10",
        airconId: String = "aabbccddeeff",
        group: String = "main"
    ) -> ACUnitConfig {
        ACUnitConfig(
            name: name,
            host: host,
            port: 51443,
            scheme: "https",
            airconId: airconId,
            outdoorGroupID: group
        )
    }

    // MARK: - 1. Popover ScrollView Collapse Invariant

    @Test("MenuBarSummaryPresentation disables ScrollView for 0...2 units and enables it for 3+ units")
    func popoverScrollContainerLayoutInvariant() {
        let units = (1...4).map { idx in
            makeUnit(name: "Raum \(idx)", host: "192.0.2.\(10 + idx)", airconId: "aa000000000\(idx)")
        }

        let summary0 = MenuBarSummaryPresentation(units: [], unitStates: [:], showTempsInMenuBar: true)
        #expect(summary0.usesScrollContainer == false)

        let summary1 = MenuBarSummaryPresentation(units: Array(units.prefix(1)), unitStates: [:], showTempsInMenuBar: true)
        #expect(summary1.usesScrollContainer == false)

        let summary2 = MenuBarSummaryPresentation(units: Array(units.prefix(2)), unitStates: [:], showTempsInMenuBar: true)
        #expect(summary2.usesScrollContainer == false)

        let summary3 = MenuBarSummaryPresentation(units: Array(units.prefix(3)), unitStates: [:], showTempsInMenuBar: true)
        #expect(summary3.usesScrollContainer == true)

        let summary4 = MenuBarSummaryPresentation(units: units, unitStates: [:], showTempsInMenuBar: true)
        #expect(summary4.usesScrollContainer == true)
    }

    // MARK: - 2. Quick Scenes vs SimulatedACDevice

    @Test("AppModel.applyQuickScene powers ON paired units and safely skips unpaired or offline units")
    @MainActor
    func quickScenePowersOnPairedAndSkipsUnpairedOrOffline() async throws {
        let u1 = makeUnit(name: "Living Room", host: "192.0.2.11", airconId: "aa1100000001", group: "main")
        let u2 = makeUnit(name: "Büro", host: "192.0.2.12", airconId: "aa1100000002", group: "main")
        let u3 = makeUnit(name: "Gästezimmer", host: "192.0.2.13", airconId: "aa1100000003", group: "standalone")
        let u4 = makeUnit(name: "Basement", host: "192.0.2.14", airconId: "aa1100000004", group: "standalone")

        let d1 = SimulatedACDevice(
            airconId: u1.airconId,
            cloudRemotes: [foreignCloudID],
            state: ACState(power: false, mode: .cool, presetTemp: 23.0)
        )
        let d2 = SimulatedACDevice(
            airconId: u2.airconId,
            cloudRemotes: [foreignCloudID],
            state: ACState(power: false, mode: .fan, presetTemp: 22.0)
        )
        let d3 = SimulatedACDevice(
            airconId: u3.airconId,
            cloudRemotes: [foreignCloudID],
            state: ACState(power: false, mode: .cool, presetTemp: 24.0)
        )
        let d4 = SimulatedACDevice(
            airconId: u4.airconId,
            cloudRemotes: [foreignCloudID],
            state: ACState(power: false, mode: .cool, presetTemp: 24.0),
            injectECONNREFUSEDCount: 10
        )

        let ctx = try makeIsolatedContext(
            units: [u1, u2, u3, u4],
            devicesByHost: [u1.host: d1, u2.host: d2, u3.host: d3, u4.host: d4]
        )
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        await ctx.model.refreshAll()
        await ctx.model.pairUnit(u1.id)
        await ctx.model.pairUnit(u2.id)
        // u3 remains intentionally unpaired; u4 remains offline.

        await ctx.model.applyQuickScene(mode: .heat)

        let s1 = await d1.state
        let s2 = await d2.state
        let s3 = await d3.state
        let cmds3 = await d3.receivedCommands
        let cmds4 = await d4.receivedCommands

        #expect(s1.power == true && s1.mode == .heat)
        #expect(s2.power == true && s2.mode == .heat)
        #expect(ctx.model.unitStates[u1.id]?.displayedState?.power == true)
        #expect(ctx.model.unitStates[u1.id]?.displayedState?.mode == .heat)
        #expect(ctx.model.unitStates[u2.id]?.displayedState?.power == true)
        #expect(ctx.model.unitStates[u2.id]?.displayedState?.mode == .heat)

        // Unpaired unit never received setAirconStat
        #expect(s3.power == false)
        #expect(!cmds3.contains("setAirconStat"))

        // Offline unit never received setAirconStat
        #expect(!cmds4.contains("setAirconStat"))
    }

    @Test("AppModel.applyQuickScene aborts shared outdoor group cleanly when a unit has external lock > 15s")
    @MainActor
    func quickSceneAbortsSharedGroupOnExternalLock() async throws {
        let now = Date(timeIntervalSince1970: 1_770_000_000)
        let u1 = makeUnit(name: "Living Room", host: "192.0.2.21", airconId: "aa2200000001", group: "main")
        let u2 = makeUnit(name: "Büro", host: "192.0.2.22", airconId: "aa2200000002", group: "main")

        let d1 = SimulatedACDevice(
            airconId: u1.airconId,
            cloudRemotes: [foreignCloudID],
            state: ACState(power: false, mode: .cool, presetTemp: 23.0),
            nowProvider: { now }
        )
        let d2 = SimulatedACDevice(
            airconId: u2.airconId,
            cloudRemotes: [foreignCloudID],
            state: ACState(power: true, mode: .cool, presetTemp: 22.0),
            nowProvider: { now }
        )

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarQuickLockTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let suiteName = "io.github.kepz62.polarbar.tests.\(UUID().uuidString)"
        defer { cleanup(tempDir: tempDir, suiteName: suiteName) }

        let configURL = tempDir.appendingPathComponent("config.json")
        let store = AppConfigStore(fileURL: configURL, seedFileURLs: [])
        try store.save(AppConfig(units: [u1, u2]))

        let model = AppModel(
            configStore: store,
            userDefaults: UserDefaults(suiteName: suiteName)!,
            transportFactory: { cfg in [u1.host: d1, u2.host: d2][cfg.host]! },
            logger: DiagnosticLogger(enableFileLogging: false),
            nowProvider: { now },
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(50),
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )

        await model.refreshAll()
        await model.pairUnit(u1.id)
        await model.pairUnit(u2.id)

        // External controller locks u2 for 45 seconds (> 15 s threshold).
        await d2.simulateExternalLANLock(secondsRemaining: 45)
        await model.refreshAll()

        let d1WritesBefore = await d1.receivedCommands.filter { $0 == "setAirconStat" }.count
        await model.applyQuickScene(mode: .heat)
        let d1WritesAfter = await d1.receivedCommands.filter { $0 == "setAirconStat" }.count

        // Neither unit should be partially switched to Heat (preventing M00 conflict).
        let state1 = await d1.state
        let state2 = await d2.state
        #expect(state1.power == false)
        #expect(state2.mode == .cool)
        #expect(d1WritesAfter == d1WritesBefore)

        let notices = [model.unitStates[u1.id]?.noticeBanner, model.unitStates[u2.id]?.noticeBanner].compactMap { $0 }
        #expect(!notices.isEmpty)
        #expect(notices.allSatisfy { !$0.isEmpty })
    }

    // MARK: - 3. 4-Way Localization Parity & Hint Richness

    @Test("On-disk .lproj and L10n fallback tables have identical 6-way keys and all hint.* values are descriptive")
    func localizationFourWayParityAndHintQuality() throws {
        let deURL = resourcesRoot.appendingPathComponent("de.lproj/Localizable.strings")
        let enURL = resourcesRoot.appendingPathComponent("en.lproj/Localizable.strings")
        let jaURL = resourcesRoot.appendingPathComponent("ja.lproj/Localizable.strings")

        let deDisk = try #require(
            try PropertyListSerialization.propertyList(from: Data(contentsOf: deURL), format: nil) as? [String: String]
        )
        let enDisk = try #require(
            try PropertyListSerialization.propertyList(from: Data(contentsOf: enURL), format: nil) as? [String: String]
        )
        let jaDisk = try #require(
            try PropertyListSerialization.propertyList(from: Data(contentsOf: jaURL), format: nil) as? [String: String]
        )

        #expect(Set(deDisk.keys) == Set(enDisk.keys))
        #expect(Set(deDisk.keys) == Set(jaDisk.keys))
        #expect(Set(deDisk.keys) == L10n.deFallbackKeys)
        #expect(Set(enDisk.keys) == L10n.enFallbackKeys)
        #expect(Set(jaDisk.keys) == L10n.jaFallbackKeys)

        let hintKeys = deDisk.keys.filter { $0.hasPrefix("hint.") }
        let quickKeys = deDisk.keys.filter { $0.hasPrefix("quick.") }
        #expect(hintKeys.count >= 40)
        #expect(quickKeys.count >= 8)

        for key in hintKeys {
            let deDiskVal = deDisk[key] ?? ""
            let enDiskVal = enDisk[key] ?? ""
            let jaDiskVal = jaDisk[key] ?? ""
            let deResolved = L10n.string(key, language: .de)
            let enResolved = L10n.string(key, language: .en)
            let jaResolved = L10n.string(key, language: .ja)

            for text in [deDiskVal, enDiskVal, jaDiskVal, deResolved, enResolved, jaResolved] {
                #expect(!text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty hint for \(key)")
                #expect(text != key, "Unresolved hint key \(key)")
                #expect(text.count >= 15, "Hint too terse for \(key): \(text)")
            }
        }
    }

    // MARK: - 4. UnitCardPresentation Hover Hints (de, en & ja)

    @Test("UnitCardPresentation produces descriptive, localized hover hints for every control, telemetry badge, substate, and detail row")
    func unitCardPresentationHoverHintsBothLanguages() {
        let unit = makeUnit()

        for lang in [AppLanguage.de, AppLanguage.en, AppLanguage.ja] {
            let locale = lang.locale

            // 1. Unreachable
            let unreachable = UnitCardPresentation(
                unitState: UnitViewState(config: unit),
                operatingSubstate: .off,
                modeConflictReasons: [:],
                locale: locale,
                language: lang
            )
            #expect(unreachable.statusDotHint.count >= 15)
            #expect(unreachable.heroSubtitleHint.count >= 15)
            #expect(unreachable.powerToggleHint.count >= 15)
            #expect(unreachable.syncSpinnerHint.count >= 15)

            // 2. Unpaired (read-only live sensors)
            var unpairedState = UnitViewState(config: unit)
            unpairedState.isReachable = true
            unpairedState.snapshot = UnitSnapshot(
                state: ACState(power: false, mode: .heat, presetTemp: 22.0, indoorTemp: 21.0, outdoorTemp: 4.0),
                airconId: unit.airconId,
                numOfAccount: 1,
                isPaired: false
            )
            unpairedState.displayedState = unpairedState.snapshot?.state
            let unpairedPres = UnitCardPresentation(
                unitState: unpairedState,
                operatingSubstate: .off,
                modeConflictReasons: [:],
                locale: locale,
                language: lang
            )
            #expect(unpairedPres.heroSubtitleHint.count >= 15)
            #expect(unpairedPres.powerToggleHint.count >= 15)
            #expect(unpairedPres.modeHint(for: .heat).count >= 15)

            // 3. Paired OFF state -> direct power-on hints + Vorwahl/Preset louver hints
            var offState = unpairedState
            offState.snapshot?.isPaired = true
            let offPres = UnitCardPresentation(
                unitState: offState,
                operatingSubstate: .off,
                modeConflictReasons: [:],
                locale: locale,
                language: lang
            )
            #expect(offPres.heroSubtitleHint != unpairedPres.heroSubtitleHint)
            #expect(offPres.powerToggleHint.count >= 15)
            #expect(offPres.setpointHint.count >= 15)
            #expect(offPres.fanOnlyHint.count >= 15)

            let heatOffHint = offPres.modeHint(for: .heat)
            #expect(heatOffHint.count >= 15)
            #expect(heatOffHint != L10n.string("mode.heat", language: lang))

            let fanHints = FanSpeed.allCases.map { offPres.fanSpeedHint(for: $0) }
            #expect(Set(fanHints).count == 5)
            #expect(fanHints.allSatisfy { $0.count >= 15 })

            let udHints = (0...4).map { offPres.louverUDHint(for: $0) }
            #expect(Set(udHints).count == 5)
            #expect(udHints.allSatisfy { $0.count >= 15 })

            let lrHints = (0...7).map { offPres.louverLRHint(for: $0) }
            #expect(Set(lrHints).count == 8)
            #expect(lrHints.allSatisfy { $0.count >= 15 })

            // 4. OperatingSubstate distinctions + Active mode conflict + 3D-Auto + Self-Clean
            var activeState = offState
            activeState.snapshot?.updatedBy = "aircon"
            activeState.snapshot?.lockedForSeconds = 40
            activeState.snapshot?.expires = Int(Date().timeIntervalSince1970) + 40
            activeState.displayedState = ACState(
                power: true,
                mode: .heat,
                presetTemp: 18.0,
                airFlow: .quiet,
                windUD: 0,
                windLR: 6,
                entrust: true,
                compressorRunning: true,
                indoorTemp: 20.5,
                outdoorTemp: 2.0,
                runCycleKWh: 0.45
            )
            let conflictMsg = L10n.format("conflict.locked_by_sibling", language: lang, "Büro", L10n.string("mode.heat", language: lang))

            let substates: [OperatingSubstate] = [
                .active,
                .setpointReached,
                .compressorProtection(remainingSeconds: 95),
                .heatingWarmstart,
                .defrost,
                .standby,
                .modeConflictStandby(code: "M00"),
                .hardwareFault(code: "E39")
            ]
            let substateHints = substates.map { substate in
                UnitCardPresentation(
                    unitState: activeState,
                    operatingSubstate: substate,
                    modeConflictReasons: [.cool: conflictMsg],
                    locale: locale,
                    language: lang
                ).heroSubtitleHint
            }
            #expect(Set(substateHints).count == substates.count)
            #expect(substateHints.allSatisfy { $0.count >= 15 })

            let activeFloorPres = UnitCardPresentation(
                unitState: activeState,
                operatingSubstate: .active,
                modeConflictReasons: [.cool: conflictMsg],
                locale: locale,
                language: lang
            )
            let coolConflictHint = activeFloorPres.modeHint(for: .cool)
            #expect(coolConflictHint.contains(conflictMsg))
            #expect(coolConflictHint.count >= 15)

            var midTempState = activeState
            midTempState.displayedState?.presetTemp = 23.0
            midTempState.displayedState?.compressorRunning = false
            let activeMidPres = UnitCardPresentation(
                unitState: midTempState,
                operatingSubstate: .setpointReached,
                modeConflictReasons: [:],
                locale: locale,
                language: lang
            )

            var maxTempState = activeState
            maxTempState.displayedState?.presetTemp = 30.0
            let activeMaxPres = UnitCardPresentation(
                unitState: maxTempState,
                operatingSubstate: .active,
                modeConflictReasons: [:],
                locale: locale,
                language: lang
            )

            #expect(activeFloorPres.decrementTempHint != activeMidPres.decrementTempHint)
            #expect(activeMaxPres.incrementTempHint != activeMidPres.incrementTempHint)
            #expect(activeFloorPres.louverUDHint(for: 1).contains("3D"))
            #expect(activeFloorPres.louverLRHint(for: 6).contains("3D"))
            #expect(activeFloorPres.entrust3DAutoHint.count >= 15)
            #expect(activeFloorPres.selfCleanHint(supportsSelfClean: true) != activeFloorPres.selfCleanHint(supportsSelfClean: false))
            #expect(activeFloorPres.selfCleanHint(supportsSelfClean: true).count >= 15)
            #expect(activeFloorPres.selfCleanHint(supportsSelfClean: false).count >= 15)

            // Telemetry & Details hints
            #expect(activeFloorPres.indoorTelemetryHint.count >= 15)
            #expect(activeFloorPres.outdoorTelemetryHint.count >= 15)
            #expect(activeFloorPres.energyTelemetryHint.count >= 15)
            #expect(activeFloorPres.lockBannerHint.count >= 15)
            #expect(Set([
                activeFloorPres.compressorTelemetryHint,
                activeMidPres.compressorTelemetryHint,
                offPres.compressorTelemetryHint
            ]).count == 3)

            let detailHints = [
                activeFloorPres.endpointDetailHint,
                activeFloorPres.airconIdDetailHint,
                activeFloorPres.firmwareDetailHint,
                activeFloorPres.outdoorGroupDetailHint,
                activeFloorPres.pairingDetailHint,
                activeFloorPres.slotsDetailHint,
                activeFloorPres.lastSourceDetailHint
            ]
            #expect(Set(detailHints).count == 7)
            #expect(detailHints.allSatisfy { $0.count >= 15 })
        }
    }

    // MARK: - 5. SettingsPairingRow & MenuBarSummary Hover Hints

    @Test("SettingsPairingRowPresentation and MenuBarSummaryPresentation provide localized hover hints across all states")
    func settingsPairingAndMenuBarSummaryHints() {
        let u1 = makeUnit(name: "Living Room", host: "192.0.2.31", airconId: "aa3300000001")
        let u2 = makeUnit(name: "Büro", host: "192.0.2.32", airconId: "aa3300000002")

        for lang in [AppLanguage.de, AppLanguage.en, AppLanguage.ja] {
            // Unreachable
            let offline = SettingsPairingRowPresentation(unitState: UnitViewState(config: u1), language: lang)
            // 4/4 full
            var fullState = UnitViewState(config: u1)
            fullState.isReachable = true
            fullState.snapshot = UnitSnapshot(state: ACState(), airconId: u1.airconId, numOfAccount: 4, isPaired: false)
            let full = SettingsPairingRowPresentation(unitState: fullState, language: lang)
            // Unpaired with free slot
            var freeState = fullState
            freeState.snapshot?.numOfAccount = 1
            let free = SettingsPairingRowPresentation(unitState: freeState, language: lang)
            // Paired
            var pairedState = freeState
            pairedState.snapshot?.isPaired = true
            let paired = SettingsPairingRowPresentation(unitState: pairedState, language: lang)

            #expect(Set([offline.pairButtonHint, full.pairButtonHint, free.pairButtonHint]).count == 3)
            #expect(paired.unpairButtonHint.count >= 15)
            #expect(paired.slotsOverviewHint.count >= 15)

            let slotHints = [
                paired.slotEntryHint(isThisMac: true, isCloud: false, isEmpty: false),
                paired.slotEntryHint(isThisMac: true, isCloud: true, isEmpty: false),
                paired.slotEntryHint(isThisMac: false, isCloud: true, isEmpty: false),
                paired.slotEntryHint(isThisMac: false, isCloud: false, isEmpty: false),
                paired.slotEntryHint(isThisMac: false, isCloud: false, isEmpty: true)
            ]
            #expect(Set(slotHints).count == 5)
            #expect(slotHints.allSatisfy { $0.count >= 15 })

            // MenuBarSummaryPresentation hints
            let emptyBar = MenuBarSummaryPresentation(units: [], unitStates: [:], showTempsInMenuBar: true, language: lang)
            #expect(emptyBar.hoverHint.count >= 15)

            var st1 = UnitViewState(config: u1)
            st1.isReachable = true
            st1.displayedState = ACState(power: true, indoorTemp: 23.0)
            var st2 = UnitViewState(config: u2)
            st2.isReachable = true
            st2.displayedState = ACState(power: false, indoorTemp: 21.0)

            let activeBar = MenuBarSummaryPresentation(
                units: [u1, u2],
                unitStates: [u1.id: st1, u2.id: st2],
                showTempsInMenuBar: true,
                language: lang
            )
            #expect(activeBar.hoverHint.count >= 15)
            #expect(activeBar.hoverHint != emptyBar.hoverHint)
        }
    }
}
