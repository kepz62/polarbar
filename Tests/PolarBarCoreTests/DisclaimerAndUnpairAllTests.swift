// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// DisclaimerAndUnpairAllTests.swift — First-Launch Risk Gate & Unpair All Tests
//
// Verifies:
//   1. Fail-closed first-launch disclaimer gate across production-default
//      AppModel (`enforceRiskDisclaimer == true`), polling, discovery,
//      pairing, mutations, quick scenes, HomeKit HAP server, and IPC (`exit 77`).
//   2. `acceptRiskDisclaimer()` persists `riskDisclaimerAccepted: true` and
//      immediately unlocks hardware communication and IPC.
//   3. Production-default StandaloneCLIRunner (`enforceRiskDisclaimer == true`)
//      fails closed with `exitCode == 77` before acceptance while allowing
//      `--help` (with risk disclaimer text) and `--version`.
//   4. `unpairAllUnits()` frees this Mac's local slot across all paired/tracked
//      units, leaves foreign cloud `remoteList` entries untouched, and handles
//      partial offline failures cleanly.
// ============================================================================

import Foundation
import Testing
@testable import PolarBarCore
@testable import PolarBarUI

private final class LockedCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func increment() { lock.withLock { value += 1 } }
    var count: Int { lock.withLock { value } }
}

@Suite("First-Launch Disclaimer Gate & Unpair All Units Tests")
struct DisclaimerAndUnpairAllTests {

    @MainActor
    @Test("Production-default AppModel fails closed on all hardware, discovery, HomeKit, and IPC operations until acceptRiskDisclaimer()")
    func appModelFailClosedUntilAccepted() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarDisclaimer-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let suiteName = "io.github.kepz62.polarbar.disclaimer.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer {
            try? FileManager.default.removeItem(at: tempDir)
            UserDefaults.standard.removePersistentDomain(forName: suiteName)
        }

        let unit = ACUnitConfig(
            name: "Office",
            host: "192.0.2.10",
            port: 51443,
            scheme: "https",
            airconId: "aa11bb22cc33",
            outdoorGroupID: "standalone"
        )
        let configURL = tempDir.appendingPathComponent("config.json")
        let store = AppConfigStore(fileURL: configURL, seedFileURLs: [])
        try store.save(AppConfig(
            language: .en,
            homeKitEnabled: true,
            riskDisclaimerAccepted: false,
            units: [unit]
        ))

        let device = SimulatedACDevice(airconId: "aa11bb22cc33")
        let discoveryInvocations = LockedCounter()

        // Omit `enforceRiskDisclaimer` so we test the production fail-closed default (`true`)!
        let model = AppModel(
            configStore: store,
            userDefaults: defaults,
            transportFactory: { _ in device },
            discoveryHandler: { _, _, _ in
                discoveryInvocations.increment()
                return []
            },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(20),
            autoStartPolling: true,
            enableLocalServices: true
        )

        #expect(model.riskDisclaimerAccepted == false)
        #expect(model.requiresRiskDisclaimerAcceptance == true)
        #expect(model.shouldAutoOpenDashboardOnLaunch == true)

        // Give local services coordinator time to acquire lock & start IPC socket
        try await Task.sleep(for: .milliseconds(120))

        // Attempt every hardware / network entry point while unaccepted:
        await model.refreshAll()
        await model.refresh(unitID: unit.id)
        model.startNetworkDiscovery()
        await model.pairUnit(unit.id)
        await model.unpairUnit(unit.id)
        _ = await model.unpairAllUnits()
        model.setPower(true, for: unit.id)
        await model.applyQuickScene(mode: .cool)
        model.turnAllOff()
        try await Task.sleep(for: .milliseconds(80))

        // Zero commands may reach hardware or LAN discovery, and HomeKit must not listen:
        let cmdsBefore = await device.receivedCommands
        #expect(cmdsBefore.isEmpty)
        #expect(discoveryInvocations.count == 0)
        #expect(model.homeKitListeningPort == nil)

        // IPC via StandaloneCLIRunner against live running AppModel must also return exit 77:
        let cliRunner = StandaloneCLIRunner(
            configStore: store,
            transportFactory: { _ in device },
            minRequestInterval: .zero
        )
        let ipcStatusBefore = await cliRunner.run(arguments: ["polarbar", "status", "--json"], lockTimeoutSeconds: 1.0)
        #expect(ipcStatusBefore.exitCode == 77)
        #expect(ipcStatusBefore.stdout.contains("Risk disclaimer has not been accepted"))

        // Now accept the disclaimer:
        model.acceptRiskDisclaimer()
        #expect(model.riskDisclaimerAccepted == true)
        #expect(model.requiresRiskDisclaimerAcceptance == false)

        let persisted = try store.loadExisting()
        #expect(persisted.riskDisclaimerAccepted == true)

        // Wait for unlocked polling & HomeKit startup (bounded up to 2.0 s for loaded CI runners):
        var cmdsAfter: [String] = []
        for _ in 0..<40 {
            cmdsAfter = await device.receivedCommands
            if !cmdsAfter.isEmpty, model.unitStates[unit.id]?.isReachable == true {
                break
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        #expect(!cmdsAfter.isEmpty)
        #expect(model.unitStates[unit.id]?.isReachable == true)

        let ipcStatusAfter = await cliRunner.run(arguments: ["polarbar", "status", "--json"], lockTimeoutSeconds: 1.0)
        #expect(ipcStatusAfter.exitCode == 0)
    }

    @Test("Production-default StandaloneCLIRunner blocks standalone commands with exit 77 until accepted, while --help includes disclaimer")
    func standaloneCLIFailClosedAndHelpDisclaimer() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarCLIDisclaimer-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let unit = ACUnitConfig(
            name: "Bedroom",
            host: "192.0.2.20",
            port: 51443,
            scheme: "https",
            airconId: "bb11cc22dd33",
            outdoorGroupID: "standalone"
        )
        let store = AppConfigStore(fileURL: tempDir.appendingPathComponent("config.json"), seedFileURLs: [])
        try store.save(AppConfig(riskDisclaimerAccepted: false, units: [unit]))

        let device = SimulatedACDevice(airconId: "bb11cc22dd33")
        // Omit `enforceRiskDisclaimer` to verify production default (`true`):
        let runner = StandaloneCLIRunner(
            configStore: store,
            transportFactory: { _ in device },
            minRequestInterval: .zero
        )

        let helpRes = await runner.run(arguments: ["polarbar", "--help"], lockTimeoutSeconds: 1.0)
        #expect(helpRes.exitCode == 0)
        #expect(helpRes.stdout.contains("AS IS"))
        #expect(helpRes.stdout.contains("own risk"))

        let verRes = await runner.run(arguments: ["polarbar", "--version"], lockTimeoutSeconds: 1.0)
        #expect(verRes.exitCode == 0)
        #expect(verRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "polarbar 0.9.0")

        let blockedPlain = await runner.run(arguments: ["polarbar", "status"], lockTimeoutSeconds: 1.0)
        #expect(blockedPlain.exitCode == 77)
        #expect(blockedPlain.stderr.contains("Risk disclaimer has not been accepted"))

        let blockedJSON = await runner.run(arguments: ["polarbar", "all-off", "--json"], lockTimeoutSeconds: 1.0)
        #expect(blockedJSON.exitCode == 77)
        #expect(blockedJSON.stdout.contains("\"exitCode\" : 77"))
        #expect(blockedJSON.stdout.contains("\"error\""))

        let cmds = await device.receivedCommands
        #expect(cmds.isEmpty)
    }

    @MainActor
    @Test("unpairAllUnits frees this Mac's local slot across paired units without touching foreign cloud slots and reports partial failures")
    func unpairAllUnitsPreservesCloudRemotesAndHandlesOfflineUnits() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarUnpairAll-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let suiteName = "io.github.kepz62.polarbar.unpairall.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer {
            try? FileManager.default.removeItem(at: tempDir)
            UserDefaults.standard.removePersistentDomain(forName: suiteName)
        }

        let u1 = ACUnitConfig(
            name: "Room A",
            host: "192.0.2.31",
            port: 51443,
            scheme: "https",
            airconId: "cc0000000001",
            outdoorGroupID: "standalone"
        )
        let u2 = ACUnitConfig(
            name: "Room B",
            host: "192.0.2.32",
            port: 51443,
            scheme: "https",
            airconId: "cc0000000002",
            outdoorGroupID: "standalone"
        )
        let store = AppConfigStore(fileURL: tempDir.appendingPathComponent("config.json"), seedFileURLs: [])
        try store.save(AppConfig(language: .en, riskDisclaimerAccepted: true, units: [u1, u2]))

        let foreignPhoneUUID = "00000000-1111-2222-3333-444444444444"
        let dev1 = SimulatedACDevice(airconId: "cc0000000001", cloudRemotes: [foreignPhoneUUID])
        let dev2 = SimulatedACDevice(airconId: "cc0000000002", cloudRemotes: [foreignPhoneUUID])

        let model = AppModel(
            configStore: store,
            userDefaults: defaults,
            transportFactory: { cfg in cfg.host == u1.host ? dev1 : dev2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            autoStartPolling: false
        )

        await model.refreshAll()
        await model.pairUnit(u1.id)
        await model.pairUnit(u2.id)

        #expect(model.unitStates[u1.id]?.snapshot?.isPaired == true)
        #expect(model.unitStates[u2.id]?.snapshot?.isPaired == true)
        #expect(model.isAirconIdLocallyPaired(u1.airconId) == true)
        #expect(model.isAirconIdLocallyPaired(u2.airconId) == true)

        // Inject offline ECONNREFUSED on Room B during first Unpair All attempt to verify partial failure reporting:
        await dev2.setInjectECONNREFUSED(5)
        let partial = await model.unpairAllUnits()
        #expect(partial.unpairedCount == 1)
        #expect(partial.failedNames == ["Room B"])
        #expect(model.isAirconIdLocallyPaired(u1.airconId) == false)
        #expect(model.isAirconIdLocallyPaired(u2.airconId) == true)
        #expect(model.unpairAllFeedback?.contains("Room B") == true)

        // Foreign phone cloud slot on Room A must remain untouched!
        let cloud1 = await dev1.cloudRemotes
        let local1 = await dev1.localOperators
        #expect(cloud1 == [foreignPhoneUUID])
        #expect(local1.isEmpty)

        // Bring Room B back online and run Unpair All again:
        await dev2.setInjectECONNREFUSED(0)
        let complete = await model.unpairAllUnits()
        #expect(complete.unpairedCount == 1)
        #expect(complete.failedNames.isEmpty)
        #expect(model.isAirconIdLocallyPaired(u2.airconId) == false)
        let cloud2 = await dev2.cloudRemotes
        let local2 = await dev2.localOperators
        #expect(cloud2 == [foreignPhoneUUID])
        #expect(local2.isEmpty)
    }
}
