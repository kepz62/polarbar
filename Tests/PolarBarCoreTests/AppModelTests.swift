// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// AppModelTests.swift — Suite 8: @MainActor AppModel vs SimulatedACDevice
//
// Exercises AppModel end-to-end against SimulatedACDevice and isolated
// temporary AppConfigStore + UserDefaults instances:
//   - First-run onboarding & empty config persistence
//   - Malformed config.json non-destructive recovery
//   - Two-stage 400 ms debounce + non-stealing serial drain loop
//   - Write-lock banner suppression & live expires sync
//   - Multi-Split conflict blocking, Aus->Ein alignment, Direct Mode click,
//     and sequential group switch abort-on-failure
//   - Group-wide 180 s compressor anti-short-cycle tracking
//   - One-way IR remote override state & [sync] diff logging
//   - DHCP drift auto-heal updating both config.json and UnitClient
// ============================================================================

import Foundation
import Testing
@testable import PolarBarCore
@testable import PolarBarUI

@Suite("@MainActor AppModel Integration Tests")
@MainActor
struct AppModelTests {
    private let cloudID = "00000000-1111-2222-3333-444444444444"

    private func makeIsolatedContext(
        units: [ACUnitConfig] = [],
        devicesByHost: [String: SimulatedACDevice] = [:],
        nowProvider: @escaping @Sendable () -> Date = { Date() },
        debounceInterval: Duration = .milliseconds(400),
        discoveryHandler: (@Sendable (Set<String>, String, String) async -> [DiscoveredDevice])? = nil
    ) throws -> (model: AppModel, tempDir: URL, configURL: URL, defaultsSuite: String) {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarAppModelTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let configURL = tempDir.appendingPathComponent("config.json")
        let store = AppConfigStore(fileURL: configURL, seedFileURLs: [])
        if !units.isEmpty {
            try store.save(AppConfig(units: units))
        }

        let suiteName = "io.github.kepz62.polarbar.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        let logger = DiagnosticLogger(enableFileLogging: false)

        let model = AppModel(
            configStore: store,
            userDefaults: defaults,
            transportFactory: { cfg in
                devicesByHost[cfg.host] ?? SimulatedACDevice(airconId: cfg.airconId)
            },
            discoveryHandler: discoveryHandler,
            logger: logger,
            nowProvider: nowProvider,
            minRequestInterval: .zero,
            debounceInterval: debounceInterval,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        return (model, tempDir, configURL, suiteName)
    }

    private func cleanup(tempDir: URL, defaultsSuite: String) {
        try? FileManager.default.removeItem(at: tempDir)
        UserDefaults.standard.removePersistentDomain(forName: defaultsSuite)
    }

    @Test("First-run empty config auto-opens onboarding, triggers discovery, and persists removing all units")
    func firstRunOnboardingAndEmptyPersistence() async throws {
        let discovered = DiscoveredDevice(
            name: "Unit Alpha",
            host: "10.0.0.50",
            port: 51443,
            scheme: "https",
            airconId: "aa11bb22cc33",
            source: .subnetSweep
        )
        let ctx = try makeIsolatedContext(
            units: [],
            discoveryHandler: { _, _, _ in [discovered] }
        )
        defer { cleanup(tempDir: ctx.tempDir, defaultsSuite: ctx.defaultsSuite) }

        #expect(ctx.model.units.isEmpty)
        #expect(ctx.model.shouldAutoOpenDashboardOnLaunch == true)

        // Allow auto-triggered discovery task to finish even when parallel @MainActor
        // AppKit tests initialize NSApplication.shared concurrently.
        for _ in 0..<100 where ctx.model.discoveredUnits.isEmpty {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(ctx.model.discoveredUnits.contains(discovered))

        // Add then remove -> config.json persists `"units": []` across restart.
        let added = ACUnitConfig(name: "Test Room", host: "10.0.0.50", airconId: "aa11bb22cc33")
        ctx.model.addUnit(added)
        #expect(ctx.model.units.count == 1)

        ctx.model.removeUnit(added.id)
        #expect(ctx.model.units.isEmpty)

        let reloadedStore = AppConfigStore(fileURL: ctx.configURL, seedFileURLs: [])
        let persisted = try reloadedStore.load()
        #expect(persisted.units.isEmpty)
    }

    @Test("Malformed config.json sets configLoadError, suppresses saves, and recovers on reloadConfigFromDisk")
    func malformedConfigAndReloadRecovery() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarMalformed-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let suite = "io.github.kepz62.polarbar.tests.\(UUID().uuidString)"
        defer { cleanup(tempDir: tempDir, defaultsSuite: suite) }

        let configURL = tempDir.appendingPathComponent("config.json")
        let brokenBytes = Data("{ bad json".utf8)
        try brokenBytes.write(to: configURL)

        let store = AppConfigStore(fileURL: configURL, seedFileURLs: [])
        let model = AppModel(
            configStore: store,
            userDefaults: UserDefaults(suiteName: suite)!,
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )

        #expect(model.configLoadError != nil)
        // Mutating preferences while malformed must NOT overwrite broken config.json.
        model.showTempsInMenuBar = false
        #expect(try Data(contentsOf: configURL) == brokenBytes)

        // Fix file on disk and reload.
        let validConfig = AppConfig(units: [ACUnitConfig(name: "Test Room", host: "192.0.2.10", airconId: "aabbccddeeff")])
        try store.save(validConfig)
        model.reloadConfigFromDisk()

        #expect(model.configLoadError == nil)
        #expect(model.units.count == 1)
        #expect(model.units[0].name == "Test Room")
    }

    @Test("Staged 400 ms debounce coalesces 3 rapid clicks and immediate Power toggle flushes immediately without stealing in-flight batch")
    func stagedDebounceAndSerialDrain() async throws {
        let unit = ACUnitConfig(name: "Test Room", host: "192.0.2.10", airconId: "aabbccddeeff")
        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [cloudID],
            state: ACState(power: false, mode: .heat, presetTemp: 20.0, indoorTemp: 20.0)
        )
        let ctx = try makeIsolatedContext(
            units: [unit],
            devicesByHost: [unit.host: device],
            debounceInterval: .milliseconds(120)
        )
        defer { cleanup(tempDir: ctx.tempDir, defaultsSuite: ctx.defaultsSuite) }

        await ctx.model.refreshAll()
        await ctx.model.pairUnit(unit.id)

        // Rapidly bump target temp 3 times (+0.5°C each -> 21.5°C).
        ctx.model.mutateUnit(unit.id) { $0.presetTemp = 20.5 }
        ctx.model.mutateUnit(unit.id) { $0.presetTemp = 21.0 }
        ctx.model.mutateUnit(unit.id) { $0.presetTemp = 21.5 }
        #expect(ctx.model.unitStates[unit.id]?.displayedState?.presetTemp == 21.5)

        // Wait past debounce interval so all 3 coalesce into ONE setAirconStat write.
        try await Task.sleep(for: .milliseconds(250))
        let cmdsAfterDebounce = await device.receivedCommands
        let setCountAfterDebounce = cmdsAfterDebounce.filter { $0 == "setAirconStat" }.count
        #expect(setCountAfterDebounce == 1)
        #expect(await device.state.presetTemp == 21.5)

        // Stage a temp change, then immediately toggle Power with immediate: true -> must flush right away.
        ctx.model.mutateUnit(unit.id) { $0.presetTemp = 22.0 }
        ctx.model.mutateUnit(unit.id, immediate: true) { $0.power = true }
        try await Task.sleep(for: .milliseconds(100))
        #expect(await device.state.power == true)
        #expect(await device.state.presetTemp == 22.0)
    }

    @Test("Locked by another remote updates snapshot.expires without duplicating statusBanner")
    func writeLockUpdatesExpiresWithoutBanner() async throws {
        let unit = ACUnitConfig(name: "Test Room", host: "192.0.2.10", airconId: "aabbccddeeff")
        let device = SimulatedACDevice(airconId: "aabbccddeeff", cloudRemotes: [cloudID])
        let ctx = try makeIsolatedContext(
            units: [unit],
            devicesByHost: [unit.host: device],
            debounceInterval: .milliseconds(20)
        )
        defer { cleanup(tempDir: ctx.tempDir, defaultsSuite: ctx.defaultsSuite) }

        await ctx.model.refreshAll()
        await ctx.model.pairUnit(unit.id)

        await device.simulateExternalLANLock(holder: "mac-foreign", secondsRemaining: 45)
        ctx.model.mutateUnit(unit.id, immediate: true) { $0.power = true }
        try await Task.sleep(for: .milliseconds(120))

        let st = ctx.model.unitStates[unit.id]
        #expect((st?.snapshot?.lockedForSeconds ?? 0) > 0)
        #expect(st?.statusBanner == nil)
    }

    @Test("Multi-Split: blocks incompatible modes on ON and OFF cards, aligns Aus->Ein only on conflict, supports Direct Mode click, and aborts group switch on failure")
    func multiSplitRules() async throws {
        final class ClockBox: @unchecked Sendable { var now = Date(timeIntervalSince1970: 1_800_000_000) }
        let clock = ClockBox()

        let u1 = ACUnitConfig(name: "Room 1", host: "192.0.2.11", airconId: "111111111111", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Room 2", host: "192.0.2.12", airconId: "222222222222", outdoorGroupID: "main")
        let d1 = SimulatedACDevice(
            airconId: "111111111111",
            cloudRemotes: [cloudID],
            state: ACState(power: true, mode: .heat, presetTemp: 24.0),
            nowProvider: { clock.now }
        )
        let d2 = SimulatedACDevice(
            airconId: "222222222222",
            cloudRemotes: [cloudID],
            state: ACState(power: false, mode: .cool, presetTemp: 22.0),
            nowProvider: { clock.now }
        )

        let ctx = try makeIsolatedContext(
            units: [u1, u2],
            devicesByHost: [u1.host: d1, u2.host: d2],
            nowProvider: { clock.now },
            debounceInterval: .milliseconds(20)
        )
        defer { cleanup(tempDir: ctx.tempDir, defaultsSuite: ctx.defaultsSuite) }

        await ctx.model.refreshAll()
        await ctx.model.pairUnit(u1.id)
        await ctx.model.pairUnit(u2.id)

        // Room 2 is OFF while Room 1 is ON in .heat -> .cool on Room 2 must be blocked.
        #expect(ctx.model.modeConflictReason(for: u2.id, candidate: .cool) != nil)
        #expect(ctx.model.modeConflictReason(for: u2.id, candidate: .heat) == nil)

        // Toggling Room 2 Power ON (stored .cool vs Room 1 .heat) auto-aligns Room 2 to .heat!
        ctx.model.setPower(true, for: u2.id)
        try await Task.sleep(for: .milliseconds(100))
        #expect(await d2.state.power == true)
        #expect(await d2.state.mode == .heat)

        // Compatible-preserving Aus -> Ein: turning Room 2 ON in .fan while Room 1 is .cool preserves .fan.
        await d1.simulateIRRemotePress { $0.power = true; $0.mode = .cool }
        await d2.simulateIRRemotePress { $0.power = false; $0.mode = .fan }
        clock.now = clock.now.addingTimeInterval(65) // Advance past IR 60s write lock.
        await ctx.model.refreshAll()

        ctx.model.setPower(true, for: u2.id)
        try await Task.sleep(for: .milliseconds(100))
        #expect(await d2.state.power == true)
        #expect(await d2.state.mode == .fan)

        // Direct mode click on an OFF card (even clicking the already-stored mode) turns it ON immediately.
        await d2.simulateIRRemotePress { $0.power = false; $0.mode = .cool }
        clock.now = clock.now.addingTimeInterval(65)
        await ctx.model.refresh(unitID: u2.id)
        ctx.model.selectMode(.cool, for: u2.id)
        try await Task.sleep(for: .milliseconds(100))
        #expect(await d2.state.power == true)
        #expect(await d2.state.mode == .cool)

        // Sequential group switch aborts immediately if Unit 1 fails.
        await d1.simulateExternalLANLock(holder: "mac-blocker", secondsRemaining: 45)
        await ctx.model.switchActiveGroupMode(groupID: "main", to: .heat)
        #expect(await d2.state.mode == .cool) // Aborted before touching Unit 2!
    }

    @Test("Group-wide 180s compressor lockout ignores startup false and only starts when last running room stops")
    func groupCompressorLockoutTracking() async throws {
        let u1 = ACUnitConfig(name: "Room 1", host: "192.0.2.11", airconId: "111111111111", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Room 2", host: "192.0.2.12", airconId: "222222222222", outdoorGroupID: "main")
        let d1 = SimulatedACDevice(airconId: "111111111111", state: ACState(power: true, mode: .heat, compressorRunning: false))
        let d2 = SimulatedACDevice(airconId: "222222222222", state: ACState(power: true, mode: .heat, compressorRunning: false))

        final class ClockBox: @unchecked Sendable { var now = Date(timeIntervalSince1970: 1_800_000_000) }
        let clock = ClockBox()

        let ctx = try makeIsolatedContext(
            units: [u1, u2],
            devicesByHost: [u1.host: d1, u2.host: d2],
            nowProvider: { clock.now }
        )
        defer { cleanup(tempDir: ctx.tempDir, defaultsSuite: ctx.defaultsSuite) }

        // Startup with both compressors false must NOT trigger 180s lockout!
        await ctx.model.refreshAll()
        #expect(ctx.model.lastCompressorStopAtByGroup["main"] == nil)

        // Both compressors start running -> still nil.
        await d1.simulateIRRemotePress { $0.compressorRunning = true }
        await d2.simulateIRRemotePress { $0.compressorRunning = true }
        clock.now = clock.now.addingTimeInterval(10)
        await ctx.model.refreshAll()
        #expect(ctx.model.lastCompressorStopAtByGroup["main"] == nil)

        // Room 1 stops while Room 2 is STILL running -> group compressor is still running -> nil.
        await d1.simulateIRRemotePress { $0.compressorRunning = false }
        clock.now = clock.now.addingTimeInterval(10)
        await ctx.model.refreshAll()
        #expect(ctx.model.lastCompressorStopAtByGroup["main"] == nil)

        // Room 2 stops too -> true -> false transition starts 180s timer.
        await d2.simulateIRRemotePress { $0.compressorRunning = false }
        clock.now = clock.now.addingTimeInterval(10)
        await ctx.model.refreshAll()
        #expect(ctx.model.lastCompressorStopAtByGroup["main"] == clock.now)
    }

    @Test("One-way IR remote press updates displayedState and logs [sync] diff")
    func irRemoteOverrideSyncAndDiffLog() async throws {
        let unit = ACUnitConfig(name: "Test Room", host: "192.0.2.10", airconId: "aabbccddeeff")
        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [cloudID],
            state: ACState(power: true, mode: .heat, presetTemp: 24.0, windUD: 2)
        )
        let ctx = try makeIsolatedContext(units: [unit], devicesByHost: [unit.host: device])
        defer { cleanup(tempDir: ctx.tempDir, defaultsSuite: ctx.defaultsSuite) }

        await ctx.model.refreshAll()
        #expect(ctx.model.unitStates[unit.id]?.displayedState?.windUD == 2)

        await device.simulateIRRemotePress { $0.windUD = 1 }
        await ctx.model.refreshAll()

        #expect(ctx.model.unitStates[unit.id]?.displayedState?.windUD == 1)
        // Allow  100ms coalesced subscriber update to reach MainActor.
        try await Task.sleep(for: .milliseconds(150))
        let syncLogs = ctx.model.diagnosticLogs.filter { $0.category == "sync" }
        #expect(syncLogs.contains { $0.message.contains("windUD 2->1") })
    }

    @Test("Authenticated DHCP drift rediscovery updates both config.json and UnitClient host on RFC 1918 + matching TLS pin")
    func dhcpDriftAutoHeal() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarDHCPHeal-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let unit = ACUnitConfig(name: "Test Room", host: "10.0.0.10", airconId: "aabbccddeeff")
        let deviceAtNewIP = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [cloudID],
            state: ACState(power: true, mode: .cool, indoorTemp: 23.0)
        )
        let newHost = "10.0.0.99"
        let pinnedFP = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        let configURL = dir.appendingPathComponent("config.json")
        let store = AppConfigStore(fileURL: configURL)
        try store.save(AppConfig(units: [unit]))
        let idStore = IdentityStore(fileURL: dir.appendingPathComponent("identity.json"), legacyDefaults: nil)
        idStore.storeFingerprint(pinnedFP, forKey: "aabbccddeeff")

        let model = AppModel(
            configStore: store,
            identityStore: idStore,
            transportFactory: { cfg in [newHost: deviceAtNewIP][cfg.host] ?? SimulatedACDevice(airconId: cfg.airconId) },
            discoveryHandler: { _, _, _ in
                [DiscoveredDevice(name: "AC (EEFF)", host: newHost, port: 51443, scheme: "https", airconId: "aabbccddeeff", source: .subnetSweep, tlsFingerprint: pinnedFP)]
            },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(25),
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )

        await model.startNetworkDiscoveryAndWait()

        #expect(model.units[0].host == newHost)
        let reloaded = try AppConfigStore(fileURL: configURL).load()
        #expect(reloaded.units[0].host == newHost)
        await model.refreshAll()
        #expect(model.unitStates[unit.id]?.isReachable == true)
    }
}
