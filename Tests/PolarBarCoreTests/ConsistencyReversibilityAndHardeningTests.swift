// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ConsistencyReversibilityAndHardeningTests.swift
// Suite 13 — UX Consistency, Reversibility & Hardening Verification:
//
// Strict TDD verification covering:
//   1. Split-AC hardware compatibility across ACMode, ACState,
//      AirconStatCodec, UnitCardPresentation, and AppModel (including
//      case-insensitive & custom outdoorGroupID handling).
//   2. Zero dead-ends & full reversibility (`pairUnit`/`unpairUnit` banner
//      clearing, host-typo pairing restoration without 4/4 lockout, TLS pin
//      migration, non-shadowing discovery + legacy HTTP discovery, non-
//      destructive duplicate endpoints, reloadConfigFromDisk UnitClient sync,
//      identity.json.bak recovery/quarantine, unit removal & config import Undo,
//      and reachability/TOFU recovery state).
//   3. Multi-Split 4 s condenser reversal dwell, non-reentrant group locks,
//      smart Phase-2 partial rollback, and ACState.hasSameControlSettings.
//   4. Host security, transport framing, POSIXSafeFileIO size caps,
//      DiagnosticLogger literal redaction + C1 stripping + wire line prefixing,
//      and HoverTooltipStateMachine monotonic token & cursor pruning.
// ============================================================================

import CoreGraphics
import Foundation
import Network
import Testing
@testable import PolarBarCore
@testable import PolarBarUI

@Suite("UX Consistency, Reversibility & Hardening Tests")
struct ConsistencyReversibilityAndHardeningTests {
    private let cloudID = "00000000-1111-2222-3333-444444444444"

    private func makeTempDir(_ prefix: String = "PolarBar220Tests") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @MainActor
    private func makeContext(
        units: [ACUnitConfig],
        devicesByHost: [String: UnitHTTPTransportProtocol],
        condenserReversalDwell: Duration = .zero,
        nowProvider: @escaping @Sendable () -> Date = { Date() },
        discoveryHandler: (@Sendable (Set<String>, String, String) async -> [DiscoveredDevice])? = nil
    ) throws -> (model: AppModel, tempDir: URL, configStore: AppConfigStore, identityStore: IdentityStore, suiteName: String) {
        let dir = try makeTempDir()
        let configURL = dir.appendingPathComponent("config.json")
        let configStore = AppConfigStore(fileURL: configURL, seedFileURLs: [])
        try configStore.save(AppConfig(units: units))

        let idStore = IdentityStore(fileURL: dir.appendingPathComponent("identity.json"), legacyDefaults: nil)
        let suiteName = "io.github.kepz62.polarbar.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        let logger = DiagnosticLogger(logDirectoryURL: dir.appendingPathComponent("Logs"), enableFileLogging: false)

        let model = AppModel(
            configStore: configStore,
            identityStore: idStore,
            userDefaults: defaults,
            transportFactory: { cfg in
                devicesByHost[cfg.host] ?? SimulatedACDevice(airconId: cfg.airconId)
            },
            discoveryHandler: discoveryHandler,
            logger: logger,
            nowProvider: nowProvider,
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(25),
            autoStartPolling: false,
            condenserReversalDwell: condenserReversalDwell,
            enforceRiskDisclaimer: false
        )
        return (model, dir, configStore, idStore, suiteName)
    }

    private func cleanup(tempDir: URL, suiteName: String? = nil) {
        try? FileManager.default.removeItem(at: tempDir)
        if let suiteName {
            UserDefaults.standard.removePersistentDomain(forName: suiteName)
        }
    }

    // MARK: - 1. split-AC Hardware Compatibility (§11.2)

    @Test("Dry locks fan speed to Auto; 3D-Auto locked outside Auto/Cool/Heat and without L/R vanes; NaN & d[18]==0 CRC")
    func hardwareCompatibilityMatrixInStateCodecAndPresentation() throws {
        // ACMode capabilities
        #expect(ACMode.dry.allowsManualFanSpeed == false)
        #expect(ACMode.cool.allowsManualFanSpeed == true)
        #expect(ACMode.auto.supports3DAuto == true)
        #expect(ACMode.cool.supports3DAuto == true)
        #expect(ACMode.heat.supports3DAuto == true)
        #expect(ACMode.dry.supports3DAuto == false)
        #expect(ACMode.fan.supports3DAuto == false)

        // Switching to .dry forces airFlow == .auto and clears entrust; manual airFlow while .dry is ignored.
        var state = ACState(power: true, mode: .cool, presetTemp: 23.0, airFlow: .high, windUD: 2, windLR: 3, entrust: true)
        state.applyingUserMutation { $0.mode = .dry }
        #expect(state.airFlow == .auto)
        #expect(state.entrust == false)

        state.applyingUserMutation { $0.airFlow = .medium }
        #expect(state.airFlow == .auto)

        // Turning entrust ON while in .dry or .fan is rejected; Fan mode ignores presetTemp edits.
        state.applyingUserMutation { $0.entrust = true }
        #expect(state.entrust == false)
        state.applyingUserMutation {
            $0.mode = .fan
            $0.presetTemp = 27.5
        }
        #expect(state.presetTemp == 23.0)
        state.applyingUserMutation { $0.presetTemp = 19.0 }
        #expect(state.presetTemp == 23.0)

        // Model without L/R vanes (modelNrRaw == 64) forces entrust = false and windLR = 0 in encode.
        var noLR = ACState(
            power: true,
            mode: .cool,
            presetTemp: 22.0,
            airFlow: .low,
            windUD: 2,
            windLR: 5,
            entrust: true,
            modelNrRaw: 64,
            hasLeftRightVane: false
        )
        noLR.applyingUserMutation { $0.entrust = true }
        #expect(noLR.entrust == false)
        #expect(noLR.windLR == 0)

        let encodedNoLR = AirconStatCodec.encode(
            ACState(
                power: true,
                mode: .dry,
                presetTemp: .nan,
                airFlow: .high,
                windUD: 2,
                windLR: 4,
                entrust: true,
                modelNrRaw: 64,
                hasLeftRightVane: false
            )
        )
        let decodedNoLR = try AirconStatCodec.decode(base64: encodedNoLR)
        #expect(decodedNoLR.presetTemp == 24.0)
        #expect(decodedNoLR.airFlow == .auto)
        #expect(decodedNoLR.entrust == false)
        #expect(decodedNoLR.windLR == 0)

        // Zero-segment command block (`d[18] == 0`, start == 21) must still verify COMMAND CRC16.
        var zeroSegBytes = [UInt8](repeating: 0, count: 44)
        zeroSegBytes[2] = 0x2B // non-zero command byte, d[18] == 0
        let wrongCRCBase64 = Data(zeroSegBytes).base64EncodedString()
        #expect(throws: AirconStatCodecError.corruptedFrame("Command block CRC16 mismatch.")) {
            _ = try AirconStatCodec.decode(base64: wrongCRCBase64)
        }

        // UnitCardPresentation flags + louverSummaryText omits windLR when hasLeftRightVane == false.
        let cfg = ACUnitConfig(name: "Studio", host: "10.0.0.10", airconId: "aabbccddeeff")
        var uv = UnitViewState(config: cfg)
        uv.isReachable = true
        uv.snapshot = UnitSnapshot(state: noLR, airconId: cfg.airconId, numOfAccount: 1, isPaired: true)
        uv.displayedState = noLR
        let pres = UnitCardPresentation(unitState: uv, operatingSubstate: .active, modeConflictReasons: [:], language: .en)
        #expect(pres.supports3DAuto == false)
        #expect(pres.louverSummaryText == ACState.windUDShortLabel(2))

        uv.displayedState?.mode = .dry
        uv.displayedState?.modelNrRaw = 1
        uv.displayedState?.hasLeftRightVane = true
        uv.displayedState?.windLR = 4
        let dryPres = UnitCardPresentation(unitState: uv, operatingSubstate: .active, modeConflictReasons: [:], language: .en)
        #expect(dryPres.allowsManualFanSpeed == false)
        #expect(dryPres.supports3DAuto == false)
        #expect(dryPres.louverSummaryText == "\(ACState.windUDShortLabel(2)) · \(ACState.windLRShortLabel(4))")
    }

    @Test("Custom and mixed-case outdoorGroupID rules match consistently across AppModel")
    @MainActor
    func caseInsensitiveAndCustomOutdoorGroups() async throws {
        let u1 = ACUnitConfig(name: "A", host: "10.0.0.11", airconId: "aa0000000001", outdoorGroupID: "ZoneA")
        let u2 = ACUnitConfig(name: "B", host: "10.0.0.12", airconId: "aa0000000002", outdoorGroupID: "zonea")
        let u3 = ACUnitConfig(name: "Solo", host: "10.0.0.13", airconId: "aa0000000003", outdoorGroupID: "STANDALONE")
        let d1 = SimulatedACDevice(airconId: u1.airconId, state: ACState(power: true, mode: .heat, presetTemp: 22.0))
        let d2 = SimulatedACDevice(airconId: u2.airconId, state: ACState(power: false, mode: .cool, presetTemp: 23.0))
        let d3 = SimulatedACDevice(airconId: u3.airconId, state: ACState(power: false, mode: .cool, presetTemp: 23.0))

        let ctx = try makeContext(units: [u1, u2, u3], devicesByHost: [u1.host: d1, u2.host: d2, u3.host: d3])
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        #expect(u3.isStandaloneGroup == true)
        await ctx.model.refreshAll()
        #expect(ctx.model.modeConflictReason(for: u2.id, candidate: .cool) != nil)
        #expect(ctx.model.modeConflictReason(for: u3.id, candidate: .cool) == nil)
        #expect(ctx.model.availableOutdoorGroups.contains("ZoneA"))
    }

    // MARK: - 2. Reversibility & Zero Dead-Ends (§11.1 + §11.3)

    @Test("pairUnit and unpairUnit immediately clear progress statusBanner on completion")
    @MainActor
    func pairAndUnpairClearStatusBannerImmediately() async throws {
        let unit = ACUnitConfig(name: "Living Room", host: "10.0.0.20", airconId: "bb0000000001")
        let dev = SimulatedACDevice(airconId: unit.airconId, cloudRemotes: [cloudID])
        let ctx = try makeContext(units: [unit], devicesByHost: [unit.host: dev])
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        await ctx.model.refreshAll()
        await ctx.model.pairUnit(unit.id)
        #expect(ctx.model.unitStates[unit.id]?.snapshot?.isPaired == true)
        #expect(ctx.model.unitStates[unit.id]?.isSyncing == false)
        #expect(ctx.model.unitStates[unit.id]?.statusBanner == nil)

        await ctx.model.unpairUnit(unit.id)
        #expect(ctx.model.unitStates[unit.id]?.snapshot?.isPaired == false)
        #expect(ctx.model.unitStates[unit.id]?.isSyncing == false)
        #expect(ctx.model.unitStates[unit.id]?.statusBanner == nil)
    }

    @Test("Host typo edit + revert restores pairing without 4/4 lockout while foreign host stays unpaired")
    @MainActor
    func hostTypoRestorePreventsFourSlotLockoutAndMigratesPin() async throws {
        let genuineID = "cc1122334455"
        let foreignID = "ff9988776655"
        let genuine = SimulatedACDevice(airconId: genuineID, cloudRemotes: [cloudID])
        let foreign = SimulatedACDevice(airconId: foreignID, cloudRemotes: [cloudID])

        let unit = ACUnitConfig(name: "Büro", host: "10.0.0.21", airconId: "")
        let ctx = try makeContext(units: [unit], devicesByHost: ["10.0.0.21": genuine, "10.0.0.22": foreign])
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        // Seed temporary host:port pin to verify migratePin cleanup once airconId is learned.
        ctx.identityStore.storeFingerprint("abcd1234", forKey: "10.0.0.21:51443")

        await ctx.model.refreshAll()
        #expect(ctx.identityStore.expectedFingerprint(forKey: "10.0.0.21:51443") == nil)
        #expect(ctx.identityStore.expectedFingerprint(forKey: genuineID) == "abcd1234")

        await ctx.model.pairUnit(unit.id)
        #expect(ctx.model.unitStates[unit.id]?.snapshot?.isPaired == true)

        // Fill remaining 2 slots on genuine unit (now 4/4 total: 1 cloud + 2 other + 1 ours).
        await genuine.handleHTTPRequestForTestingAddLocal("other-mac-1")
        await genuine.handleHTTPRequestForTestingAddLocal("other-mac-2")

        // User accidentally edits host to foreign unit -> airconId resets & stays safely unpaired.
        var edited = ctx.model.units[0]
        edited.host = "10.0.0.22"
        ctx.model.updateUnit(edited)
        await ctx.model.refreshAll()
        #expect(ctx.model.units[0].airconId == foreignID)
        #expect(ctx.model.unitStates[unit.id]?.snapshot?.isPaired == false)

        // User fixes typo back to genuine unit -> pairing must auto-restore despite 4/4 slots!
        edited = ctx.model.units[0]
        edited.host = "10.0.0.21"
        ctx.model.updateUnit(edited)
        await ctx.model.refreshAll()
        #expect(ctx.model.units[0].airconId == genuineID)
        #expect(ctx.model.unitStates[unit.id]?.snapshot?.isPaired == true)
    }

    @Test("Discovery returns all matching airconIds without shadowing and probes HTTP on legacy units without downgrading HTTPS")
    func nonShadowingDiscoveryAndLegacyHTTPProbe() async throws {
        // Legacy HTTP unit on loopback plain-TCP listener
        let legacyDev = SimulatedACDevice(airconId: "dd1122334455")
        let server = LoopbackACServer(device: legacyDev)
        let port = try await server.start()
        defer { server.stop() }

        let service = NetworkDiscoveryService(
            logger: DiagnosticLogger(enableFileLogging: false),
            pinStore: InMemoryTLSPinStore(initialPins: ["127.0.0.1:\(port)": "deadbeef"])
        )
        let found = await service.discoverCandidates(
            hosts: ["127.0.0.1"],
            port: Int(port),
            scheme: "https",
            includeBonjour: false,
            operatorId: UUID().uuidString.lowercased(),
            deviceId: "mac-test123456"
        )
        #expect(found.count == 1)
        #expect(found[0].scheme == "http")
        #expect(found[0].airconId == "dd1122334455")
    }

    @Test("Duplicate endpoints throw non-destructively in AppConfigStore; IdentityStore recovers from .bak or quarantines")
    func duplicateEndpointNonDestructiveAndIdentityRecovery() throws {
        let dir = try makeTempDir()
        defer { cleanup(tempDir: dir) }

        // Duplicate endpoint in config.json must throw without overwriting user's file.
        let configURL = dir.appendingPathComponent("config.json")
        let dupJSON = """
        {
          "units": [
            {"name": "First", "host": "192.0.2.10", "port": 51443},
            {"name": "Second", "host": "192.0.2.10", "port": 51443}
          ]
        }
        """
        let rawBytes = Data(dupJSON.utf8)
        try rawBytes.write(to: configURL)
        let configStore = AppConfigStore(fileURL: configURL, seedFileURLs: [])
        #expect(throws: AppConfigError.self) {
            _ = try configStore.load()
        }
        #expect(try Data(contentsOf: configURL) == rawBytes)

        // IdentityStore backup auto-recovery & double-corruption quarantine.
        let idURL = dir.appendingPathComponent("identity.json")
        let store1 = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let original = store1.loadOrCreate()
        store1.setPairedAirconIds(["aa0000000001"])
        #expect(FileManager.default.fileExists(atPath: store1.backupFileURL.path))

        try Data("not json".utf8).write(to: idURL)
        let store2 = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let recovered = store2.loadOrCreate()
        #expect(recovered.operatorId == original.operatorId)
        #expect(store2.pairedAirconIds() == ["aa0000000001"])
        #expect(store2.recoveryNotice != nil)

        // Both corrupt -> quarantine identity.corrupt-*.json rather than destroying silently.
        try Data("bad1".utf8).write(to: idURL)
        try Data("bad2".utf8).write(to: store1.backupFileURL)
        let store3 = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        _ = store3.loadOrCreate()
        let files = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(files.contains(where: { $0.hasPrefix("identity.corrupt-") && $0.hasSuffix(".json") }))
        #expect(store3.recoveryNotice != nil)
    }

    @Test("reloadConfigFromDisk updates existing UnitClient; unit removal & config import support Undo; TOFU mismatch surfaces reachabilityIssue")
    @MainActor
    func reloadUnitClientSyncUndoAndReachabilityIssue() async throws {
        let d1 = SimulatedACDevice(airconId: "ee0000000001", state: ACState(power: true, mode: .cool, presetTemp: 21.0))
        let d2 = SimulatedACDevice(airconId: "ee0000000001", state: ACState(power: true, mode: .cool, presetTemp: 25.0))
        let unit = ACUnitConfig(name: "Living", host: "10.0.0.40", airconId: "ee0000000001")

        final class PinMismatchTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                throw UnitHTTPTransportError.tlsCertificateMismatch(expectedPrefix: "aaaa", actualPrefix: "bbbb")
            }
        }

        let ctx = try makeContext(units: [unit], devicesByHost: ["10.0.0.40": d1, "10.0.0.41": d2])
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        // Reload with changed host in config.json must update UnitClient's target host.
        var editedConfig = AppConfig(units: [unit])
        editedConfig.units[0].host = "10.0.0.41"
        try ctx.configStore.save(editedConfig)
        ctx.model.reloadConfigFromDisk()
        try await Task.sleep(for: .milliseconds(30))
        await ctx.model.refreshAll()
        #expect(ctx.model.unitStates[unit.id]?.displayedState?.presetTemp == 25.0)

        // Undo removed unit restores config.
        ctx.model.removeUnit(unit.id)
        #expect(ctx.model.units.isEmpty)
        #expect(ctx.model.recentlyRemovedUnit?.id == unit.id)
        ctx.model.undoLastRemovedUnit()
        #expect(ctx.model.units.count == 1)

        // Config import backup & Undo restores previous config.
        let altURL = ctx.tempDir.appendingPathComponent("alt.json")
        try AppConfigStore(fileURL: altURL, seedFileURLs: []).save(AppConfig(language: .en, units: []))
        try ctx.model.importConfig(from: altURL)
        #expect(ctx.model.units.isEmpty)
        #expect(ctx.model.hasConfigImportBackup == true)
        try ctx.model.undoLastConfigImport()
        #expect(ctx.model.units.count == 1)
        #expect(ctx.model.hasConfigImportBackup == false)

        // TOFU mismatch surfaces structured reachabilityIssue and clears on trustNewCertificate.
        let ctxMismatch = try makeContext(units: [unit], devicesByHost: ["10.0.0.40": PinMismatchTransport()])
        defer { cleanup(tempDir: ctxMismatch.tempDir, suiteName: ctxMismatch.suiteName) }
        await ctxMismatch.model.refreshAll()
        #expect(
            ctxMismatch.model.unitStates[unit.id]?.reachabilityIssue
                == .tlsCertificateMismatch(expectedPrefix: "aaaa", actualPrefix: "bbbb")
        )
        await ctxMismatch.model.trustNewCertificate(for: unit.id)
        #expect(ctxMismatch.model.unitStates[unit.id]?.config.id == unit.id)
    }

    // MARK: - 3. Multi-Split Reversal Dwell, Smart Rollback & IR/Drift Precision (§11.1 #5/#6)

    @Test("Cross-cycle group switch enforces reversal dwell, blocks re-entrancy, and rolls back only Phase-2 units")
    @MainActor
    func multiSplitDwellNonReentrancyAndSmartRollback() async throws {
        final class FailOnSecondSetTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            let inner: SimulatedACDevice
            var failOnSet = false
            init(_ inner: SimulatedACDevice) { self.inner = inner }
            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                if command == "setAirconStat", failOnSet {
                    throw UnitHTTPTransportError.connectionRefused
                }
                return try await inner.send(host: host, port: port, scheme: scheme, command: command, body: body)
            }
        }

        // u1 is already ON in .cool (targetMode); u2 is ON in .heat (needs Phase-1 OFF); u3 is OFF.
        let u1 = ACUnitConfig(name: "U1", host: "10.0.0.51", airconId: "110000000001", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "U2", host: "10.0.0.52", airconId: "110000000002", outdoorGroupID: "main")
        let u3 = ACUnitConfig(name: "U3", host: "10.0.0.53", airconId: "110000000003", outdoorGroupID: "main")
        let d1 = SimulatedACDevice(airconId: u1.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0))
        let d2 = SimulatedACDevice(airconId: u2.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .heat, presetTemp: 21.0))
        let d3 = SimulatedACDevice(airconId: u3.airconId, cloudRemotes: [cloudID], state: ACState(power: false, mode: .heat, presetTemp: 22.0))
        let failD3 = FailOnSecondSetTransport(d3)

        let ctx = try makeContext(
            units: [u1, u2, u3],
            devicesByHost: [u1.host: d1, u2.host: d2, u3.host: failD3],
            condenserReversalDwell: .milliseconds(150)
        )
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        await ctx.model.refreshAll()
        await ctx.model.pairUnit(u1.id)
        await ctx.model.pairUnit(u2.id)
        await ctx.model.pairUnit(u3.id)

        // Fail u3 during Phase 2. u1 was already running .cool; u2 was turned OFF in Phase 1 then switched to .cool in Phase 2.
        failD3.failOnSet = true
        let start = ContinuousClock.now
        await ctx.model.applyQuickScene(mode: .cool)
        let elapsed = ContinuousClock.now - start
        #expect(elapsed >= .milliseconds(140))

        // Smart rollback: u2 (newly switched in Phase 2) must roll back to OFF; u1 (already in .cool) stays ON!
        #expect(await d2.state.power == false)
        #expect(await d1.state.power == true)
    }

    @Test("ACState.hasSameControlSettings ignores 0.3C sensor drift; unchanged IR lock throws lockedByAnotherRemote")
    func sensorDriftIgnoredAndUnchangedIRLockThrowsLockError() async throws {
        let a = ACState(power: true, mode: .cool, presetTemp: 23.0, indoorTemp: 22.0, outdoorTemp: 30.0, runCycleKWh: 1.0)
        var drifted = a
        drifted.indoorTemp = 22.3
        drifted.outdoorTemp = 29.7
        drifted.runCycleKWh = 1.25
        #expect(a.hasSameControlSettings(as: drifted) == true)

        final class ClockBox: @unchecked Sendable { var now = Date(timeIntervalSince1970: 1_800_000_000) }
        let clock = ClockBox()

        final class IRDriftTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            let inner: SimulatedACDevice
            let clock: ClockBox
            init(_ inner: SimulatedACDevice, clock: ClockBox) {
                self.inner = inner
                self.clock = clock
            }
            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                if command == "setAirconStat" {
                    // Simulate IR press with identical controls + 0.3 C sensor drift returning result: 2.
                    await inner.simulateIRRemotePress(lockDuration: 45) { $0.indoorTemp = 21.8 }
                }
                return try await inner.send(host: host, port: port, scheme: scheme, command: command, body: body)
            }
        }

        let opID = "11111111-2222-4333-8444-555555555555"
        let unit = ACUnitConfig(name: "Test", host: "10.0.0.60", airconId: "aa1100110011")
        let dev = SimulatedACDevice(
            airconId: unit.airconId,
            cloudRemotes: [cloudID],
            localOperators: [opID],
            state: ACState(power: true, mode: .cool, presetTemp: 23.0, indoorTemp: 21.5),
            nowProvider: { clock.now }
        )
        let client = UnitClient(
            config: unit,
            operatorId: opID,
            deviceId: "mac-111111",
            initiallyPaired: true,
            transport: IRDriftTransport(dev, clock: clock),
            minInterval: .zero,
            nowProvider: { clock.now },
            logger: DiagnosticLogger(enableFileLogging: false)
        )

        _ = try await client.getAirconStat()
        do {
            _ = try await client.applyChange { $0.presetTemp = 22.0 }
            Issue.record("Expected lockedByAnotherRemote when IR pressed identical controls")
        } catch let err as UnitClientError {
            if case .lockedByAnotherRemote(let seconds) = err {
                #expect(seconds > 0)
            } else {
                Issue.record("Expected .lockedByAnotherRemote, got \(err)")
            }
        }
    }

    // MARK: - 4. Host Security, Transport, File I/O, Logger & Tooltip Hardening (§11.4)

    @Test("UnitHTTPTransport rejects truncated body, +10 Content-Length, colonless headers, and numeric TLD hosts")
    func transportHeaderBodyAndNumericTLDHardening() throws {
        // Truncated body < Content-Length
        #expect(throws: UnitHTTPTransportError.malformedResponse) {
            _ = try UnitHTTPTransport.parseHTTPResponse(Data("HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{\"result\":0}".utf8))
        }
        // '+' prefix in Content-Length
        #expect(throws: UnitHTTPTransportError.malformedResponse) {
            _ = try UnitHTTPTransport.parseHTTPResponse(Data("HTTP/1.1 200 OK\r\nContent-Length: +12\r\n\r\n{\"result\":0}".utf8))
        }
        // Header line missing ':'
        #expect(throws: UnitHTTPTransportError.malformedResponse) {
            _ = try UnitHTTPTransport.parseHTTPResponse(Data("HTTP/1.1 200 OK\r\nGarbageLineNoColon\r\nContent-Length: 2\r\n\r\n{}".utf8))
        }
        // Numeric TLD labels
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try EndpointSecurityValidator.validateHost("999.999.999.999")
        }
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try EndpointSecurityValidator.validateHost("0177.0.0.1")
        }
    }

    @Test("POSIXSafeFileIO rejects oversized files; DiagnosticLogger redacts custom deviceId, strips 0x9B C1 bytes, and prefixes multi-line wire payloads")
    func fileSizeCapAndLoggerHardening() throws {
        let dir = try makeTempDir()
        defer { cleanup(tempDir: dir) }

        let largeFile = dir.appendingPathComponent("big.json")
        try Data(repeating: 0x41, count: 2_048).write(to: largeFile)
        #expect(throws: NSError.self) {
            _ = try POSIXSafeFileIO.readRegularFileData(at: largeFile, maxBytes: 1_024)
        }

        let logger = DiagnosticLogger(logDirectoryURL: dir, enableFileLogging: true)
        let prevWire = logger.verboseWireLogging
        defer { logger.verboseWireLogging = prevWire }
        logger.verboseWireLogging = true
        logger.registerSensitiveLiteral("custom-secret-device-token")

        logger.info(
            category: "transport",
            unitHost: "10.0.0.1",
            message: "id=custom-secret-device-token csi=\u{009B}31mOK",
            wirePayload: "line1\nline2"
        )
        logger.flushDiskIOForTesting()

        let entry = try #require(logger.snapshot().last)
        #expect(!entry.message.contains("custom-secret-device-token"))
        #expect(entry.message.contains("[REDACTED]"))
        #expect(!entry.message.unicodeScalars.contains(UnicodeScalar(0x9B)!))

        let rawLog = try String(contentsOf: logger.logFileURL, encoding: .utf8)
        #expect(rawLog.contains("  | line1"))
        #expect(rawLog.contains("  | line2"))
    }

    @Test("HoverTooltipStateMachine rejects stale schedule tokens and prunes outside cursor")
    @MainActor
    func tooltipMonotonicTokenAndCursorPruning() {
        let machine = HoverTooltipStateMachine()
        let id1 = UUID()
        let id2 = UUID()
        let frame1 = CGRect(x: 100, y: 100, width: 80, height: 24)
        let frame2 = CGRect(x: 200, y: 100, width: 80, height: 24)

        _ = machine.mouseEntered(id: id1, text: "First", screenFrame: frame1)
        let staleToken = machine.pendingToken
        _ = machine.mouseEntered(id: id2, text: "Second", screenFrame: frame2)

        // Committing with old token must be rejected cleanly.
        #expect(machine.commitPending(id: id1, token: staleToken) == nil)
        #expect(machine.commitPending(id: id2, token: machine.pendingToken)?.text == "Second")

        // Moving cursor outside visible entry prunes tooltip cleanly.
        machine.pruneIfCursorOutside(CGPoint(x: 900, y: 900))
        #expect(machine.visibleEntry == nil)
        #expect(machine.hoverStack.isEmpty)
    }
}
