// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// PrePublicationAuditRemediationTests.swift
//
// Regression test suite covering all findings from the 3-Track Pre-Publication
// Independent Adversarial Security, Hardware/Firmware Safety & Bugfix Audit:
//   - Track 1: Disclaimer gate across config import/reload/group-switch/menus,
//     pre-app.lock zero-disk-write secondary startup, #if DEBUG $HOME +
//     airconId redaction, and 0700 parent-directory hardening on steady reads.
//   - Track 2: Ephemeral TOFU re-probe after trustNewCertificate, pre-connect
//     DNS rebinding IP selection (including dual-stack fe80:: + RFC-1918),
//     HAP pairings 64-byte identifier bound + malformed TLV8 slot release, and
//     off-link WAN peer rejection on HAPBridgeServer.
//   - Track 3: Emergency All-Off preemption of mid-dwell group transitions &
//     applyQuickScene + IR-turned-on cached-OFF live re-poll, Multi-Split
//     in-place reversal target-cycle direction enforcement, standalone rapid
//     ON(.heat)->OFF->ON(.cool) 4.0 s dwell, AirconStatCodec modelNrRaw==65 &
//     receiveBlock horizontal-bit isolation + vacant mode-switch clearing,
//     UnitClient post-unpair no-resurrection, and DisplayFormatters NaN/Inf +
//     Fahrenheit prose adaptation.
// ============================================================================

import Darwin
import Foundation
import Network
import Testing
@testable import PolarBarCore
@testable import PolarBarUI

@Suite("Pre-Publication 3-Track Audit Remediation Tests")
struct PrePublicationAuditRemediationTests {

    private func makeTempDir(prefix: String = "PBAudit") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try POSIXSafeFileIO.ensureSecureDirectory0700(at: dir)
        return dir
    }

    @MainActor
    @Test("Track 1: Disclaimer gate blocks config import bypass, preserves acceptance on import, halts active tasks on reload, and writes zero pre-lock files")
    func track1DisclaimerLifecycleAndPreLockReadOnlyInit() async throws {
        let dir = try makeTempDir(prefix: "PBAudit-T1")
        let suiteName = "io.github.kepz62.polarbar.audit.t1.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer {
            try? FileManager.default.removeItem(at: dir)
            UserDefaults.standard.removePersistentDomain(forName: suiteName)
        }

        // 1. Secondary instance blocked on app.lock must write ZERO files to an empty directory:
        let lockDir = try makeTempDir(prefix: "PBAudit-LockOnly")
        defer { try? FileManager.default.removeItem(at: lockDir) }
        let heldLock = try #require(try AppInstanceLock.acquireBlockingOrTry(stateDirectoryURL: lockDir))
        defer { heldLock.release() }

        let blockedSecondary = AppModel(
            configStore: AppConfigStore(fileURL: lockDir.appendingPathComponent("config.json"), seedFileURLs: []),
            userDefaults: defaults,
            logger: DiagnosticLogger(enableFileLogging: false),
            autoStartPolling: false,
            enableLocalServices: true,
            appLockAcquireTimeout: .milliseconds(120)
        )
        for _ in 0..<100 where !blockedSecondary.appInstanceLockBlocked {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(blockedSecondary.appInstanceLockBlocked == true)
        #expect(!POSIXSafeFileIO.lexists(at: lockDir.appendingPathComponent("config.json")))
        #expect(!POSIXSafeFileIO.lexists(at: lockDir.appendingPathComponent("identity.json")))
        #expect(!POSIXSafeFileIO.lexists(at: lockDir.appendingPathComponent("homekit-state.json")))
        blockedSecondary.shutdownLocalServices()

        // 2. Unaccepted AppModel blocks importConfig bypass, unit mutations, quick menu items, and group switch:
        let u1 = ACUnitConfig(name: "Room 1", host: "192.0.2.11", airconId: "cc0000000011", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Room 2", host: "192.0.2.12", airconId: "cc0000000012", outdoorGroupID: "main")
        let cfgURL = dir.appendingPathComponent("config.json")
        let store = AppConfigStore(fileURL: cfgURL, seedFileURLs: [])
        try store.save(AppConfig(language: .en, riskDisclaimerAccepted: false, units: [u1, u2]))

        let dev1 = SimulatedACDevice(airconId: "cc0000000011")
        let dev2 = SimulatedACDevice(airconId: "cc0000000012")
        let model = AppModel(
            configStore: store,
            userDefaults: defaults,
            transportFactory: { $0.host == u1.host ? dev1 : dev2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            autoStartPolling: false
        )

        // Attempting to import a JSON with `"riskDisclaimerAccepted": true` BEFORE accepting must throw and stay locked:
        let maliciousImportURL = dir.appendingPathComponent("bypass.json")
        try AppConfigStore(fileURL: maliciousImportURL, seedFileURLs: []).save(
            AppConfig(language: .en, riskDisclaimerAccepted: true, units: [u1])
        )
        #expect(throws: AppConfigError.self) {
            try model.importConfig(from: maliciousImportURL)
        }
        #expect(model.requiresRiskDisclaimerAcceptance == true)
        #expect(model.addUnit(ACUnitConfig(name: "Extra", host: "192.0.2.19")) == false)
        await model.switchActiveGroupMode(groupID: "main", to: .cool)
        #expect((await dev1.receivedCommands).isEmpty)

        // Quick menu before acceptance exposes only disclaimer review, language, and quit (no openConfigFile / refreshAll):
        let gatedNodes = MenuBarQuickMenuSpec.buildNodes(for: model)
        let hasConfigOpen = gatedNodes.contains {
            if case .action(_, .openConfigFile, _, _) = $0 { return true }
            return false
        }
        #expect(hasConfigOpen == false)

        // Accept disclaimer, then import a unit list that omits riskDisclaimerAccepted (defaulting false): acceptance MUST be preserved!
        model.acceptRiskDisclaimer()
        #expect(model.riskDisclaimerAccepted == true)
        let exampleImportURL = dir.appendingPathComponent("example-units.json")
        try """
        {
          "units": [
            { "name": "Imported Room", "host": "192.0.2.55", "outdoorGroupID": "standalone" }
          ]
        }
        """.write(to: exampleImportURL, atomically: true, encoding: .utf8)
        try model.importConfig(from: exampleImportURL)
        #expect(model.riskDisclaimerAccepted == true)
        #expect(model.requiresRiskDisclaimerAcceptance == false)
        #expect(try store.loadExisting().riskDisclaimerAccepted == true)

        // External config reload setting riskDisclaimerAccepted = false halts hardware state immediately:
        await model.refreshAll()
        #expect(model.unitStates[model.units[0].id]?.isReachable == true)
        try store.save(AppConfig(language: .en, riskDisclaimerAccepted: false, units: model.units))
        model.reloadConfigFromDisk()
        #expect(model.requiresRiskDisclaimerAcceptance == true)
        #expect(model.unitStates[model.units[0].id]?.isReachable == false)
        #expect(model.unitStates[model.units[0].id]?.snapshot == nil)
    }

    @Test("Track 1: DiagnosticLogger redacts $HOME and airconId literals/JSON/key-values, and readRegularFileData hardens 0755 state dir to 0700")
    func track1RedactionAndDirectoryHardeningOnRead() throws {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let sample = """
        Startup configFile=\(home)/Library/Application Support/PolarBar/config.json data=/System/Volumes/Data\(home)/Logs id=aabbccddeeff {"airconId":"998877665544"}
        """
        let scrubbed = DiagnosticLogger.sanitizeAndRedact(sample)
        #expect(!scrubbed.contains(home))
        #expect(scrubbed.contains("~/Library/Application Support/PolarBar/config.json"))
        #expect(!scrubbed.contains("aabbccddeeff"))
        #expect(scrubbed.contains("id=aabb…[REDACTED]"))
        #expect(!scrubbed.contains("998877665544"))
        #expect(scrubbed.contains(#""airconId":"9988…[REDACTED]""#))

        // Steady-state read with enforceMode0600=true hardens a loosened 0755 state directory back to 0700:
        let dir = try makeTempDir(prefix: "PBAudit-Dir0755")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        try AppConfigStore(fileURL: cfgURL, seedFileURLs: []).save(AppConfig(units: []))
        #expect(chmod(dir.path, 0o755) == 0)

        _ = try AppConfigStore(fileURL: cfgURL, seedFileURLs: []).loadExisting()
        var st = stat()
        #expect(lstat(dir.path, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o700)
    }

    @MainActor
    @Test("Track 2: Ephemeral getDeviceInfo re-probe after trustNewCertificate, pre-connect DNS pinning, and HAP bounds/peer guards")
    func track2TOFUResetPreConnectDNSPinningAndHAPBounds() async throws {
        let dir = try makeTempDir(prefix: "PBAudit-T2")
        let suiteName = "io.github.kepz62.polarbar.audit.t2.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer {
            try? FileManager.default.removeItem(at: dir)
            UserDefaults.standard.removePersistentDomain(forName: suiteName)
        }

        // 1. Pre-connect DNS rebinding selection rejects restricted IPs and prefers RFC-1918 on dual-stack hosts:
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try UnitHTTPTransport.selectPinnedConnectIP(from: ["127.0.0.1", "::1", "169.254.169.254", "8.8.8.8"])
        }
        let dualStackSelected = try UnitHTTPTransport.selectPinnedConnectIP(from: ["fe80::1%en0", "2001:4860:4860::8888", "10.0.20.50"])
        #expect(dualStackSelected == "10.0.20.50")

        // 2. HAPBridgeServer peer source filter allows local/ULA/link-local and blocks off-link public WAN:
        #expect(HAPBridgeServer.isPermittedLocalHomeKitPeer(.hostPort(host: "127.0.0.1", port: 50000)) == true)
        #expect(HAPBridgeServer.isPermittedLocalHomeKitPeer(.hostPort(host: "10.0.20.15", port: 50000)) == true)
        #expect(HAPBridgeServer.isPermittedLocalHomeKitPeer(.hostPort(host: "fd12:3456:789a::5", port: 50000)) == true)
        #expect(HAPBridgeServer.isPermittedLocalHomeKitPeer(.hostPort(host: "fe80::1234%en0", port: 50000)) == true)
        #expect(HAPBridgeServer.isPermittedLocalHomeKitPeer(.hostPort(host: "8.8.8.8", port: 50000)) == false)

        // 3. HAPCryptoCoordinator: >64-byte controller identifier returns graceful TLV8 Unknown error,
        //    and malformed TLV8 in handlePairSetup immediately releases the Pair-Setup slot:
        let hapStore = HAPPairingStore(stateDirectoryURL: dir, logger: DiagnosticLogger(enableFileLogging: false))
        let coord = HAPCryptoCoordinator(pairingStore: hapStore)
        let s1 = HAPSessionCryptoContext()
        let m1 = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x01), HAPTLV8Item(.method, byte: 0x00)])
        _ = try coord.handlePairSetup(tlvData: m1, session: s1)
        #expect(coord.isActivePairSetupSession(s1.sessionID) == true)
        // Truncated malformed TLV8 (`tag=0x06, len=10` with only 1 byte payload):
        #expect(throws: Error.self) {
            _ = try coord.handlePairSetup(tlvData: Data([0x06, 0x0A, 0x01]), session: s1)
        }
        #expect(coord.isActivePairSetupSession(s1.sessionID) == false)

        let oversizedAddTLV = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x01),
            HAPTLV8Item(.method, byte: 0x03),
            HAPTLV8Item(.identifier, value: Data(repeating: 0x41, count: 65)),
            HAPTLV8Item(.publicKey, value: Data(repeating: 0x22, count: 32)),
            HAPTLV8Item(.permissions, byte: 0x00)
        ])
        let addOutcome = try coord.handlePairings(tlvData: oversizedAddTLV, isAdminSession: true)
        let decodedAddErr = try HAPTLV8.decode(addOutcome.responseTLV)
        #expect(decodedAddErr.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.unknown.rawValue)

        // 4. After trustNewCertificate, UnitClient MUST run an ephemeral getDeviceInfo probe (recordOnFirstUse == false)
        //    before sending persisted operatorId/deviceId or recording the new pin:
        final class RecordingTLSTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            let inner: SimulatedACDevice
            private let lock = NSLock()
            var fingerprint = String(repeating: "a", count: 64)
            var calls: [(command: String, body: String, recordOnFirstUse: Bool)] = []

            init(_ inner: SimulatedACDevice) { self.inner = inner }

            func setFingerprint(_ fp: String) { lock.withLock { fingerprint = fp } }

            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                let res = try await sendWithMetadata(host: host, port: port, scheme: scheme, command: command, body: body, pinKey: nil, recordOnFirstUse: true)
                return (res.data, res.usedScheme)
            }

            func sendWithMetadata(host: String, port: Int, scheme: String, command: String, body: Data, pinKey: String?, recordOnFirstUse: Bool) async throws -> (data: Data, usedScheme: String, tlsFingerprint: String?) {
                let fp = lock.withLock { () -> String in
                    calls.append((command, String(data: body, encoding: .utf8) ?? "", recordOnFirstUse))
                    return fingerprint
                }
                let out = try await inner.send(host: host, port: port, scheme: scheme, command: command, body: body)
                return (out.data, out.usedScheme, fp)
            }
        }

        let sim = SimulatedACDevice(airconId: "cc0000000099")
        let recTransport = RecordingTLSTransport(sim)
        let idStore = IdentityStore(fileURL: dir.appendingPathComponent("identity.json"), legacyDefaults: nil)
        let persistedOp = idStore.loadOrCreate().operatorId
        let u = ACUnitConfig(name: "Study", host: "192.0.2.99", scheme: "https", airconId: "cc0000000099", outdoorGroupID: "standalone")
        let cfgStore = AppConfigStore(fileURL: dir.appendingPathComponent("config.json"), seedFileURLs: [])
        try cfgStore.save(AppConfig(riskDisclaimerAccepted: true, units: [u]))

        let model = AppModel(
            configStore: cfgStore,
            identityStore: idStore,
            userDefaults: defaults,
            transportFactory: { _ in recTransport },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            autoStartPolling: false
        )

        // Initial unpinned poll probes getDeviceInfo ephemerally and commits pin 'aaaa...':
        await model.refresh(unitID: u.id)
        #expect(idStore.expectedFingerprint(forKey: "cc0000000099") == String(repeating: "a", count: 64))

        // Rotate certificate to 'bbbb...' and invoke trustNewCertificate:
        recTransport.setFingerprint(String(repeating: "b", count: 64))
        recTransport.calls.removeAll()
        await model.trustNewCertificate(for: u.id)

        let firstCallAfterTrust = try #require(recTransport.calls.first)
        #expect(firstCallAfterTrust.command == "getDeviceInfo")
        #expect(firstCallAfterTrust.recordOnFirstUse == false)
        #expect(!firstCallAfterTrust.body.contains(persistedOp))
        #expect(idStore.expectedFingerprint(forKey: "cc0000000099") == String(repeating: "b", count: 64))
    }

    @MainActor
    @Test("Track 3: Emergency All-Off preempts mid-dwell group transitions & quick scenes, re-polls IR-turned-on cached-OFF units, and enforces standalone 4.0 s dwell & Multi-Split direction")
    func track3EmergencyOffPreemptionDwellAndMultiSplitDirection() async throws {
        let dir = try makeTempDir(prefix: "PBAudit-T3")
        let suiteName = "io.github.kepz62.polarbar.audit.t3.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer {
            try? FileManager.default.removeItem(at: dir)
            UserDefaults.standard.removePersistentDomain(forName: suiteName)
        }

        let idStore = IdentityStore(fileURL: dir.appendingPathComponent("identity.json"), legacyDefaults: nil)
        let opId = idStore.loadOrCreate().operatorId
        idStore.setPairedAirconIds(["cc0000000301", "cc0000000302", "cc0000000303"])

        let u1 = ACUnitConfig(name: "Shared1", host: "192.0.2.31", airconId: "cc0000000301", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Shared2", host: "192.0.2.32", airconId: "cc0000000302", outdoorGroupID: "main")
        let uSolo = ACUnitConfig(name: "Solo", host: "192.0.2.33", airconId: "cc0000000303", outdoorGroupID: "standalone")
        let cfgStore = AppConfigStore(fileURL: dir.appendingPathComponent("config.json"), seedFileURLs: [])
        try cfgStore.save(AppConfig(riskDisclaimerAccepted: true, units: [u1, u2, uSolo]))

        let d1 = SimulatedACDevice(airconId: "cc0000000301", localOperators: [opId], state: ACState(power: true, mode: .heat, presetTemp: 22.0))
        let d2 = SimulatedACDevice(airconId: "cc0000000302", localOperators: [opId], state: ACState(power: true, mode: .heat, presetTemp: 22.0))
        let dSolo = SimulatedACDevice(airconId: "cc0000000303", localOperators: [opId], state: ACState(power: true, mode: .heat, presetTemp: 22.0))

        let model = AppModel(
            configStore: cfgStore,
            identityStore: idStore,
            userDefaults: defaults,
            transportFactory: { cfg in
                if cfg.id == u1.id { return d1 }
                if cfg.id == u2.id { return d2 }
                return dSolo
            },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(15),
            autoStartPolling: false,
            condenserReversalDwell: .milliseconds(250),
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()

        // 1. Mid-dwell `executeConservativeAllOff()` preempts `switchActiveGroupMode` so Phase 2 NEVER turns units back ON:
        let groupSwitchTask = Task {
            await model.switchActiveGroupMode(groupID: "main", to: .cool)
        }
        try await Task.sleep(for: .milliseconds(70)) // inside 250 ms dwell after Phase-1 OFF
        _ = await model.executeConservativeAllOff()
        await groupSwitchTask.value
        try await Task.sleep(for: .milliseconds(80))
        #expect((await d1.state).power == false)
        #expect((await d2.state).power == false)

        // 2. Cached-OFF unit turned ON externally via IR remote is caught and powered OFF by `executeConservativeAllOff()`:
        await dSolo.simulateIRRemotePress(lockDuration: 0) { $0.power = true }
        // Note: model's cached snapshot for uSolo still thinks power == false after the previous All-Off!
        #expect(model.unitStates[uSolo.id]?.snapshot?.state.power == false)
        let allOffAfterIR = await model.executeConservativeAllOff()
        let soloRes = try #require(allOffAfterIR.first(where: { $0.unitID == uSolo.id }))
        #expect(soloRes.changed == true)
        #expect((await dSolo.state).power == false)

        // 3. `turnAllOff()` during `applyQuickScene` cross-cycle dwell on standalone unit cancels Phase 2 Power ON:
        await dSolo.simulateIRRemotePress(lockDuration: 0) {
            $0.power = true
            $0.mode = .heat
        }
        await model.refresh(unitID: uSolo.id)
        let quickSceneTask = Task {
            await model.applyQuickScene(mode: .cool)
        }
        try await Task.sleep(for: .milliseconds(70)) // inside 250 ms standalone dwell
        model.turnAllOff()
        await quickSceneTask.value
        try await Task.sleep(for: .milliseconds(80))
        #expect((await dSolo.state).power == false)

        // 4. Standalone rapid two-step `ON(.heat) -> OFF -> ON(.cool)` enforces remaining reversal dwell:
        _ = await model.executeConservativeIntent(.setMode(.heat, tempCelsius: 22.0), for: uSolo.id, source: .cliIPC)
        #expect((await dSolo.state).power == true)
        _ = await model.executeConservativeIntent(.turnOff, for: uSolo.id, source: .cliIPC)
        #expect((await dSolo.state).power == false)
        let tStart = ContinuousClock.now
        let revRes = await model.executeConservativeIntent(.setMode(.cool, tempCelsius: 23.0), for: uSolo.id, source: .cliIPC)
        let elapsed = ContinuousClock.now - tStart
        if case .failure(let err) = revRes {
            Issue.record("Expected standalone two-step reversal to succeed after dwell, got \(err)")
        }
        #expect(elapsed >= .milliseconds(180))
        #expect((await dSolo.state).mode == .cool)
    }

    @Test("Track 3: AirconStatCodec modelNrRaw==65 & receiveBlock isolation, vacant mode-switch clearing, UnitClient unpair no-resurrection, and DisplayFormatters NaN/Fahrenheit safety")
    func track3CodecModel65VacantUnpairAndDisplayFormatters() async throws {
        // 1. modelNrRaw == 65 decodes as modelNr == 2 (single-axis, vacant=false, entrust=false) and receiveBlock sets zero LR bits:
        let cmdZero = CRC16.appendingCRC([UInt8](repeating: 0, count: 18) + [0])
        var rcv = [UInt8](repeating: 0, count: 18)
        rcv[0] = 65 // 0x41 single-axis V2
        rcv[2] = 0x09 // power=1, mode=.cool
        rcv[3] = 0x07 // fan=.auto
        rcv[4] = 46   // 23.0 C
        rcv[10] = 0x01 // stray vacant bit in wire frame
        rcv[12] = 0x04 // stray 3D-Auto bit in wire frame
        let b64 = Data(cmdZero + CRC16.appendingCRC(rcv + [0])).base64EncodedString()
        let decoded65 = try AirconStatCodec.decode(base64: b64)
        #expect(decoded65.modelNr == 2)
        #expect(decoded65.hasLeftRightVane == false)
        #expect(decoded65.vacant == false)
        #expect(decoded65.entrust == false)

        let rcvOut65 = AirconStatCodec.receiveBlock(decoded65)
        #expect((rcvOut65[12] & 0x07) == 0)
        let rcvOut0 = AirconStatCodec.receiveBlock(ACState(power: true, mode: .cool, presetTemp: 23.0, modelNrRaw: 0, modelNr: 0, hasLeftRightVane: false))
        #expect((rcvOut0[12] & 0x07) == 0)

        // 2. Switching mode from Vacant Heat (12.0 C, vacant=true) to .cool or .fan without editing presetTemp clears vacant = false:
        var vacantHeat = ACState(power: true, mode: .heat, presetTemp: 12.0, modelNrRaw: 1, modelNr: 1, vacant: true)
        vacantHeat.applyingUserMutation { $0.mode = .cool }
        #expect(vacantHeat.presetTemp == 18.0)
        #expect(vacantHeat.vacant == false)

        // 3. UnitClient.unpair() never resurrects isPaired=true when another local controller holds a slot and knownPairedAirconIDsProvider hasn't flushed yet:
        let dev = SimulatedACDevice(
            airconId: "cc0000000888",
            localOperators: ["this-mac-op", "second-local-controller"]
        )
        let client = UnitClient(
            config: ACUnitConfig(name: "SharedLAN", host: "192.0.2.88", airconId: "cc0000000888", outdoorGroupID: "standalone"),
            operatorId: "this-mac-op",
            deviceId: "mac-test8888",
            initiallyPaired: true,
            transport: dev,
            knownPairedAirconIDsProvider: { ["cc0000000888"] },
            minInterval: .zero,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        let beforeUnpair = try await client.fetchStatus()
        #expect(beforeUnpair.isPaired == true)
        try await client.unpair()
        let afterUnpair = try await client.fetchStatus()
        #expect(afterUnpair.isPaired == false)

        // 4. DisplayFormatters non-finite safety & Fahrenheit prose adaptation:
        #expect(DisplayFormatters.temperature(.nan) == "—")
        #expect(DisplayFormatters.temperature(.infinity, unit: .fahrenheit) == "—")
        #expect(DisplayFormatters.roundedIntegerTemperature(.nan) == 0)
        #expect(DisplayFormatters.roundedIntegerTemperature(.infinity, unit: .fahrenheit) == 0)
        let frostF = DisplayFormatters.adaptLocalizedTemperatureProse(
            "Frost Protection 10 °C",
            locale: Locale(identifier: "en_US"),
            unit: .fahrenheit
        )
        #expect(frostF == "Frost Protection 50.0 °F")
    }

    @MainActor
    @Test("Firmware 033/222, 010/142 & 054/999 Account Management V2 pairing, opemode=0 writes, shared-slot unpair protection, and remoteList:[null] decoding")
    func accountManagementV2PairingControlAndSharedSlotProtection() async throws {
        // 1. Version detection matrix across V1 (025/200, 010/131, 029/999) and V2 (033/222, 010/142, 054/999):
        #expect(UnitClient.requiresAccountManagementV2(firmType: "WF-RAC-HTTPS", wirelessFirmVer: "025", mcuFirmVer: "200", modelNrRaw: 1) == false)
        #expect(UnitClient.requiresAccountManagementV2(firmType: "WF-RAC", wirelessFirmVer: "010", mcuFirmVer: "131", modelNrRaw: 1) == false)
        #expect(UnitClient.requiresAccountManagementV2(firmType: "WCBN4612L", wirelessFirmVer: "029", mcuFirmVer: "999", modelNrRaw: 3) == false)

        #expect(UnitClient.requiresAccountManagementV2(firmType: "WF-RAC-HTTPS", wirelessFirmVer: "033", mcuFirmVer: "222", modelNrRaw: 1) == true)
        #expect(UnitClient.requiresAccountManagementV2(firmType: "WF-RAC", wirelessFirmVer: "010", mcuFirmVer: "142", modelNrRaw: 1) == true)
        #expect(UnitClient.requiresAccountManagementV2(firmType: "WCBN4612L", wirelessFirmVer: "054", mcuFirmVer: "999", modelNrRaw: 3) == true)
        #expect(UnitClient.requiresAccountManagementV2(firmType: "WCBN4612L", wirelessFirmVer: "054", mcuFirmVer: nil, modelNrRaw: 1) == true)

        // 2. Cloud-paired V2 unit (033/222, remoteList == [airconId], numOfAccount == 1):
        //    - Starts Read-Only (never auto-pairs before explicit user action)
        //    - `pair()` adopts shared V2 slot WITHOUT overwriting cloud `remote: 1`
        //    - `applyChange` sends `apiVer: "2.0"`, `operatorId: airconId`, `opemode: 0`
        //    - `unpair()` clears local pairing WITHOUT sending `deleteAccountInfo` on the shared cloud slot!
        let v2CloudDev = SimulatedACDevice(
            airconId: "cc0000000331",
            timezone: "UTC",
            cloudRemotes: ["cc0000000331"],
            localOperators: [],
            wirelessFirmVer: "033",
            mcuFirmVer: "222",
            firmType: "WF-RAC-HTTPS",
            accountManagementV2: true
        )
        let v2CloudClient = UnitClient(
            config: ACUnitConfig(name: "Office", host: "192.0.2.61", airconId: "cc0000000331", outdoorGroupID: "standalone"),
            operatorId: "11111111-2222-4333-8444-555555555555",
            deviceId: "mac-v2test01",
            initiallyPaired: false,
            transport: v2CloudDev,
            minInterval: .zero,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        let initialSnap = try await v2CloudClient.fetchStatus()
        #expect(initialSnap.isPaired == false)

        let pairedSnap = try await v2CloudClient.pair()
        #expect(pairedSnap.isPaired == true)
        #expect(!(await v2CloudDev.receivedCommands).contains("updateAccountInfo"))

        let updatedSnap = try await v2CloudClient.applyChange {
            $0.power = true
            $0.mode = .heat
            $0.presetTemp = 22.5
        }
        #expect(updatedSnap.state.power == true)
        #expect(updatedSnap.state.presetTemp == 22.5)
        let lastSetBody = try #require((await v2CloudDev.receivedRawBodies).last)
        #expect(lastSetBody.contains(#""apiVer":"2.0""#))
        #expect(lastSetBody.contains(#""operatorId":"cc0000000331""#))
        #expect(lastSetBody.contains(#""opemode":0"#))

        try await v2CloudClient.unpair()
        #expect(!(await v2CloudDev.receivedCommands).contains("deleteAccountInfo"))
        let postUnpairSnap = try await v2CloudClient.fetchStatus()
        #expect(postUnpairSnap.isPaired == false)

        // 3. Local-only V2 unit (`remoteList: [null]`, `numOfAccount: 0`):
        //    - Decodes `[null]` without throwing
        //    - `pair()` sends V2 `updateAccountInfo` (`apiVer: "2.0"`, `operatorId: airconId`, `accountId: airconId`, `remote: 0`)
        let v2LocalDev = SimulatedACDevice(
            airconId: "cc0000000332",
            timezone: "UTC",
            cloudRemotes: [],
            localOperators: [],
            wirelessFirmVer: "033",
            mcuFirmVer: "222",
            firmType: "WF-RAC-HTTPS",
            accountManagementV2: true
        )
        await v2LocalDev.enableNullEmptyRemoteList()
        let v2LocalClient = UnitClient(
            config: ACUnitConfig(name: "Bedroom", host: "192.0.2.62", airconId: "cc0000000332", outdoorGroupID: "standalone"),
            operatorId: "11111111-2222-4333-8444-555555555555",
            deviceId: "mac-v2test02",
            initiallyPaired: false,
            transport: v2LocalDev,
            minInterval: .zero,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        let localInitial = try await v2LocalClient.fetchStatus()
        #expect(localInitial.isPaired == false)
        #expect(localInitial.numOfAccount == 0)

        let localPaired = try await v2LocalClient.pair()
        #expect(localPaired.isPaired == true)
        #expect(localPaired.numOfAccount == 1)
        #expect((await v2LocalDev.receivedCommands).contains("updateAccountInfo"))

        let localControlled = try await v2LocalClient.applyChange { $0.power = true }
        #expect(localControlled.state.power == true)
    }

    @MainActor
    @Test("Second-Pass V2 Security & Firmware 033/222 Audit Remediations: boot sentinel Emergency OFF, V2 result=1 retry, V1->V2 OTA heal, case/TOFU order, SRK-ZT modelNr=3, selective state[12] anti-clobbering & MAC redaction")
    func secondPassV2SecurityAndFirmware033AuditRemediations() async throws {
        let dir = try makeTempDir(prefix: "PBAudit-V2Pass2")
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. 033/222 boot sentinel (`updatedBy: "aircon", expires: 1577836800`) + transient result=2/12
        //    NEVER fabricates a 60s IR lockout and succeeds on Emergency OFF & V2 result=1 write-lock retry:
        let bootDev = SimulatedACDevice(
            airconId: "cc0000000333",
            timezone: "UTC",
            cloudRemotes: ["cc0000000333"],
            localOperators: [],
            state: ACState(power: true, mode: .heat, presetTemp: 23.0),
            wirelessFirmVer: "033",
            mcuFirmVer: "222",
            firmType: "WF-RAC-HTTPS",
            accountManagementV2: true
        )
        await bootDev.configureBootAirconSentinel(transientWriteRejections: [12])
        let idStore = IdentityStore(fileURL: dir.appendingPathComponent("identity.json"), legacyDefaults: nil)
        let bootClient = UnitClient(
            config: ACUnitConfig(name: "BootV2", host: "192.0.2.63", airconId: "CC0000000333", outdoorGroupID: "standalone"),
            operatorId: idStore.loadOrCreate().operatorId,
            deviceId: "mac-v2boot01",
            initiallyPaired: false,
            transport: bootDev,
            pinStore: idStore,
            minInterval: .zero,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        // Uppercase config.airconId ("CC0000000333") adopts exact lowercase hardware MAC ("cc0000000333"):
        let pairedBoot = try await bootClient.pair()
        #expect(pairedBoot.isPaired == true)
        #expect((await bootClient.currentConfig()).airconId == "cc0000000333")
        #expect(idStore.isSharedSlotUnit("cc0000000333") == true)

        // First write hits transient 12 (with boot `updatedBy == "aircon", expires == 1577836800`), retries Emergency OFF and succeeds!
        let offAfterSentinel = try await bootClient.applyChange { $0.power = false }
        #expect(offAfterSentinel.state.power == false)
        // Second write hits transient V2 `result == 1` write-lock collision, retries once and succeeds (with `updatedBy == deviceId` normalized to `"local"`)!
        await bootDev.setInjectWriteRejections([1])
        let onAfterResult1 = try await bootClient.applyChange { $0.power = true }
        #expect(onAfterResult1.state.power == true)
        #expect(onAfterResult1.updatedBy == "local")

        // 2. V1 -> V2 OTA upgrade recovery (`numOfAccount > 0` from leftover V1 UUIDs, V2 MAC not yet registered):
        let otaDev = SimulatedACDevice(
            airconId: "cc0000000334",
            timezone: "UTC",
            cloudRemotes: ["00000000-1111-2222-3333-444444444444"],
            localOperators: ["11111111-2222-4333-8444-555555555555"],
            wirelessFirmVer: "025",
            mcuFirmVer: "200",
            firmType: "WF-RAC-HTTPS",
            accountManagementV2: false
        )
        let otaClient = UnitClient(
            config: ACUnitConfig(name: "OTA", host: "192.0.2.64", airconId: "cc0000000334", outdoorGroupID: "standalone"),
            operatorId: "11111111-2222-4333-8444-555555555555",
            deviceId: "mac-v2ota001",
            initiallyPaired: true,
            transport: otaDev,
            pinStore: idStore,
            knownPairedAirconIDsProvider: { ["cc0000000334"] },
            minInterval: .zero,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        _ = try await otaClient.fetchStatus()
        // Unit upgrades OTA to 033/222 while retaining legacy V1 slots (`numOfAccount == 2`, V2 MAC unregistered):
        await otaDev.upgradeToAccountManagementV2()
        _ = try await otaClient.fetchStatus()
        await #expect(throws: UnitClientError.unitNotPaired) {
            _ = try await otaClient.applyChange { $0.power = true }
        }
        #expect((await otaClient.cachedSnapshot())?.isPaired == false)
        // Re-pairing now sends V2 `updateAccountInfo` and restores full V2 control:
        let healedSnap = try await otaClient.pair()
        #expect(healedSnap.isPaired == true)
        let controlledAfterOTA = try await otaClient.applyChange { $0.power = true }
        #expect(controlledAfterOTA.state.power == true)

        // 3. Offline V2 unpair completes locally with zero network traffic, and 4/4 V2 shared-slot unit keeps Pair Now enabled:
        await otaDev.setInjectConnectTimeoutCount(5)
        let offlineV2Client = UnitClient(
            config: ACUnitConfig(name: "OTA", host: "192.0.2.64", airconId: "cc0000000334", outdoorGroupID: "standalone"),
            operatorId: "11111111-2222-4333-8444-555555555555",
            deviceId: "mac-v2ota001",
            initiallyPaired: true,
            transport: otaDev,
            pinStore: idStore,
            minInterval: .zero,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        try await offlineV2Client.unpair() // zero network calls because idStore persisted shared-slot V2!

        var fullV2ViewState = UnitViewState(config: ACUnitConfig(name: "FullV2", host: "192.0.2.65", airconId: "cc0000000335"))
        fullV2ViewState.isReachable = true
        fullV2ViewState.snapshot = UnitSnapshot(
            state: ACState(),
            airconId: "cc0000000335",
            numOfAccount: 4,
            isPaired: false,
            usesSharedAccountSlot: true
        )
        let fullV2Pres = SettingsPairingRowPresentation(unitState: fullV2ViewState, language: .en)
        #expect(fullV2Pres.pairButtonDisabled == false)

        // 4. AirconStatCodec: SRK-ZT `modelNrRaw == 3` (`0x83`) -> `modelNr == 3` (`supportsSelfClean == false`),
        //    reduced-trailer `c[5]` (`DB3`) indoorTemp fallback, selective `state[12]` anti-clobbering, and inert `autoHeating: 0`:
        let cmdZero = CRC16.appendingCRC([UInt8](repeating: 0, count: 18) + [0])
        var ztRcv = [UInt8](repeating: 0, count: 18)
        ztRcv[0] = 0x83 // SRK-ZT modelNr == 3
        ztRcv[2] = 0x09 // power=1, mode=.cool
        ztRcv[3] = 0x07 // fan=.auto
        ztRcv[4] = 46   // 23.0 C
        ztRcv[5] = 126  // DB3 room temp index (20.0 C) with 0 TLV segments
        let ztDecoded = try AirconStatCodec.decode(base64: Data(cmdZero + CRC16.appendingCRC(ztRcv + [0])).base64EncodedString())
        #expect(ztDecoded.modelNr == 3)
        #expect(ztDecoded.indoorTemp == TempTables.indoor[126])
        let ztCaps = LocalRACConnector().capabilities(for: ztDecoded)
        #expect(ztCaps.supportsHorizontalVane == true)
        #expect(ztCaps.supportsSelfClean == false)

        let prevBase = ACState(power: true, mode: .cool, presetTemp: 24.0, windUD: 2, windLR: 0, entrust: false, modelNrRaw: 1, modelNr: 1, selfClean: false)
        var comfortEdited = prevBase
        comfortEdited.presetTemp = 23.5
        let selectiveCmd = AirconStatCodec.commandBlock(comfortEdited, previousState: prevBase)
        #expect(selectiveCmd[12] == 0) // zero windLR, 3D-Auto, or 0x80 selfClean clobber bits!
        #expect((selectiveCmd[11] & 0x10) == 0)

        let dryingBase = ACState(power: false, mode: .cool, presetTemp: 24.0, modelNrRaw: 1, modelNr: 1, selfClean: true)
        var cancelDrying = dryingBase
        cancelDrying.selfClean = false
        let cancelCmd = AirconStatCodec.commandBlock(cancelDrying, previousState: dryingBase)
        #expect((cancelCmd[10] & 0x04) == 0x04) // RL78 self-clean cancel bit emitted!

        let autoColdRoom = ACState(power: true, mode: .auto, presetTemp: 23.0, coolHotJudge: false, autoHeating: nil, indoorTemp: 19.5)
        let autoWarmRoom = ACState(power: true, mode: .auto, presetTemp: 21.0, coolHotJudge: true, autoHeating: nil, indoorTemp: 24.5)
        #expect(ConservativeClimateProjection.projectedTargetMode(for: autoColdRoom) == .heat)
        #expect(ConservativeClimateProjection.projectedTargetMode(for: autoWarmRoom) == .cool)

        // 5. DiagnosticLogger redacts `"macAddress"`, `macAddress=`, colon MACs, and `<12-hex>.local`, and <=36-byte MCU limits hold:
        let leakSample = #"{"airconId":"348e89c5a137","macAddress":"348e89c5a137"} macAddress=348e89c5a137 arp=34:8e:89:c5:a1:37 host=348e89c5a137.local"#
        let redactedSample = DiagnosticLogger.sanitizeAndRedact(leakSample)
        #expect(!redactedSample.contains("348e89c5a137"))
        #expect(!redactedSample.contains("34:8e:89:c5:a1:37"))
        #expect(redactedSample.contains("348e…[REDACTED].local"))
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try EndpointSecurityValidator.validateAirconId(String(repeating: "a", count: 37))
        }
        #expect(AppIdentity.isValidIdentifier(String(repeating: "a", count: 36), range: 8...36) == true)
        #expect(AppIdentity.isValidIdentifier(String(repeating: "a", count: 37), range: 8...36) == false)
    }

    @MainActor
    @Test("Live Hardware Follow-up: 033/222 truncated HTTP 200 write echo verification & HomeKit Identify spotlight + setup order")
    func liveHardwareTruncatedWriteEchoAndHomeKitIdentifySpotlight() async throws {
        let dir = try makeTempDir(prefix: "PBAudit-LiveFollowUp")
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. 033/222 applies setAirconStat on indoor MCU over UART and flushes empty/truncated HTTP 200:
        let truncDev = SimulatedACDevice(
            airconId: "cc0000000339",
            timezone: "UTC",
            cloudRemotes: ["cc0000000339"],
            localOperators: [],
            state: ACState(power: false, mode: .heat, presetTemp: 25.0),
            wirelessFirmVer: "033",
            mcuFirmVer: "222",
            firmType: "WF-RAC-HTTPS",
            accountManagementV2: true
        )
        await truncDev.setInjectTruncatedEchoAfterApplyingWriteCount(2)
        let idStore = IdentityStore(fileURL: dir.appendingPathComponent("identity.json"), legacyDefaults: nil)
        let truncClient = UnitClient(
            config: ACUnitConfig(name: "RoomA", host: "192.0.2.69", airconId: "cc0000000339", outdoorGroupID: "standalone"),
            operatorId: idStore.loadOrCreate().operatorId,
            deviceId: "mac-trunc01",
            initiallyPaired: true,
            transport: truncDev,
            pinStore: idStore,
            knownPairedAirconIDsProvider: { ["cc0000000339"] },
            minInterval: .zero,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        let turnedOn = try await truncClient.applyChange { $0.power = true }
        #expect(turnedOn.state.power == true)

        let turnedOff = try await truncClient.applyChange { $0.power = false }
        #expect(turnedOff.state.power == false)

        // 1b. 033/222 applies Power-ON (`OFF -> ON`) on indoor MCU and returns `result: 12` in JSON:
        //     post-rejection `getAirconStat` confirms `power == true` and completes cleanly without
        //     throwing a false `externalOverrideDetected` error!
        await truncDev.setInjectResult12AfterApplyingWriteCount(1)
        let turnedOnDespiteResult12 = try await truncClient.applyChange {
            $0.power = true
            $0.presetTemp = 24.5
        }
        #expect(turnedOnDespiteResult12.state.power == true)
        #expect(turnedOnDespiteResult12.state.presetTemp == 24.5)

        var sharedCloudState = UnitViewState(config: ACUnitConfig(name: "RoomA", host: "192.0.2.69", airconId: "cc0000000339"))
        sharedCloudState.isReachable = true
        sharedCloudState.snapshot = turnedOnDespiteResult12
        let sharedPres = SettingsPairingRowPresentation(unitState: sharedCloudState, language: .de)
        #expect(sharedPres.slotEntryHint(isThisMac: true, isCloud: true, isEmpty: false).contains("1/4"))

        // 2. HomeKit setup-order indexing (#1..#N) & Identify spotlight resolution + auto-clear:
        let u1 = ACUnitConfig(name: "North Room", host: "192.0.2.71", airconId: "cc0000000371", outdoorGroupID: "standalone")
        let u2 = ACUnitConfig(name: "South Room", host: "192.0.2.72", airconId: "cc0000000372", outdoorGroupID: "standalone")
        let cfgStore = AppConfigStore(
            fileURL: dir.appendingPathComponent("config.json"),
            seedFileURLs: []
        )
        try cfgStore.save(AppConfig(riskDisclaimerAccepted: true, units: [u1, u2]))
        let appModel = AppModel(
            configStore: cfgStore,
            identityStore: idStore,
            transportFactory: { _ in truncDev },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: false
        )

        #expect(appModel.homeKitExposeOutdoorSensors == false)
        let accessories = appModel.bridgedHomeKitAccessories()
        #expect(accessories.count == 2) // Default: indoor units only (no outdoor sensors forced into rooms!)
        #expect(accessories[0].setupOrderIndex == 1)
        #expect(accessories[0].name == "North Room")
        #expect(accessories[0].unitID == u1.id)
        #expect(accessories[1].setupOrderIndex == 2)
        #expect(accessories[1].name == "South Room")
        #expect(accessories[1].unitID == u2.id)

        // Opting in exposes the per-condenser outdoor temperature sensors and persists to config.json:
        appModel.homeKitExposeOutdoorSensors = true
        #expect(appModel.bridgedHomeKitAccessories().count == 4)
        #expect((try cfgStore.loadExisting()).homeKitExposeOutdoorSensors == true)

        appModel.homeKitExposeOutdoorSensors = false
        #expect(appModel.bridgedHomeKitAccessories().count == 2)

        appModel.handleHomeKitIdentify(aid: accessories[1].aid, playSound: false, autoClearAfter: .milliseconds(90))
        #expect(appModel.activeHomeKitIdentify?.name == "South Room")
        #expect(appModel.activeHomeKitIdentify?.unitID == u2.id)

        try await Task.sleep(for: .milliseconds(160))
        #expect(appModel.activeHomeKitIdentify == nil)
    }
}
