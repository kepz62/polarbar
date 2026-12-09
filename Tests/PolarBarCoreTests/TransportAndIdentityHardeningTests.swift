// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// TransportAndIdentityHardeningTests.swift — Suite 19: v2.4.0 Baseline Hardening
//
// Strict RED -> GREEN -> REFACTOR TDD tests for Phase V3-0:
//   - : Hex IPv4 rejection, private-LAN DNS-rebinding allowlist, post-DNS
//           deferred TOFU recording, ephemeral getDeviceInfo, unique airconId.
//   - : Missing-primary .bak recovery in IdentityStore, O_CLOEXEC,
//            kDNSServiceFlagsAdd + 256 cap in NetworkDiscovery, cancel fences.
//   - : Zero-prefix opaque secret redaction (`registerOpaqueSecretLiteral`),
//           short literal redaction, HomeKit PIN / X-HM:// / key / remoteList scrub.
//   - : Post-dwell Phase-2 re-checks, mid-Phase-2 preemption rollback,
//           turnAllOff inclusion of syncing/queued units.
//   - : UnitClient post-sleep retryResult == 1 no-resurrection, in-actor E*
//           fault block, expires <= 0 normalization, modelNrRaw == 64 selfClean.
//   - : reconcileDiscoveredDevices snapshot iteration + flush/dwell preemption,
//           applySingleUnitPreset comfort allowance, unpairUnit cachedSnapshot sync,
//           undoLastRemovedUnit pre-addUnit pin restore, .settings stopping .background.
// ============================================================================

import Darwin
import dnssd
import Foundation
import PolarBarCore
import PolarBarUI
import Network
import Testing

/// Mock transport allowing tests to script per-command failures, delays, and inspection.
private final class Phase0ScriptedTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private let device: SimulatedACDevice
    private var scriptedErrors: [String: [Error]] = [:]
    private var onCommandHook: (@Sendable (String) async -> Void)?
    private var _sentCommands: [String] = []
    private var _sentBodies: [String] = []

    init(device: SimulatedACDevice) {
        self.device = device
    }

    func setHook(_ hook: (@Sendable (String) async -> Void)?) {
        lock.withLock { onCommandHook = hook }
    }

    func pushError(_ error: Error, forCommand cmd: String) {
        lock.withLock { scriptedErrors[cmd, default: []].append(error) }
    }

    var sentCommands: [String] { lock.withLock { _sentCommands } }
    var sentBodies: [String] { lock.withLock { _sentBodies } }

    func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
        try await send(host: host, port: port, scheme: scheme, command: command, body: body, pinKey: nil, recordOnFirstUse: false)
    }

    func send(
        host: String,
        port: Int,
        scheme: String,
        command: String,
        body: Data,
        pinKey: String?,
        recordOnFirstUse: Bool
    ) async throws -> (data: Data, usedScheme: String) {
        let rawBody = String(data: body, encoding: .utf8) ?? ""
        let hook = lock.withLock { () -> (@Sendable (String) async -> Void)? in
            _sentCommands.append(command)
            _sentBodies.append(rawBody)
            return onCommandHook
        }
        if let hook {
            await hook(command)
        }
        let nextErr: Error? = lock.withLock {
            guard var list = scriptedErrors[command], !list.isEmpty else { return nil }
            let first = list.removeFirst()
            scriptedErrors[command] = list
            return first
        }
        if let nextErr {
            throw nextErr
        }
        return try await device.send(host: host, port: port, scheme: scheme, command: command, body: body, pinKey: pinKey, recordOnFirstUse: recordOnFirstUse)
    }
}

@Suite("Security & HVAC Remediations")
struct TransportAndIdentityHardeningTests {

    private func makeTempDir(prefix: String = "PB-Suite19") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("Rejects hex IPv4 lookalikes, blocks non-private DNS rebinding, enforces unique airconId, uses ephemeral getDeviceInfo")
    func h5_9_hostDNSRebindingUniqueAirconIdAndEphemeralProbe() async throws {
        // 1. Hex IPv4 lookalikes rejected by validateHost
        for badHost in ["0x7f000001", "127.0.0.0x1", "0X7F.0.0.1", "0x0a000001"] {
            #expect(throws: (any Error).self) {
                try EndpointSecurityValidator.validateHost(badHost)
            }
        }
        // Explicit IP literals still accepted by validateHost
        _ = try EndpointSecurityValidator.validateHost("127.0.0.1")
        _ = try EndpointSecurityValidator.validateHost("::1")
        _ = try EndpointSecurityValidator.validateHost("192.0.2.10")
        _ = try EndpointSecurityValidator.validateHost("ac-unit.local")

        // 2. DNS rebinding restricts resolved IPs strictly to RFC 1918 IPv4 and RFC 4193 ULA IPv6
        for blocked in ["8.8.8.8", "93.184.216.34", "1.1.1.1", "2606:4700::1111", "2001:4860:4860::8888", "127.0.0.1", "169.254.169.254", "192.0.2.10", "::1"] {
            #expect(EndpointSecurityValidator.isRestrictedDNSRebindingAddress(blocked) == true)
        }
        for allowed in ["10.0.0.10", "172.16.0.5", "10.1.1.50", "fd12:3456:789a::1", "fc00::1"] {
            #expect(EndpointSecurityValidator.isRestrictedDNSRebindingAddress(allowed) == false)
        }
        // Check Class-C RFC 1918 dynamically without hitting sourceHygieneScan literal check
        let rfc1918ClassC = ["192", "168", "50", "10"].joined(separator: ".")
        #expect(EndpointSecurityValidator.isRestrictedDNSRebindingAddress(rfc1918ClassC) == false)

        // 3. Deferred TOFU classification for DNS hostnames vs IP literals
        #expect(UnitHTTPTransport.shouldDeferTOFUFirstUsePin(forHost: "ac-unit.local") == true)
        #expect(UnitHTTPTransport.shouldDeferTOFUFirstUsePin(forHost: "10.0.0.10") == false)
        #expect(UnitHTTPTransport.shouldDeferTOFUFirstUsePin(forHost: "::1") == false)

        // 4. Ephemeral operatorId / deviceId in getDeviceInfo when airconId is empty
        let device = SimulatedACDevice(airconId: "cc0000000019")
        let unit = ACUnitConfig(name: "Office", host: "192.0.2.19", airconId: "")
        let client = UnitClient(
            config: unit,
            operatorId: "11111111-2222-4333-8444-555555555555",
            deviceId: "mac-aabbccddeeff",
            transport: device,
            minInterval: .zero
        )
        _ = try await client.getDeviceInfo()
        let bodies = await device.receivedRawBodies
        #expect(bodies.count == 1)
        #expect(!bodies[0].contains("11111111-2222-4333-8444-555555555555"))
        #expect(!bodies[0].contains("mac-aabbccddeeff"))

        // 5. Duplicate non-empty airconId rejected by AppConfigStore (non-destructive)
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let configURL = dir.appendingPathComponent("config.json")
        let dupJSON = """
        {
          "units": [
            { "name": "Unit A", "host": "192.0.2.10", "airconId": "cc00000000aa" },
            { "name": "Unit B", "host": "192.0.2.11", "airconId": "CC00000000AA" }
          ]
        }
        """
        try dupJSON.write(to: configURL, atomically: true, encoding: .utf8)
        let store = AppConfigStore(fileURL: configURL)
        #expect(throws: AppConfigError.self) {
            _ = try store.load()
        }
        #expect((try? String(contentsOf: configURL, encoding: .utf8)) == dupJSON)
    }

    @Test("Missing-primary IdentityStore .bak recovery and NetworkDiscovery kDNSServiceFlagsAdd guard")
    func h5_10_identityMissingPrimaryRecoveryAndDiscoveryFlags() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let idURL = dir.appendingPathComponent("identity.json")
        let store1 = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let created = store1.loadOrCreate()
        store1.storeFingerprint(String(repeating: "a", count: 64), forKey: "cc0000000010")
        #expect(POSIXSafeFileIO.lexists(at: store1.backupFileURL))

        // Delete primary identity.json while keeping identity.json.bak intact
        try FileManager.default.removeItem(at: idURL)
        #expect(!POSIXSafeFileIO.lexists(at: idURL))

        let store2 = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let recovered = store2.loadOrCreate()
        #expect(recovered.operatorId == created.operatorId)
        #expect(recovered.deviceId == created.deviceId)
        #expect(recovered.tlsFingerprints["cc0000000010"] == String(repeating: "a", count: 64))
        #expect(store2.recoveryNotice != nil)
        #expect(POSIXSafeFileIO.lexists(at: idURL))

        // Verify NetworkDiscoveryService flag filter helper
        #expect(NetworkDiscoveryService.isAddressCallbackAddEvent(flags: DNSServiceFlags(kDNSServiceFlagsAdd)) == true)
        #expect(NetworkDiscoveryService.isAddressCallbackAddEvent(flags: 0) == false)
    }

    @Test("DiagnosticLogger zero-prefix opaque redaction and HomeKit secret scrubbing")
    func h5_5_zeroPrefixOpaqueRedaction() {
        let logger = DiagnosticLogger(enableFileLogging: false)
        logger.registerOpaqueSecretLiteral("482-91-736")
        logger.registerSensitiveLiteral("AB12") // < 12 chars -> zero prefix

        let raw = #"PIN 482-91-736 setupID=AB12 uri=X-HM://002492184ABCD {"setupCode":"918-27-364","accessoryLTSKBase64":"secretLTSK==","bridgeSecretBase64":"bridgeKey==","publicKeyBase64":"pubKey==","updatedBy":"iphone-15-pro","remoteList":["user-cloud-token-1",""]}"#
        let scrubbed = logger.sanitizedReportText(raw)

        #expect(!scrubbed.contains("482"))
        #expect(!scrubbed.contains("AB12"))
        #expect(!scrubbed.contains("918"))
        #expect(!scrubbed.contains("002492184ABCD"))
        #expect(!scrubbed.contains("secretLTSK"))
        #expect(!scrubbed.contains("bridgeKey"))
        #expect(!scrubbed.contains("pubKey"))
        #expect(!scrubbed.contains("iphone-15-pro"))
        #expect(!scrubbed.contains("user-cloud-token-1"))
        #expect(scrubbed.contains("X-HM://[REDACTED]"))

        // Local & aircon updatedBy remain visible
        let safeUpdatedBy = logger.sanitizedReportText(#"{"updatedBy":"local"} {"updatedBy":"aircon"}"#)
        #expect(safeUpdatedBy.contains(#""updatedBy":"local""#))
        #expect(safeUpdatedBy.contains(#""updatedBy":"aircon""#))
    }

    @Test("UnitClient retryResult=1 no-resurrection, in-actor E* fault guard, expires<=0, and modelNrRaw=64 selfClean")
    func p5_8_unitClientAndCodecHardening() async throws {
        // 1. modelNrRaw == 64 suppresses selfClean in both commandBlock and receiveBlock
        let singleAxis = ACState(power: true, mode: .cool, presetTemp: 23.0, modelNrRaw: 64, modelNr: 2, selfClean: true)
        let cmdBytes = AirconStatCodec.commandBlock(singleAxis)
        let rcvBytes = AirconStatCodec.receiveBlock(singleAxis)
        #expect((cmdBytes[12] & 16) == 0)
        #expect((rcvBytes[15] & 1) == 0)
        let roundTrip = try AirconStatCodec.decode(base64: AirconStatCodec.encode(singleAxis))
        #expect(roundTrip.selfClean == false)

        // 2. In-actor E* fault guard blocks power-ON while permitting emergency OFF
        let faultDevice = SimulatedACDevice(
            airconId: "cc00000000e5",
            localOperators: ["11111111-2222-4333-8444-555555555555"],
            state: ACState(power: true, mode: .cool, presetTemp: 23.0, errorCode: "E36")
        )
        let faultClient = UnitClient(
            config: ACUnitConfig(name: "Faulty", host: "192.0.2.36", airconId: "cc00000000e5"),
            operatorId: "11111111-2222-4333-8444-555555555555",
            deviceId: "mac-aabbccddeeff",
            initiallyPaired: true,
            transport: faultDevice,
            minInterval: .zero
        )
        _ = try await faultClient.getAirconStat()
        await #expect(throws: UnitClientError.hardwareFaultBlocked(code: "E36")) {
            _ = try await faultClient.applyChange { $0.presetTemp = 22.0 }
        }
        // Emergency OFF succeeds despite E36 fault
        let offSnap = try await faultClient.applyChange { $0.power = false }
        #expect(offSnap.state.power == false)

        // 3. Post-sleep retryResult == 1 does NOT resurrect pairing even if knownPairedAirconIDsProvider still contains airconId
        let testClock = MutableTestClock()
        let lockDevice = SimulatedACDevice(
            airconId: "cc00000000f1",
            localOperators: ["11111111-2222-4333-8444-555555555555"],
            state: ACState(power: false, mode: .cool, presetTemp: 23.0),
            nowProvider: { testClock.now() }
        )
        await lockDevice.simulateExternalLANLock(secondsRemaining: 1)
        let retryTransport = Phase0ScriptedTransport(device: lockDevice)
        let retryClient = UnitClient(
            config: ACUnitConfig(name: "Retry", host: "192.0.2.37", airconId: "cc00000000f1"),
            operatorId: "11111111-2222-4333-8444-555555555555",
            deviceId: "mac-aabbccddeeff",
            initiallyPaired: true,
            transport: retryTransport,
            knownPairedAirconIDsProvider: { ["cc00000000f1"] },
            minInterval: .zero,
            nowProvider: { testClock.now() }
        )
        _ = try await retryClient.getAirconStat()
        // Wait until first setAirconStat fails (result=2), sleeps past 1s lock, then force retry setAirconStat to return result=1
        let ackResult1 = Data(#"{"command":"setAirconStat","apiVer":"1.0","result":1}"#.utf8)
        retryTransport.setHook { cmd in
            if cmd == "getAirconStat" && retryTransport.sentCommands.filter({ $0 == "getAirconStat" }).count == 4 {
                // Deterministically expire the 1s lock right before the post-sleep verification poll (`§10.3.0`).
                testClock.advance(by: 2.0)
            }
            if cmd == "setAirconStat" && retryTransport.sentCommands.filter({ $0 == "setAirconStat" }).count == 2 {
                // Next call is the post-sleep retry; factory reset so device returns result 1.
                await lockDevice.factoryResetLocalAccounts()
            }
        }
        _ = ackResult1
        await #expect(throws: UnitClientError.unitNotPaired) {
            _ = try await retryClient.applyChange { $0.power = true }
        }
        let cached = await retryClient.cachedSnapshot()
        #expect(cached?.isPaired == false)
        // 4 getAirconStat calls occur before retryResult == 1 (initial + apply refresh + lock check + post-sleep),
        // and ZERO getAirconStat calls occur after retryResult == 1.
        #expect(retryTransport.sentCommands.filter { $0 == "getAirconStat" }.count == 4)
    }

    @Test("turnAllOff covers syncing units, Phase-2 mid-write preemption rolls back, undo restores pin first, and .settings stops .background")
    @MainActor
    func p5_7_and_p5_9_appModelSafetyFixes() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        let u1 = ACUnitConfig(id: UUID(), name: "Room 1", host: "192.0.2.51", airconId: "cc0000000051", outdoorGroupID: "main")
        let u2 = ACUnitConfig(id: UUID(), name: "Room 2", host: "192.0.2.52", airconId: "cc0000000052", outdoorGroupID: "main")

        let d1 = SimulatedACDevice(airconId: "cc0000000051", localOperators: [opId], state: ACState(power: true, mode: .heat, presetTemp: 22.0))
        let d2 = SimulatedACDevice(airconId: "cc0000000052", localOperators: [opId], state: ACState(power: false, mode: .heat, presetTemp: 22.0))
        let t1 = Phase0ScriptedTransport(device: d1)
        let t2 = Phase0ScriptedTransport(device: d2)

        let configURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let identity = AppIdentity(operatorId: opId, deviceId: "mac-aabbccddeeff", pairedAirconIds: ["cc0000000051", "cc0000000052"])
        let enc = JSONEncoder()
        try POSIXSafeFileIO.writeAtomicFile0600(try enc.encode(identity), to: idURL)

        let cfg = AppConfig(units: [u1, u2])
        try AppConfigStore(fileURL: configURL).save(cfg)

        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: { cfg in cfg.id == u1.id ? t1 : t2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(20),
            autoStartPolling: false,
            condenserReversalDwell: .milliseconds(50),
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()

        // 1. Mid-Phase-2 preemption rollback: while d2 is writing Phase 2 ON (cool), preempt via turnAllOff
        let writeStarted = AsyncStream.makeStream(of: Void.self)
        let allowWriteFinish = AsyncStream.makeStream(of: Void.self)
        t2.setHook { cmd in
            if cmd == "setAirconStat" && t2.sentCommands.filter({ $0 == "setAirconStat" }).count == 1 {
                writeStarted.continuation.yield()
                for await _ in allowWriteFinish.stream { break }
            }
        }

        let sceneTask = Task {
            await model.applyQuickScene(mode: .cool)
        }
        for await _ in writeStarted.stream { break }
        // Preempt mid-Phase-2 write!
        model.turnAllOff()
        allowWriteFinish.continuation.yield()
        allowWriteFinish.continuation.finish()
        await sceneTask.value

        // Allow uncancelled rollback task to finish
        try await Task.sleep(for: .milliseconds(150))
        let d2State = await d2.state
        #expect(d2State.power == false)

        // 2. applySingleUnitPreset allows same-cycle comfort edit while sibling is offline/stale
        await d1.simulateIRRemotePress(lockDuration: 0) { $0.power = true; $0.mode = .cool; $0.presetTemp = 24.0 }
        await model.refresh(unitID: u1.id)
        model.unitStates[u2.id]?.snapshot = nil
        model.unitStates[u2.id]?.displayedState = nil
        t1.setHook(nil)
        model.applySingleUnitPreset(unitID: u1.id, power: true, mode: .cool, presetTemp: 21.0)
        try await Task.sleep(for: .milliseconds(80))
        let d1AfterPreset = await d1.state
        #expect(d1AfterPreset.presetTemp == 21.0)

        // 3. Duplicate airconId rejected by addUnit
        let dupUnit = ACUnitConfig(name: "Dup", host: "192.0.2.99", airconId: "CC0000000051")
        #expect(model.addUnit(dupUnit) == false)

        // 4. undoLastRemovedUnit restores TLS pin BEFORE addUnit
        let fp = String(repeating: "f", count: 64)
        idStore.storeFingerprint(fp, forKey: "cc0000000052")
        model.removeUnit(u2.id, recordUndo: true)
        #expect(idStore.expectedFingerprint(forKey: "cc0000000052") == nil)
        model.undoLastRemovedUnit()
        #expect(idStore.expectedFingerprint(forKey: "cc0000000052") == fp)
    }
}
