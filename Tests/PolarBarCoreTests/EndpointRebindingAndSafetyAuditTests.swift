// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// EndpointRebindingAndSafetyAuditTests.swift
// Endpoint Rebinding, Host-Security & HVAC-Safety Audit Tests
//
// Strict TDD verification for specification:
//   - Phase S4-1 (``–``):
//       1. ``: Control/ANSI display-label sanitization (`ACUnitConfig` +
//          discovery) & deferred non-reentrant `<dnssd.h>` cancellation stress
//       2. ``: `0.0.0.0/8` BSD localhost SSRF block, NAT64/6to4/Teredo/SIIT
//          rejection, `%zone`-stripped fail-closed DNS rebinding, and strict
//          HTTP 3-digit status-code bounds
//       3. ``: Universal symlink-ancestor enforcement (allowing only
//          root-owned `/var`/`/tmp`/`/etc` firmlinks), tampered `AppIdentity`
//          deserialization recovery & TLS pin validation
//       4. ``: Hardened popup-panel classification & zero `didUpdate` spin
//       5. ``: JSON credential value redaction & opaque remote-token
//          masking in Diagnostics reports
// ============================================================================

import AppKit
import Darwin
import Foundation
import PolarBarCore
import PolarBarUI
import Testing

private final class GatedMockTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private let underlying = SimulatedACDevice(
        airconId: "cc0000000001",
        cloudRemotes: ["00000000-1111-2222-3333-444444444444"],
        localOperators: ["11111111-2222-4333-8444-555555555555"],
        state: ACState(power: true, mode: .cool, presetTemp: 24.0)
    )
    private var gateNextGetAirconStat = false
    private var gateContinuation: CheckedContinuation<Void, Never>?
    private var gateWaiters: [CheckedContinuation<Void, Never>] = []
    private var _sentSetPayloads: [ACState] = []

    var sentSetPayloads: [ACState] {
        lock.withLock { _sentSetPayloads }
    }

    func armNextPollGate() {
        lock.withLock { gateNextGetAirconStat = true }
    }

    func awaitGateArmed() async {
        let alreadyBlocked = lock.withLock { gateContinuation != nil }
        if alreadyBlocked { return }
        await withCheckedContinuation { cont in
            lock.withLock {
                if gateContinuation != nil {
                    cont.resume()
                } else {
                    gateWaiters.append(cont)
                }
            }
        }
    }

    func releaseGate() {
        let cont: CheckedContinuation<Void, Never>? = lock.withLock {
            let c = gateContinuation
            gateContinuation = nil
            return c
        }
        cont?.resume()
    }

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
        if command == "getAirconStat" {
            let shouldGate = lock.withLock { () -> Bool in
                if gateNextGetAirconStat {
                    gateNextGetAirconStat = false
                    return true
                }
                return false
            }
            if shouldGate {
                await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                    let waiters = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
                        gateContinuation = cont
                        let w = gateWaiters
                        gateWaiters.removeAll()
                        return w
                    }
                    for w in waiters { w.resume() }
                }
            }
        } else if command == "setAirconStat",
                  let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                  let contents = obj["contents"] as? [String: Any],
                  let b64 = contents["airconStat"] as? String,
                  let decoded = try? AirconStatCodec.decode(base64: b64) {
            lock.withLock { _sentSetPayloads.append(decoded) }
        }
        return try await underlying.send(host: host, port: port, scheme: scheme, command: command, body: body, pinKey: pinKey, recordOnFirstUse: recordOnFirstUse)
    }
}

@Suite("Host-Security & HVAC-Safety Audit Tests")
struct EndpointRebindingAndSafetyAuditTests {

    @Test("sanitizeDisplayLabel strips ANSI/C0/C1 controls, bounds length, and Bonjour cancel stress completes cleanly")
    func h4_1_sanitizeDisplayLabelAndBonjourStress() async throws {
        let dirty = "  \u{001B}[31mLiving\u{001B}[0m\u{0007}\u{009B}Room\n\t1  "
        let cleaned = EndpointSecurityValidator.sanitizeDisplayLabel(dirty)
        #expect(cleaned == "LivingRoom 1")

        let overlong = String(repeating: "A", count: 96)
        let truncated = EndpointSecurityValidator.sanitizeDisplayLabel(overlong)
        #expect(truncated.count == 64)

        // Direct init & JSON decode both sanitize name + outdoorGroupID and apply safe fallbacks.
        let directOnlyControl = ACUnitConfig(
            name: "\u{001B}[2J\u{0007}",
            host: "192.0.2.50",
            outdoorGroupID: "\u{009B}\t\n"
        )
        #expect(directOnlyControl.name == "192.0.2.50")
        #expect(directOnlyControl.outdoorGroupID == "main")

        let jsonData = Data(#"{"name":"\u001b[32mGuest\tUnit\u0007","host":"192.0.2.51","outdoorGroupID":"north\u001b[0m"}"#.utf8)
        let decoded = try JSONDecoder().decode(ACUnitConfig.self, from: jsonData)
        #expect(decoded.name == "Guest Unit")
        #expect(decoded.outdoorGroupID == "north")

        // Concurrent Bonjour browse + immediate cancellation stress runs without crash or hang.
        let logger = DiagnosticLogger(enableFileLogging: false)
        let service = NetworkDiscoveryService(logger: logger)
        for _ in 0..<10 {
            let task = Task {
                await service.discoverCandidates(
                    hosts: [],
                    port: 51443,
                    scheme: "https",
                    includeBonjour: true
                )
            }
            try await Task.sleep(for: .milliseconds(5))
            task.cancel()
            _ = await task.value
        }
    }

    @Test("Blocks 0.0.0.0/8, IPv6 translation ranges, %zone fail-open rebinding, and out-of-range HTTP status codes")
    func h4_2_ssrfAndDNSRebindingAndStatusCodeValidation() throws {
        let rejectedHosts = [
            "0.0.0.1",
            "0.255.255.255",
            "100.64.0.1",
            "198.18.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "::127.0.0.1",
            "::ffff:0:127.0.0.1",
            "2002:7f00:1::1",
            "2001:0000::1",
            "2001:2::1",
            "2001:db8::1"
        ]
        for host in rejectedHosts {
            #expect(throws: (any Error).self) {
                try EndpointSecurityValidator.validateHost(host)
            }
        }

        // Cross-check precedence: explicit test/local hosts still succeed.
        for allowed in ["127.0.0.1", "::1", "192.0.2.10", "10.0.0.5", "ac-unit.local"] {
            _ = try EndpointSecurityValidator.validateHost(allowed)
        }

        // Interface-scoped & transition addresses fail closed for DNS rebinding.
        for blockedRebind in ["127.0.0.1%lo0", "::1%lo0", "0.0.0.1%lo0", "fe80::1%en0", "64:ff9b::7f00:1", "", "not-an-ip"] {
            #expect(EndpointSecurityValidator.isRestrictedDNSRebindingAddress(blockedRebind) == true)
        }
        #expect(EndpointSecurityValidator.isRestrictedDNSRebindingAddress("10.0.0.15%en0") == false)

        // Subnet enumeration rejects 0.0.0.0/8 and >= 224.0.0.0/4.
        #expect(NetworkDiscoveryService.candidateHostsForIPv4(address: 0x0000_0001, netmask: 0xFFFF_FF00).isEmpty)
        #expect(NetworkDiscoveryService.candidateHostsForIPv4(address: 0xE000_0001, netmask: 0xFFFF_FF00).isEmpty)

        // HTTP status-line validation requires strict 3 digits in 100...599.
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try UnitHTTPTransport.parseHTTPResponse(Data("HTTP/1.1 9999 OK\r\nContent-Length: 0\r\n\r\n".utf8))
        }
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try UnitHTTPTransport.parseHTTPResponse(Data("HTTP/1.1 ABC OK\r\nContent-Length: 0\r\n\r\n".utf8))
        }
    }

    @Test("Enforces symlink ancestor checks on all store/import paths and validates decoded AppIdentity")
    func h4_3_universalSymlinkAncestorAndIdentityDeserializationValidation() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarSymlinkTests-\(UUID().uuidString)", isDirectory: true)
        let realDir = tempDir.appendingPathComponent("realDir", isDirectory: true)
        let symlinkParent = tempDir.appendingPathComponent("symlinkParent", isDirectory: false)
        try FileManager.default.createDirectory(at: realDir, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: symlinkParent, withDestinationURL: realDir)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // Normal temp directories under macOS /var firmlink work cleanly.
        let safeSub = realDir.appendingPathComponent("safeSub", isDirectory: true)
        try POSIXSafeFileIO.ensureSecureDirectory0700(at: safeSub)
        let normalConfig = try AppConfigStore(
            fileURL: safeSub.appendingPathComponent("config.json"),
            seedFileURLs: []
        ).load()
        #expect(normalConfig.units.isEmpty)

        // Symlink ancestor directory must throw ELOOP / unsafeConfigurationPath everywhere.
        do {
            try POSIXSafeFileIO.ensureSecureDirectory0700(at: symlinkParent.appendingPathComponent("sub", isDirectory: true))
            Issue.record("Expected ELOOP when creating directory beneath symlink parent")
        } catch let error as NSError {
            #expect(error.domain == NSPOSIXErrorDomain && error.code == Int(ELOOP))
        }

        #expect(throws: AppConfigError.self) {
            _ = try AppConfigStore(
                fileURL: symlinkParent.appendingPathComponent("config.json"),
                seedFileURLs: []
            ).load()
        }

        let extFileReal = realDir.appendingPathComponent("ext.json", isDirectory: false)
        try Data("{\"units\":[]}\n".utf8).write(to: extFileReal)
        let mainStore = AppConfigStore(fileURL: safeSub.appendingPathComponent("main.json"), seedFileURLs: [])
        #expect(throws: AppConfigError.self) {
            _ = try mainStore.importConfig(from: symlinkParent.appendingPathComponent("ext.json"))
        }

        // IdentityStore beneath a symlink ancestor must refuse writing realDir/identity.json and surface notice.
        let symlinkedIdentityURL = symlinkParent.appendingPathComponent("identity.json")
        let blockedIdentityStore = IdentityStore(fileURL: symlinkedIdentityURL, legacyDefaults: nil)
        let ephemeral = blockedIdentityStore.loadOrCreate()
        #expect(!ephemeral.operatorId.isEmpty)
        #expect(blockedIdentityStore.recoveryNotice != nil)
        #expect(!POSIXSafeFileIO.lexists(at: realDir.appendingPathComponent("identity.json")))

        // Tampered identity.json with control-char operatorId recovers cleanly via quarantine.
        let tamperedURL = realDir.appendingPathComponent("tampered-identity.json")
        let tamperedJSON = Data(#"{"operatorId":"bad\u0007op!!","deviceId":"mac-12345678","pairedAirconIds":[],"tlsFingerprints":{}}"#.utf8)
        try POSIXSafeFileIO.writeAtomicFile0600(tamperedJSON, to: tamperedURL)
        let recoveryStore = IdentityStore(fileURL: tamperedURL, legacyDefaults: nil)
        let recovered = recoveryStore.loadOrCreate()
        #expect(recovered.operatorId != "bad\u{0007}op!!")
        #expect(recoveryStore.recoveryNotice != nil)

        // AppIdentity decode filters malformed tlsFingerprints while retaining exact 64-hex digests.
        let validHex = String(repeating: "a", count: 64)
        let mixedIdentityJSON = Data("""
        {
          "operatorId": "11111111-2222-4333-8444-555555555555",
          "deviceId": "mac-abcdef12",
          "pairedAirconIds": ["aa11bb22cc33", "bad:colon"],
          "tlsFingerprints": {
            "aa11bb22cc33": "\(validHex.uppercased())",
            "bad-short": "abcd",
            "bad-nonhex": "\(String(repeating: "z", count: 64))"
          }
        }
        """.utf8)
        let decodedIdentity = try JSONDecoder().decode(AppIdentity.self, from: mixedIdentityJSON)
        #expect(decodedIdentity.pairedAirconIds == ["aa11bb22cc33"])
        #expect(decodedIdentity.tlsFingerprints == ["aa11bb22cc33": validHex])
    }

    @Test("isMenuBarPopupPanel protects AppKit menu/modal windows and synchronizer omits didUpdateNotification")
    func h4_4_popoverPopupPanelFilterAndNoDidUpdateObserver() {
        let protectedClasses = [
            "NSMenuWindowManagerWindow",
            "NSPopupMenuWindow",
            "NSOpenPanel",
            "NSSavePanel",
            "NSAlertPanel",
            "_NSOrderOutAnimationProxyWindow"
        ]
        for cls in protectedClasses {
            #expect(
                MenuBarPopoverDismissal.isMenuBarPopupPanel(
                    isTitled: false,
                    className: cls,
                    isTooltipPanel: false,
                    isVisible: true
                ) == false
            )
        }

        #expect(
            MenuBarPopoverDismissal.isMenuBarPopupPanel(
                isTitled: true,
                className: "_NSMenuBarExtraWindow",
                isTooltipPanel: false,
                isVisible: true
            ) == true
        )

        #expect(!MenuBarPopoverWindowSynchronizer.observedWindowNotificationNames.contains(NSWindow.didUpdateNotification))
    }

    @MainActor
    @Test("DiagnosticLogger redacts JSON credential keys and diagnostics report masks opaque remote tokens")
    func h4_5_jsonCredentialRedactionAndOpaqueReportMasking() throws {
        let rawWire = #"{"operatorId":"customSecretToken","accountId":"myPhoneSlot","deviceId":"customPad99","updatedBy":"local"}"#
        let redacted = DiagnosticLogger.sanitizeAndRedact(rawWire, allowNewlines: false, redactSecrets: true)
        #expect(!redacted.contains("customSecretToken"))
        #expect(!redacted.contains("myPhoneSlot"))
        #expect(!redacted.contains("customPad99"))
        #expect(redacted.contains(#""operatorId":"cust…[REDACTED]""#))
        #expect(redacted.contains(#""accountId":"myPh…[REDACTED]""#))
        #expect(redacted.contains(#""deviceId":"cust…[REDACTED]""#))
        #expect(redacted.contains(#""updatedBy":"local""#))

        // Diagnostics report masks opaque non-UUID remoteList & updatedBy tokens while keeping local/aircon.
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarDiagTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let suiteName = "io.github.kepz62.polarbar.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer {
            try? FileManager.default.removeItem(at: tempDir)
            UserDefaults.standard.removePersistentDomain(forName: suiteName)
        }

        let u1 = ACUnitConfig(name: "Living", host: "10.0.0.10", airconId: "aa0000000001")
        let u2 = ACUnitConfig(name: "Office", host: "10.0.0.11", airconId: "aa0000000002")
        let store = AppConfigStore(fileURL: tempDir.appendingPathComponent("config.json"), seedFileURLs: [])
        try store.save(AppConfig(units: [u1, u2]))

        let model = AppModel(
            configStore: store,
            identityStore: IdentityStore(fileURL: tempDir.appendingPathComponent("identity.json"), legacyDefaults: defaults),
            userDefaults: defaults,
            logger: DiagnosticLogger(enableFileLogging: false),
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )

        model.unitStates[u1.id]?.snapshot = UnitSnapshot(
            state: ACState(power: true, mode: .cool),
            airconId: u1.airconId,
            remoteList: ["opaquePhoneSlot99", "", "", ""],
            numOfAccount: 1,
            isPaired: true,
            expires: 0,
            lockedForSeconds: 0,
            updatedBy: "opaqueCloudUser77"
        )
        model.unitStates[u2.id]?.snapshot = UnitSnapshot(
            state: ACState(power: false, mode: .cool),
            airconId: u2.airconId,
            remoteList: ["", "", "", ""],
            numOfAccount: 1,
            isPaired: true,
            expires: 0,
            lockedForSeconds: 0,
            updatedBy: "aircon"
        )

        let report = model.buildDiagnosticsReport()
        #expect(!report.contains("opaquePhoneSlot99"))
        #expect(!report.contains("opaqueCloudUser77"))
        #expect(report.contains("opaq…[REDACTED]"))
        #expect(report.contains("updatedBy: aircon"))
    }

    // MARK: - Phase S4-2: .. Helpers & Tests

    private let cloudID = "00000000-1111-2222-3333-444444444444"

    @MainActor
    private func makeSafetyContext(
        units: [ACUnitConfig],
        devicesByHost: [String: UnitHTTPTransportProtocol],
        condenserReversalDwell: Duration = .zero,
        nowProvider: @escaping @Sendable () -> Date = { Date() }
    ) throws -> (model: AppModel, tempDir: URL, suiteName: String) {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarEndpointSafety-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let configStore = AppConfigStore(fileURL: tempDir.appendingPathComponent("config.json"), seedFileURLs: [])
        try configStore.save(AppConfig(units: units))
        let suiteName = "io.github.kepz62.polarbar.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        let idStore = IdentityStore(fileURL: tempDir.appendingPathComponent("identity.json"), legacyDefaults: defaults)
        let logger = DiagnosticLogger(enableFileLogging: false)

        let model = AppModel(
            configStore: configStore,
            identityStore: idStore,
            userDefaults: defaults,
            transportFactory: { cfg in
                devicesByHost[cfg.host] ?? SimulatedACDevice(airconId: cfg.airconId)
            },
            logger: logger,
            nowProvider: nowProvider,
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(25),
            autoStartPolling: false,
            condenserReversalDwell: condenserReversalDwell,
            enforceRiskDisclaimer: false
        )
        return (model, tempDir, suiteName)
    }

    private func cleanupSafetyContext(tempDir: URL, suiteName: String) {
        try? FileManager.default.removeItem(at: tempDir)
        UserDefaults.standard.removePersistentDomain(forName: suiteName)
    }

    @Test("10.0 C Frost-Protection setpoint is strictly scoped to .heat across ACState and AirconStatCodec")
    func p4_1_frostProtection10CStrictlyScopedToHeat() throws {
        // 1. Stays 10.0 C in .heat
        var heatFrost = ACState(power: true, mode: .heat, presetTemp: 10.0)
        heatFrost.applyingUserMutation { $0.airFlow = .low }
        #expect(heatFrost.presetTemp == 10.0)
        let decodedHeat = try AirconStatCodec.decode(base64: AirconStatCodec.encode(heatFrost))
        #expect(decodedHeat.mode == .heat)
        #expect(decodedHeat.presetTemp == 10.0)

        // 2. Switching .heat(10.0) -> .cool / .dry / .auto clamps to 18.0 C
        for targetMode in [ACMode.cool, .dry, .auto] {
            var switched = ACState(power: true, mode: .heat, presetTemp: 10.0)
            switched.applyingUserMutation { $0.mode = targetMode }
            #expect(switched.presetTemp == 18.0)
        }

        // 3. Switching .heat(10.0) -> .fan -> .cool normalizes 10.0 -> 24.0 -> 24.0 (zero carryover!)
        var fanCarryover = ACState(power: true, mode: .heat, presetTemp: 10.0)
        fanCarryover.applyingUserMutation { $0.mode = .fan }
        #expect(fanCarryover.presetTemp == 24.0)
        fanCarryover.applyingUserMutation { $0.mode = .cool }
        #expect(fanCarryover.presetTemp == 24.0)

        // 4. Direct encode of non-.heat state with 10.0 C never emits c[4] == 20.
        let directEncoded = AirconStatCodec.encode(ACState(power: true, mode: .cool, presetTemp: 10.0))
        let directDecoded = try AirconStatCodec.decode(base64: directEncoded)
        #expect(directDecoded.mode == .cool)
        #expect(directDecoded.presetTemp == 18.0)

        // 5. Decoding anomalous wire frame with mode == .cool and c[4] == 20 normalizes to 18.0 C without throwing,
        // while mode == .cool and c[4] == 0 still fails closed with .corruptedFrame.
        let baseData = try #require(Data(base64Encoded: AirconStatCodec.encode(ACState(power: true, mode: .cool, presetTemp: 18.0))))
        var bytes = [UInt8](baseData)
        let start = Int(bytes[18]) * 4 + 21
        bytes[start + 4] = 20 // c[4] == 20 (10.0 C) in .cool
        let decodedAnomalous = try AirconStatCodec.decode(base64: Data(bytes).base64EncodedString())
        #expect(decodedAnomalous.presetTemp == 18.0)

        bytes[start + 4] = 0 // 0.0 C must still fail closed (`P-5`)
        #expect(throws: AirconStatCodecError.self) {
            _ = try AirconStatCodec.decode(base64: Data(bytes).base64EncodedString())
        }
    }

    @Test("Cancelled queued UnitClient write throws CancellationError without transmitting or stalling Emergency OFF")
    func p4_2_cancelledQueuedWriteNeverSendsOrDelaysEmergencyOff() async throws {
        // Part 1 (fast transport / minInterval == .zero): cancelled waiter in withOperationLock MUST
        // abort immediately instead of sending `setAirconStat(power=true)` once lock is released.
        let fastTransport = GatedMockTransport()
        let fastClient = UnitClient(
            config: ACUnitConfig(name: "FastGateTest", host: "10.0.0.91", airconId: "cc0000000001"),
            operatorId: "11111111-2222-4333-8444-555555555555",
            deviceId: "mac-p402fast",
            initiallyPaired: true,
            transport: fastTransport,
            minInterval: .zero,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        _ = try await fastClient.getAirconStat()

        fastTransport.armNextPollGate()
        let fastPoll = Task { try await fastClient.getAirconStat() }
        await fastTransport.awaitGateArmed()

        let fastCancelledHeat = Task {
            try await fastClient.applyChange {
                $0.power = true
                $0.mode = .heat
            }
        }
        try await Task.sleep(for: .milliseconds(30))
        fastCancelledHeat.cancel()

        let fastOffTask = Task {
            try await fastClient.applyChange { $0.power = false }
        }
        try await Task.sleep(for: .milliseconds(30))
        fastTransport.releaseGate()

        _ = try await fastPoll.value
        await #expect(throws: CancellationError.self) {
            _ = try await fastCancelledHeat.value
        }
        let fastOffSnap = try await fastOffTask.value
        #expect(fastOffSnap.state.power == false)
        #expect(fastTransport.sentSetPayloads.allSatisfy { $0.power == false })

        // Part 2 (1100 ms minInterval): cancelled task must not stamp `lastRequestEnd` with phantom wait.
        let transport = GatedMockTransport()
        let client = UnitClient(
            config: ACUnitConfig(name: "GateTest", host: "10.0.0.91", airconId: "cc0000000001"),
            operatorId: "11111111-2222-4333-8444-555555555555",
            deviceId: "mac-p402test",
            initiallyPaired: true,
            transport: transport,
            minInterval: .milliseconds(1100),
            logger: DiagnosticLogger(enableFileLogging: false)
        )

        // Prime cache cleanly.
        _ = try await client.getAirconStat()

        // Hold UnitClient lock with a gated poll.
        transport.armNextPollGate()
        let gatedPoll = Task { try await client.getAirconStat() }
        await transport.awaitGateArmed()

        let queuedHeatTask = Task {
            try await client.applyChange {
                $0.power = true
                $0.mode = .heat
            }
        }
        try await Task.sleep(for: .milliseconds(40))
        queuedHeatTask.cancel()

        let emergencyOffStart = ContinuousClock.now
        let emergencyOffTask = Task {
            try await client.applyChange { $0.power = false }
        }
        try await Task.sleep(for: .milliseconds(40))
        transport.releaseGate()

        _ = try await gatedPoll.value
        await #expect(throws: CancellationError.self) {
            _ = try await queuedHeatTask.value
        }

        let offSnap = try await emergencyOffTask.value
        let elapsedAfterGate = ContinuousClock.now - emergencyOffStart
        #expect(offSnap.state.power == false)
        // Cancelled queued write must NEVER transmit setAirconStat(power=true, mode=.heat)
        #expect(transport.sentSetPayloads.allSatisfy { $0.power == false })
        // Only the single 1100 ms gap after gatedPoll ran, not an extra phantom 1100 ms from cancelled task.
        #expect(elapsedAfterGate < .milliseconds(1900))
    }

    @Test("Dual-state sibling does not falsely auto-align, while >120s stale sibling auto-aligns cleanly")
    @MainActor
    func p4_3_dualStateAutoAlignParadoxAndStaleSiblingAlignment() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let u1 = ACUnitConfig(name: "Living", host: "10.0.0.92", airconId: "dd0000000011", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Office", host: "10.0.0.93", airconId: "dd0000000012", outdoorGroupID: "main")
        let d1 = SimulatedACDevice(airconId: u1.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0))
        let d2 = SimulatedACDevice(airconId: u2.airconId, cloudRemotes: [cloudID], state: ACState(power: false, mode: .cool, presetTemp: 24.0))

        let ctx = try makeSafetyContext(units: [u1, u2], devicesByHost: [u1.host: d1, u2.host: d2], nowProvider: { now })
        defer { cleanupSafetyContext(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        await ctx.model.pairUnit(u1.id)
        await ctx.model.pairUnit(u2.id)
        await ctx.model.refreshAll()

        // Construct dual state on u1: confirmed snapshot = .cool (power=true), displayedState = .heat (power=true).
        ctx.model.unitStates[u1.id]?.displayedState?.mode = .heat

        // No mode can satisfy both .cool and .heat simultaneously: presentation & setPower must refuse auto-align.
        let presentation = ctx.model.cardPresentation(for: u2.id)
        #expect(presentation.powerToggleHint != L10n.string("hint.power.turn_on_aligned", language: ctx.model.language))

        ctx.model.setPower(true, for: u2.id)
        try await Task.sleep(for: .milliseconds(100))
        #expect(await d2.state.power == false)
        #expect(ctx.model.unitStates[u2.id]?.noticeBanner != nil)
        let alignedWord = L10n.format("conflict.auto_aligned", u1.name, ACMode.heat.localizedName)
        #expect(ctx.model.unitStates[u2.id]?.noticeBanner != alignedWord)

        // Scenario 2: >120s stale unreachable sibling u1 last seen ON in .heat -> u2 (preset .cool) auto-aligns to .heat.
        ctx.model.unitStates[u1.id]?.snapshot?.state.mode = .heat
        ctx.model.unitStates[u1.id]?.displayedState?.mode = .heat
        ctx.model.unitStates[u1.id]?.isReachable = false
        ctx.model.unitStates[u1.id]?.lastUpdated = now.addingTimeInterval(-300)

        ctx.model.setPower(true, for: u2.id)
        for _ in 0..<25 where (await d2.state.power) == false {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(await d2.state.power == true)
        #expect(await d2.state.mode == .heat)
    }

    @Test("Comfort edits on an already-running unit succeed while cross-cycle switches stay blocked")
    @MainActor
    func p4_4_runningUnitComfortAdjustmentsNotDeadlocked() async throws {
        let u1 = ACUnitConfig(name: "Living", host: "10.0.0.94", airconId: "dd0000000021", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Office", host: "10.0.0.95", airconId: "dd0000000022", outdoorGroupID: "main")
        let d1 = SimulatedACDevice(airconId: u1.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .heat, presetTemp: 22.0))
        let d2 = SimulatedACDevice(airconId: u2.airconId, cloudRemotes: [cloudID], state: ACState(power: false, mode: .cool, presetTemp: 24.0))

        let ctx = try makeSafetyContext(units: [u1, u2], devicesByHost: [u1.host: d1, u2.host: d2])
        defer { cleanupSafetyContext(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        await ctx.model.pairUnit(u1.id)
        await ctx.model.refresh(unitID: u1.id)
        // Leave u2 completely unpolled (snapshot == nil), or simulate opposing IR mode on u2!
        #expect(ctx.model.unitStates[u2.id]?.snapshot == nil)

        // Adjusting comfort setpoint/fan/louver on confirmed-running u1 (.heat) must succeed.
        ctx.model.mutateUnit(u1.id, immediate: true) {
            $0.presetTemp = 23.5
            $0.airFlow = .medium
            $0.windUD = 2
        }
        for _ in 0..<25 where (await d1.state.presetTemp) != 23.5 {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(await d1.state.presetTemp == 23.5)
        #expect(await d1.state.airFlow == .medium)
        #expect(await d1.state.windUD == 2)

        // Attempting cross-cycle mode change (.heat -> .cool) while u2 is unpolled/conflicting must still block!
        ctx.model.selectMode(.cool, for: u1.id)
        try await Task.sleep(for: .milliseconds(80))
        #expect(await d1.state.mode == .heat)
        #expect(ctx.model.unitStates[u1.id]?.noticeBanner != nil)

        // Same-CycleGroup change (.cool -> .dry) on already-running u1 also succeeds cleanly.
        await d1.simulateIRRemotePress(lockDuration: 0) {
            $0.power = true
            $0.mode = .cool
            $0.presetTemp = 23.0
        }
        await ctx.model.refresh(unitID: u1.id)
        await ctx.model.refresh(unitID: u2.id)
        await d2.simulateIRRemotePress(lockDuration: 0) {
            $0.power = true
            $0.mode = .heat
        }
        await ctx.model.refresh(unitID: u2.id)
        ctx.model.selectMode(.dry, for: u1.id)
        for _ in 0..<40 where (await d1.state.mode) != .dry {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(await d1.state.mode == .dry)
    }

    @Test("Switching to .fan clears compressorRunning across 50B echo and aborted Phase-1 OFF records 180s stop time")
    @MainActor
    func p4_5_fanEchoClearsCompressorAndPhase1OffRecords180sHistory() async throws {
        let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)
        let u1 = ACUnitConfig(name: "Living", host: "10.0.0.96", airconId: "dd0000000031", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Office", host: "10.0.0.97", airconId: "dd0000000032", outdoorGroupID: "main")
        let d1 = SimulatedACDevice(airconId: u1.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 22.0, compressorRunning: true))
        let d2 = SimulatedACDevice(airconId: u2.airconId, cloudRemotes: [cloudID], state: ACState(power: false, mode: .cool, presetTemp: 24.0, compressorRunning: false))

        let ctx = try makeSafetyContext(
            units: [u1, u2],
            devicesByHost: [u1.host: d1, u2.host: d2],
            condenserReversalDwell: .milliseconds(300),
            nowProvider: { fixedNow }
        )
        defer { cleanupSafetyContext(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        await ctx.model.pairUnit(u1.id)
        await ctx.model.pairUnit(u2.id)
        await ctx.model.refreshAll()
        #expect(ctx.model.unitStates[u1.id]?.snapshot?.state.compressorRunning == true)

        // Switching running u1 (.cool, comp=true) -> .fan clears compressorRunning across 50B echo and records stop time.
        ctx.model.mutateUnit(u1.id, immediate: true) { $0.mode = .fan }
        for _ in 0..<25 where (await d1.state.mode) != .fan {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(ctx.model.unitStates[u1.id]?.snapshot?.state.compressorRunning == false)
        #expect(ctx.model.lastCompressorStopAtByGroup["main"] == fixedNow)

        // Now restore .cool (comp=true) and start cross-cycle switch -> .heat, preempting mid-dwell after Phase-1 OFF.
        await d1.simulateIRRemotePress(lockDuration: 0) {
            $0.power = true
            $0.mode = .cool
            $0.compressorRunning = true
        }
        await ctx.model.refresh(unitID: u1.id)
        ctx.model.lastCompressorStopAtByGroup.removeValue(forKey: "main")

        let switchTask = Task {
            await ctx.model.switchActiveGroupMode(groupID: "main", to: .heat)
        }
        for _ in 0..<40 where ctx.model.unitStates[u1.id]?.displayedState?.power == true {
            try await Task.sleep(for: .milliseconds(15))
        }
        ctx.model.setPower(false, for: u1.id)
        await switchTask.value
        #expect(ctx.model.lastCompressorStopAtByGroup["main"] == fixedNow)
    }

    @Test("Unit/group edit preempts dwell, post-dwell E* fault blocks Phase 2, modelNr gates & post-sleep retry recovery")
    @MainActor
    func p4_6_to_p4_8_groupPreemptionPostDwellFaultFanEqualityAndRetryMapping() async throws {
        // 1. : .fan equality ignores presetTemp; vacant gated on modelNr == 1; selfClean blocked on modelNrRaw == 64.
        let fanA = ACState(power: true, mode: .fan, presetTemp: 18.0, airFlow: .low)
        let fanB = ACState(power: true, mode: .fan, presetTemp: 24.0, airFlow: .low)
        #expect(fanA.hasSameControlSettings(as: fanB) == true)

        var singleAxis = ACState(power: true, mode: .heat, modelNrRaw: 64, modelNr: 2, hasLeftRightVane: false)
        singleAxis.applyingUserMutation {
            $0.vacant = true
            $0.selfClean = true
        }
        #expect(singleAxis.vacant == false)
        #expect(singleAxis.selfClean == false)

        // 2. : Post-sleep retry result=1 -> .unitNotPaired; result=2 with foreign lock -> .lockedByAnotherRemote.
        let opID = "11111111-2222-4333-8444-555555555555"
        let retryDev1 = SimulatedACDevice(airconId: "ee0000000041", cloudRemotes: [cloudID], localOperators: [opID], state: ACState(power: true, mode: .heat))
        let retryClient1 = UnitClient(
            config: ACUnitConfig(name: "RetryReset", host: "10.0.0.98", airconId: "ee0000000041"),
            operatorId: opID,
            deviceId: "mac-retry1",
            initiallyPaired: true,
            transport: retryDev1,
            minInterval: .zero,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        _ = try await retryClient1.getAirconStat()
        await retryDev1.simulateExternalLANLock(holder: "mac-other", secondsRemaining: 2)
        let task1 = Task { try await retryClient1.applyChange { $0.presetTemp = 23.0 } }
        try await Task.sleep(for: .milliseconds(150))
        await retryDev1.factoryResetLocalAccounts()
        await #expect(throws: UnitClientError.unitNotPaired) {
            _ = try await task1.value
        }

        // 3. : updateUnit changing host/group preempts active transition, and E36 fault appearing mid-dwell blocks Phase 2.
        var u1 = ACUnitConfig(name: "Living", host: "10.0.0.99", airconId: "ee0000000042", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Office", host: "10.0.0.100", airconId: "ee0000000043", outdoorGroupID: "main")
        let d1 = SimulatedACDevice(airconId: u1.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0))
        let d2 = SimulatedACDevice(airconId: u2.airconId, cloudRemotes: [cloudID], state: ACState(power: false, mode: .cool, presetTemp: 23.0))

        let ctx = try makeSafetyContext(
            units: [u1, u2],
            devicesByHost: [u1.host: d1, u2.host: d2],
            condenserReversalDwell: .milliseconds(350)
        )
        defer { cleanupSafetyContext(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        await ctx.model.pairUnit(u1.id)
        await ctx.model.pairUnit(u2.id)
        await ctx.model.refreshAll()

        let preemptSwitch = Task {
            await ctx.model.switchActiveGroupMode(groupID: "main", to: .heat)
        }
        for _ in 0..<40 where ctx.model.unitStates[u1.id]?.displayedState?.power == true {
            try await Task.sleep(for: .milliseconds(15))
        }
        u1.outdoorGroupID = "standalone"
        #expect(ctx.model.updateUnit(u1) == true)
        await preemptSwitch.value
        #expect(await d1.state.power == false)

        // Scenario 4: E36 fault appearing on u2 during condenserReversalDwell blocks Phase-2 power-ON for u2.
        u1.outdoorGroupID = "main"
        #expect(ctx.model.updateUnit(u1) == true)
        await d1.simulateIRRemotePress(lockDuration: 0) { $0.power = true; $0.mode = .cool }
        await d2.simulateIRRemotePress(lockDuration: 0) { $0.power = true; $0.mode = .cool; $0.errorCode = nil }
        await ctx.model.refreshAll()

        let faultSwitch = Task {
            await ctx.model.switchActiveGroupMode(groupID: "main", to: .heat)
        }
        // Wait until Phase 1 turns u1/u2 OFF and enters dwell, then inject E36 fault on u2.
        for _ in 0..<40 where ctx.model.unitStates[u1.id]?.displayedState?.power == true {
            try await Task.sleep(for: .milliseconds(15))
        }
        await d2.simulateIRRemotePress(lockDuration: 0) { $0.power = false; $0.errorCode = "E36" }
        await ctx.model.refresh(unitID: u2.id)
        await faultSwitch.value
        #expect(await d1.state.power == true)
        #expect(await d1.state.mode == .heat)
        #expect(await d2.state.power == false)
    }
}
