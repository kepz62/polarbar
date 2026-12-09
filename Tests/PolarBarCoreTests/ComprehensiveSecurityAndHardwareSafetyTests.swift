// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ComprehensiveSecurityAndHardwareSafetyTests.swift
// Suite 14 (Iteration 2.3.0 — specification):
//
// Strict RED -> GREEN -> REFACTOR TDD verification covering:
//   - Phase S3-1:
//     * : Ephemeral anonymous discovery identity & case-insensitive exclusion
//     * : Zero HTTPS->HTTP adoption downgrade, port/ID preservation, pin
//             mismatch routing to PendingHostChange, and online phishing guard
//     * : Lock-synchronized passive <dnssd.h> Bonjour & pre-start cancel
//     * : Strict RFC 9110/9112 header framing & sanitized <= 256 char errors
//     * : POSIX hardlink/dangling-symlink/0600 hardening & zero slot-burn
//     * : Atomic TLSPinStore, airconId/timezone/DNS-rebinding guards,
//             Undo TLS pin retention, and report UUID/backtick sanitization
// ============================================================================

import Darwin
import Foundation
import Network
import Testing
@testable import PolarBarCore
@testable import PolarBarUI

@Suite("Comprehensive Host-Security & HVAC-Safety Audit Tests")
struct ComprehensiveSecurityAndHardwareSafetyTests {
    private let cloudID = "00000000-1111-2222-3333-444444444444"

    private func makeTempDir(_ prefix: String = "PolarBar230Tests") throws -> URL {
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

    // MARK: - Phase S3-1: ..

    @Test("Discovery uses ephemeral anonymous probe identity and excludes configured hosts case-insensitively")
    @MainActor
    func discoveryUsesEphemeralProbeIdentityAndCaseInsensitiveExclusion() async throws {
        let device = SimulatedACDevice(airconId: "aabbccddeeff")
        let server = LoopbackACServer(device: device)
        let port = try await server.start()
        defer { server.stop() }

        let persistedOp = "11111111-2222-4333-8444-555555555555"
        let persistedDev = "mac-persisted9999"
        let service = NetworkDiscoveryService(logger: DiagnosticLogger(enableFileLogging: false))

        let found = await service.discoverCandidates(
            hosts: ["127.0.0.1"],
            port: Int(port),
            scheme: "http",
            includeBonjour: false,
            excludedReachableHosts: [],
            operatorId: persistedOp,
            deviceId: persistedDev
        )
        #expect(found.count == 1)

        let rawBodies = await device.receivedRawBodies
        #expect(!rawBodies.isEmpty)
        for body in rawBodies {
            #expect(!body.contains(persistedOp))
            #expect(!body.contains(persistedDev))
            #expect(body.contains("mac-disc-"))
        }

        // Case-insensitive exclusion skips mixed-case matching host.
        let excludedFound = await service.discoverCandidates(
            hosts: ["localhost"],
            port: Int(port),
            scheme: "http",
            includeBonjour: false,
            excludedReachableHosts: ["LOCALHOST"],
            operatorId: persistedOp,
            deviceId: persistedDev
        )
        #expect(excludedFound.isEmpty)

        // AppModel.runNetworkDiscovery passes lowercased excluded hosts and never leaks credentials.
        final class CaptureBox: @unchecked Sendable {
            var excluded: Set<String> = []
            var passedOp: String = ""
            var passedDev: String = ""
        }
        let capture = CaptureBox()
        let unit = ACUnitConfig(name: "Living", host: "AC-Unit.LOCAL", airconId: "aabbccddeeff")
        let ctx = try makeContext(
            units: [unit],
            devicesByHost: [:],
            discoveryHandler: { excluded, op, dev in
                capture.excluded = excluded
                capture.passedOp = op
                capture.passedDev = dev
                return []
            }
        )
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        await ctx.model.startNetworkDiscoveryAndWait()
        #expect(capture.excluded.contains("ac-unit.local"))
        #expect(capture.passedOp != ctx.model.operatorId)
        #expect(capture.passedDev != ctx.model.deviceId)
    }

    @Test("Discovery adoption blocks HTTPS->HTTP downgrade, preserves port/pin, and resists online phishing")
    @MainActor
    func discoveryAdoptionHardeningAndOnlinePhishingProtection() async throws {
        let fpA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let fpRogue = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        let unit = ACUnitConfig(name: "Living Room", host: "10.0.0.10", port: 51443, scheme: "https", airconId: "aabbccddeeff")
        let deviceSim = SimulatedACDevice(airconId: unit.airconId, cloudRemotes: [cloudID])

        final class DiscBox: @unchecked Sendable { var next: [DiscoveredDevice] = [] }
        let disc = DiscBox()

        let ctx = try makeContext(
            units: [unit],
            devicesByHost: [unit.host: deviceSim],
            discoveryHandler: { _, _, _ in disc.next }
        )
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        ctx.identityStore.storeFingerprint(fpA, forKey: unit.airconId)

        // 1. applyDiscoveredHost refuses HTTPS -> HTTP downgrade.
        let httpDowngrade = DiscoveredDevice(
            name: "Downgrade",
            host: "10.0.0.20",
            port: 51443,
            scheme: "http",
            airconId: unit.airconId,
            source: .subnetSweep,
            tlsFingerprint: nil
        )
        await ctx.model.applyDiscoveredHost(httpDowngrade, for: unit.id)
        #expect(ctx.model.units[0].host == "10.0.0.10")
        #expect(ctx.model.units[0].scheme == "https")
        #expect(ctx.model.unitStates[unit.id]?.noticeBanner != nil)

        // 2. applyDiscoveredHost refuses port mutation & airconId mismatch.
        let wrongPort = DiscoveredDevice(name: "Port", host: "10.0.0.20", port: 8443, scheme: "https", airconId: unit.airconId, source: .bonjour, tlsFingerprint: fpA)
        await ctx.model.applyDiscoveredHost(wrongPort, for: unit.id)
        #expect(ctx.model.units[0].port == 51443)
        #expect(ctx.model.units[0].host == "10.0.0.10")

        let wrongID = DiscoveredDevice(name: "WrongID", host: "10.0.0.20", port: 51443, scheme: "https", airconId: "112233445566", source: .bonjour, tlsFingerprint: fpA)
        await ctx.model.applyDiscoveredHost(wrongID, for: unit.id)
        #expect(ctx.model.units[0].host == "10.0.0.10")

        // 3. applyDiscoveredHost routes mismatched TLS pin to PendingHostChange instead of overwriting IdentityStore!
        let mismatchCandidate = DiscoveredDevice(
            name: "ChangedCert",
            host: "10.0.0.25",
            port: 51443,
            scheme: "https",
            airconId: unit.airconId,
            source: .subnetSweep,
            tlsFingerprint: fpRogue
        )
        await ctx.model.applyDiscoveredHost(mismatchCandidate, for: unit.id)
        #expect(ctx.model.units[0].host == "10.0.0.10")
        #expect(ctx.identityStore.expectedFingerprint(forKey: unit.airconId) == fpA)
        let pendingFromApply = try #require(ctx.model.pendingHostChanges[unit.id])
        #expect(pendingFromApply.tlsFingerprintMismatch == true)
        #expect(pendingFromApply.expectedFingerprintPrefix == String(fpA.prefix(12)))
        #expect(pendingFromApply.actualFingerprintPrefix == String(fpRogue.prefix(12)))
        ctx.model.dismissPendingHostChange(for: unit.id)

        // 4. Online phishing suppression: while unit is reachable, unverified candidate must NOT queue PendingHostChange.
        await ctx.model.refreshAll()
        #expect(ctx.model.unitStates[unit.id]?.isReachable == true)
        disc.next = [mismatchCandidate]
        await ctx.model.startNetworkDiscoveryAndWait()
        #expect(ctx.model.pendingHostChanges[unit.id] == nil)

        // 5. Same-scan authenticated pin match beats rogue candidates regardless of IP sort order.
        let genuineHealed = DiscoveredDevice(
            name: "Genuine",
            host: "10.0.0.50",
            port: 51443,
            scheme: "https",
            airconId: unit.airconId,
            source: .subnetSweep,
            tlsFingerprint: fpA
        )
        let rogueLow = DiscoveredDevice(name: "RogueLow", host: "10.0.0.2", port: 51443, scheme: "https", airconId: unit.airconId, source: .bonjour, tlsFingerprint: fpRogue)
        let rogueHigh = DiscoveredDevice(name: "RogueHigh", host: "10.0.0.250", port: 51443, scheme: "https", airconId: unit.airconId, source: .subnetSweep, tlsFingerprint: fpRogue)
        disc.next = [rogueLow, genuineHealed, rogueHigh]
        await ctx.model.startNetworkDiscoveryAndWait()
        #expect(ctx.model.units[0].host == "10.0.0.50")
        #expect(ctx.model.pendingHostChanges[unit.id] == nil)
    }

    @Test("Immediate cancellation of discovery and transport tasks completes promptly across 50 iterations")
    func rapidCancellationCompletesPromptlyWithoutHanging() async throws {
        let transport = UnitHTTPTransport(
            connectTimeoutSeconds: 4.0,
            readTimeoutSeconds: 4.0,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        let discovery = NetworkDiscoveryService(logger: DiagnosticLogger(enableFileLogging: false))

        let start = ContinuousClock.now
        for _ in 0..<50 {
            let t1 = Task {
                _ = await discovery.discoverCandidates(
                    hosts: ["10.255.255.1"],
                    port: 51443,
                    scheme: "http",
                    includeBonjour: true,
                    excludedReachableHosts: []
                )
            }
            let t2 = Task {
                _ = try? await transport.send(
                    host: "10.255.255.1",
                    port: 51443,
                    scheme: "http",
                    command: "getDeviceInfo",
                    body: Data("{}".utf8)
                )
            }
            t1.cancel()
            t2.cancel()
            await t1.value
            await t2.value
        }
        let elapsed = ContinuousClock.now - start
        #expect(elapsed < .seconds(8), "Cancellation hung too long: \(elapsed)")
    }

    @Test("UnitHTTPTransport enforces strict RFC 9110/9112 header framing and caps/sanitizes HTTP error bodies <= 256 chars")
    func strictHTTPHeaderFramingAndSanitizedErrorBodies() async throws {
        let badResponses = [
            "HTTP/1.1 200 OK\r\nX-A: 1\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nX-A: 1\rX-B: 2\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\n Content-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\n: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nX-Ctrl: bad\u{0007}val\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/2.0 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200OK\r\nContent-Length: 2\r\n\r\n{}"
        ]
        for raw in badResponses {
            #expect(throws: UnitHTTPTransportError.malformedResponse) {
                _ = try UnitHTTPTransport.parseHTTPResponse(Data(raw.utf8))
            }
        }

        // Loopback HTTP 500 server returning oversized body with newlines, ANSI escape, and UUID.
        let secretUUID = "11111111-2222-4333-8444-555555555555"
        let rawErrBody = "ERR \(secretUUID)\r\nFAKE LINE\u{001B}[31m " + String(repeating: "X", count: 600)
        let queue = DispatchQueue(label: "io.github.kepz62.polarbar.h3-4-test")
        let listener = try NWListener(using: .tcp, on: .any)
        listener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { _, _, _, _ in
                let header = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: \(rawErrBody.utf8.count)\r\nConnection: close\r\n\r\n"
                var payload = Data(header.utf8)
                payload.append(Data(rawErrBody.utf8))
                conn.send(content: payload, completion: .contentProcessed { _ in conn.cancel() })
            }
        }
        let port: UInt16 = try await withCheckedThrowingContinuation { cont in
            listener.stateUpdateHandler = { state in
                if case .ready = state, let p = listener.port?.rawValue {
                    cont.resume(returning: p)
                } else if case .failed(let err) = state {
                    cont.resume(throwing: err)
                }
            }
            listener.start(queue: queue)
        }
        defer { listener.cancel() }

        let transport = UnitHTTPTransport(
            connectTimeoutSeconds: 2.0,
            readTimeoutSeconds: 2.0,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        do {
            _ = try await transport.send(
                host: "127.0.0.1",
                port: Int(port),
                scheme: "http",
                command: "getDeviceInfo",
                body: Data("{}".utf8)
            )
            Issue.record("Expected UnitHTTPTransportError.httpError")
        } catch let UnitHTTPTransportError.httpError(statusCode, body) {
            #expect(statusCode == 500)
            #expect(body.count <= 256)
            #expect(!body.contains(secretUUID))
            #expect(!body.contains("\r"))
            #expect(!body.contains("\n"))
            #expect(!body.contains("\u{001B}"))
        }
    }

    @Test("IdentityStore quarantines dangling symlinks without slot burn; POSIXSafeFileIO rejects hardlinks and auto-hardens 0600")
    func danglingSymlinkQuarantineHardlinkRejectionAndAuto0600() throws {
        let dir = try makeTempDir("PolarBarFileSafetyTests")
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. Dangling symlink at identity.json must be quarantined and replaced with stable 0600 identity.
        let idURL = dir.appendingPathComponent("identity.json")
        let missingTarget = dir.appendingPathComponent("does-not-exist.json")
        try FileManager.default.createSymbolicLink(at: idURL, withDestinationURL: missingTarget)
        #expect(POSIXSafeFileIO.lexists(at: idURL) == true)

        let store1 = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let id1 = store1.loadOrCreate()
        #expect(store1.recoveryNotice != nil)

        // Verify symlink was quarantined and real 0600 file now holds identical operatorId on reload.
        let dirContents = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(dirContents.contains { $0.hasPrefix("identity.corrupt-") && $0.hasSuffix(".json") })
        let idPerms = (try FileManager.default.attributesOfItem(atPath: idURL.path)[.posixPermissions] as? NSNumber)?.intValue
        #expect((idPerms ?? 0) & 0o777 == 0o600)

        let store2 = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let id2 = store2.loadOrCreate()
        #expect(id2.operatorId == id1.operatorId)

        // 2. Hardlinked file (st_nlink == 2) must be rejected by POSIXSafeFileIO.
        let original = dir.appendingPathComponent("original.json")
        let hardlink = dir.appendingPathComponent("hardlink.json")
        try Data("{\"units\":[]}".utf8).write(to: original)
        #expect(Darwin.link(original.path, hardlink.path) == 0)
        #expect(throws: (any Error).self) {
            try POSIXSafeFileIO.validateRegularNonSymlinkFile(at: hardlink, allowMissing: false)
        }
        #expect(throws: (any Error).self) {
            _ = try POSIXSafeFileIO.readRegularFileData(at: hardlink)
        }

        // 3. Auto-harden 0644 app-owned config.json -> 0600 on load, while leaving external import source 0644 untouched.
        let appConfigURL = dir.appendingPathComponent("config.json")
        try Data("{\"units\":[]}\n".utf8).write(to: appConfigURL)
        #expect(Darwin.chmod(appConfigURL.path, 0o644) == 0)
        let cfgStore = AppConfigStore(fileURL: appConfigURL, seedFileURLs: [])
        _ = try cfgStore.load()
        let hardenedPerms = (try FileManager.default.attributesOfItem(atPath: appConfigURL.path)[.posixPermissions] as? NSNumber)?.intValue
        #expect((hardenedPerms ?? 0) & 0o777 == 0o600)

        let externalImportURL = dir.appendingPathComponent("external.json")
        try Data("{\"units\":[{\"name\":\"Imported\",\"host\":\"192.0.2.55\"}]}\n".utf8).write(to: externalImportURL)
        #expect(Darwin.chmod(externalImportURL.path, 0o644) == 0)
        let imported = try cfgStore.importConfig(from: externalImportURL)
        #expect(imported.units.count == 1)
        let externalPermsAfter = (try FileManager.default.attributesOfItem(atPath: externalImportURL.path)[.posixPermissions] as? NSNumber)?.intValue
        #expect((externalPermsAfter ?? 0) & 0o777 == 0o644)
    }

    @Test("Host/airconId/timezone/DNS-rebinding guards, atomic TLSPinStore, undo TLS pin retention & report redaction")
    @MainActor
    func validatorsAtomicPinsUndoRetentionAndReportRedaction() async throws {
        // EndpointSecurityValidator rejections & acceptances (§6.1 #1)
        for blocked in ["::ffff:127.0.0.1", "169.254.169.254", "224.0.0.1", "255.255.255.255", "0.0.0.0", "::", "fe80::1", "ff02::1"] {
            #expect(throws: UnitHTTPTransportError.self) {
                _ = try EndpointSecurityValidator.validateHost(blocked)
            }
        }
        for allowed in ["127.0.0.1", "::1", "192.0.2.10", "10.0.0.5", "ac-unit.local"] {
            _ = try EndpointSecurityValidator.validateHost(allowed)
        }

        #expect(EndpointSecurityValidator.isIPAddressLiteral("10.0.0.5") == true)
        #expect(EndpointSecurityValidator.isIPAddressLiteral("::1") == true)
        #expect(EndpointSecurityValidator.isIPAddressLiteral("ac-unit.local") == false)
        #expect(EndpointSecurityValidator.isRestrictedDNSRebindingAddress("127.0.0.1") == true)
        #expect(EndpointSecurityValidator.isRestrictedDNSRebindingAddress("::1") == true)
        #expect(EndpointSecurityValidator.isRestrictedDNSRebindingAddress("169.254.169.254") == true)
        #expect(EndpointSecurityValidator.isRestrictedDNSRebindingAddress("::ffff:127.0.0.1") == true)
        #expect(EndpointSecurityValidator.isRestrictedDNSRebindingAddress("10.0.0.10") == false)

        // airconId & timezone validation
        #expect(try EndpointSecurityValidator.validateAirconId("aabbccddeeff") == "aabbccddeeff")
        #expect(throws: UnitHTTPTransportError.self) { _ = try EndpointSecurityValidator.validateAirconId("") }
        #expect(throws: UnitHTTPTransportError.self) { _ = try EndpointSecurityValidator.validateAirconId("10.0.0.1:51443") }
        #expect(throws: UnitHTTPTransportError.self) { _ = try EndpointSecurityValidator.validateAirconId("bad/id") }

        #expect(try EndpointSecurityValidator.validateTimezone("America/New_York") == "America/New_York")
        #expect(throws: UnitHTTPTransportError.self) { _ = try EndpointSecurityValidator.validateTimezone("America/New_York\r\n") }
        #expect(throws: UnitHTTPTransportError.self) { _ = try EndpointSecurityValidator.validateTimezone("America/New_York;evil") }

        // Atomic TLSPinStore evaluation
        let memPin = InMemoryTLSPinStore()
        #expect(memPin.evaluateAndRecordPin("aaaa", forKey: "aabbccddeeff", recordOnFirstUse: true) == .acceptFirstUse)
        #expect(memPin.evaluateAndRecordPin("aaaa", forKey: "aabbccddeeff", recordOnFirstUse: true) == .acceptMatch)
        #expect(memPin.evaluateAndRecordPin("bbbb", forKey: "aabbccddeeff", recordOnFirstUse: true) == .rejectMismatch(expectedPrefix: "aaaa", actualPrefix: "bbbb"))

        // Undo removed unit retains pinned TLS fingerprint + diagnostics report redacts updatedBy UUID
        let fp = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
        let foreignUUID = "99999999-aaaa-4bbb-8ccc-dddddddddddd"
        let unit = ACUnitConfig(name: "Living`Test", host: "10.0.0.10", airconId: "aabbccddeeff")
        let sim = SimulatedACDevice(
            airconId: unit.airconId,
            cloudRemotes: [foreignUUID],
            updatedBy: foreignUUID,
            expires: Int(Date().timeIntervalSince1970) + 30
        )
        let ctx = try makeContext(units: [unit], devicesByHost: [unit.host: sim])
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        ctx.identityStore.storeFingerprint(fp, forKey: unit.airconId)
        await ctx.model.refreshAll()
        let report = ctx.model.buildDiagnosticsReport()
        #expect(!report.contains(foreignUUID))
        #expect(report.contains("9999…[REDACTED]"))
        #expect(!report.contains("Living`Test"))

        ctx.model.removeUnit(unit.id, recordUndo: true)
        #expect(ctx.identityStore.expectedFingerprint(forKey: unit.airconId) == nil)
        ctx.model.undoLastRemovedUnit()
        #expect(ctx.model.units.count == 1)
        #expect(ctx.identityStore.expectedFingerprint(forKey: unit.airconId) == fp)
    }

    // MARK: - Phase S3-2: ..

    @Test("Own 60s write lease does not self-block group switches or quick scenes, and post-retry timestamp prevents skew")
    @MainActor
    func ownLeaseDoesNotSelfBlockGroupSwitchesAndHandlesRetrySkew() async throws {
        final class ClockBox: @unchecked Sendable { var now = Date(timeIntervalSince1970: 1_800_000_000) }
        let clock = ClockBox()

        let u1 = ACUnitConfig(name: "Living", host: "10.0.0.41", airconId: "dd0000000001", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Office", host: "10.0.0.42", airconId: "dd0000000002", outdoorGroupID: "main")
        let d1 = SimulatedACDevice(airconId: u1.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0), nowProvider: { clock.now })
        let d2 = SimulatedACDevice(airconId: u2.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0), nowProvider: { clock.now })

        let ctx = try makeContext(units: [u1, u2], devicesByHost: [u1.host: d1, u2.host: d2], nowProvider: { clock.now })
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        await ctx.model.refreshAll()
        await ctx.model.pairUnit(u1.id)
        await ctx.model.pairUnit(u2.id)

        // Write to u1: stamps ownLockUntil = now + 60, lockedForSeconds = 0, expires = now + 60.
        ctx.model.mutateUnit(u1.id, immediate: true) { $0.presetTemp = 22.0 }
        try await Task.sleep(for: .milliseconds(80))
        #expect(ctx.model.unitStates[u1.id]?.snapshot?.lockedForSeconds == 0)
        #expect((ctx.model.unitStates[u1.id]?.snapshot?.expires ?? 0) > Int(clock.now.timeIntervalSince1970))

        // Immediate switchActiveGroupMode and applyQuickScene must NOT self-block on own lease!
        await ctx.model.switchActiveGroupMode(groupID: "main", to: .heat)
        #expect(await d1.state.mode == .heat)
        #expect(await d2.state.mode == .heat)

        await ctx.model.applyQuickScene(mode: .cool)
        #expect(await d1.state.mode == .cool)
        #expect(await d2.state.mode == .cool)

        // Post-send ownLockUntil calculation survives 8s connect-retry clock advance without false self-lock.
        final class DelayedMissingExpiresTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            let inner: SimulatedACDevice
            let clock: ClockBox
            var failFirst = true
            init(inner: SimulatedACDevice, clock: ClockBox) { self.inner = inner; self.clock = clock }
            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                if command == "setAirconStat" && failFirst {
                    failFirst = false
                    clock.now = clock.now.addingTimeInterval(8)
                    let (data, used) = try await inner.send(host: host, port: port, scheme: scheme, command: command, body: body)
                    // Strip expires from response to exercise fallback timestamp calculation.
                    if var obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                       var contents = obj["contents"] as? [String: Any] {
                        contents.removeValue(forKey: "expires")
                        obj["contents"] = contents
                        let stripped = try JSONSerialization.data(withJSONObject: obj, options: [.withoutEscapingSlashes])
                        return (stripped, used)
                    }
                    return (data, used)
                }
                return try await inner.send(host: host, port: port, scheme: scheme, command: command, body: body)
            }
        }
        let opID = "11111111-2222-4333-8444-555555555555"
        let d3 = SimulatedACDevice(airconId: "dd0000000003", cloudRemotes: [cloudID], localOperators: [opID], state: ACState(power: true, mode: .cool, presetTemp: 23.0), nowProvider: { clock.now })
        let delayedTransport = DelayedMissingExpiresTransport(inner: d3, clock: clock)
        let client = UnitClient(
            config: ACUnitConfig(name: "Retry", host: "10.0.0.43", airconId: "dd0000000003"),
            operatorId: opID,
            deviceId: "mac-test1234",
            initiallyPaired: true,
            transport: delayedTransport,
            minInterval: .zero,
            nowProvider: { clock.now },
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        _ = try await client.applyChange { $0.presetTemp = 21.5 }
        let snap = try await client.getAirconStat()
        #expect(snap.lockedForSeconds == 0)
    }

    @Test("Dual confirmed+optimistic Multi-Split interlocks, pre-send drain re-check & post-sleep UnitClient re-verification")
    @MainActor
    func dualStateInterlocksPreSendDrainCheckAndPostSleepReverify() async throws {
        final class GateTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            let inner: SimulatedACDevice
            private let lock = NSLock()
            private var holdSetAirconStat = false
            private var waiters: [CheckedContinuation<Void, Never>] = []
            init(inner: SimulatedACDevice) { self.inner = inner }
            func setHold(_ hold: Bool) {
                let toResume: [CheckedContinuation<Void, Never>] = lock.withLock {
                    holdSetAirconStat = hold
                    if !hold {
                        let list = waiters
                        waiters.removeAll()
                        return list
                    }
                    return []
                }
                for w in toResume { w.resume() }
            }
            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                if command == "setAirconStat" {
                    let shouldWait = lock.withLock { holdSetAirconStat }
                    if shouldWait {
                        await withCheckedContinuation { cont in
                            lock.withLock { waiters.append(cont) }
                        }
                    }
                }
                return try await inner.send(host: host, port: port, scheme: scheme, command: command, body: body)
            }
        }

        let u1 = ACUnitConfig(name: "Living", host: "10.0.0.51", airconId: "ee0000000001", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Office", host: "10.0.0.52", airconId: "ee0000000002", outdoorGroupID: "main")
        let d1 = SimulatedACDevice(airconId: u1.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0))
        let d2 = SimulatedACDevice(airconId: u2.airconId, cloudRemotes: [cloudID], state: ACState(power: false, mode: .heat, presetTemp: 22.0))
        let gate1 = GateTransport(inner: d1)

        let dir = try makeTempDir("PolarBarSlotSafety")
        defer { try? FileManager.default.removeItem(at: dir) }
        let configStore = AppConfigStore(fileURL: dir.appendingPathComponent("config.json"), seedFileURLs: [])
        try configStore.save(AppConfig(units: [u1, u2]))
        let idStore = IdentityStore(fileURL: dir.appendingPathComponent("identity.json"), legacyDefaults: nil)
        let model = AppModel(
            configStore: configStore,
            identityStore: idStore,
            transportFactory: { cfg in cfg.host == u1.host ? (gate1 as UnitHTTPTransportProtocol) : d2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(120),
            autoStartPolling: false,
            condenserReversalDwell: .zero,
            enforceRiskDisclaimer: false
        )

        await model.refreshAll()
        await model.pairUnit(u1.id)
        await model.pairUnit(u2.id)

        // 1. Hold u1's OFF write in flight so displayedState.power == false while snapshot.state.power == true (.cool).
        gate1.setHold(true)
        model.setPower(false, for: u1.id)
        #expect(model.unitStates[u1.id]?.displayedState?.power == false)
        #expect(model.unitStates[u1.id]?.snapshot?.state.power == true)

        // Sibling u2 MUST still see .cool conflict until u1 actually confirms OFF on the wire!
        #expect(model.modeConflictReason(for: u2.id, candidate: .heat) != nil)
        model.selectMode(.heat, for: u2.id)
        #expect(model.unitStates[u2.id]?.displayedState?.power == false)

        // Release gate -> u1 confirms OFF -> conflict clears.
        gate1.setHold(false)
        try await Task.sleep(for: .milliseconds(100))
        #expect(model.unitStates[u1.id]?.snapshot?.state.power == false)
        #expect(model.modeConflictReason(for: u2.id, candidate: .heat) == nil)

        // 2. Concurrent IR override during debounce window aborts drainReadyMutations before sending setAirconStat.
        let u1WritesBefore = await d1.receivedCommands.filter { $0 == "setAirconStat" }.count
        model.mutateUnit(u1.id, immediate: false) { state in
            state.power = true
            state.mode = .cool
        }
        await d2.simulateIRRemotePress {
            $0.power = true
            $0.mode = .heat
        }
        await model.refresh(unitID: u2.id)
        for _ in 0..<25 {
            if model.unitStates[u1.id]?.noticeBanner != nil { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let u1WritesAfter = await d1.receivedCommands.filter { $0 == "setAirconStat" }.count
        #expect(u1WritesAfter == u1WritesBefore)
        #expect(model.unitStates[u1.id]?.displayedState?.power == false)
        #expect(model.unitStates[u1.id]?.noticeBanner != nil)

        // 3. UnitClient lock-sleep re-verification aborts if IR remote overrides during sleep.
        let opID = "11111111-2222-4333-8444-555555555555"
        let d3 = SimulatedACDevice(
            airconId: "ee0000000003",
            cloudRemotes: [cloudID],
            localOperators: [opID],
            state: ACState(power: true, mode: .heat, presetTemp: 22.0)
        )
        let client3 = UnitClient(
            config: ACUnitConfig(name: "SleepVerify", host: "10.0.0.53", airconId: "ee0000000003"),
            operatorId: opID,
            deviceId: "mac-sleepcheck",
            initiallyPaired: true,
            transport: d3,
            minInterval: .zero,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        _ = try await client3.getAirconStat()
        await d3.simulateExternalLANLock(holder: "mac-other", secondsRemaining: 1)

        let writeTask = Task {
            try await client3.applyChange { $0.presetTemp = 26.0 }
        }
        try await Task.sleep(for: .milliseconds(300))
        await d3.simulateIRRemotePress { $0.power = false }

        await #expect(throws: UnitClientError.externalOverrideDetected) {
            _ = try await writeTask.value
        }
        #expect(await d3.state.power == false)
    }

    @Test("Emergency OFF and turnAllOff preempt mid-dwell group transitions and prevent Phase-2 power-on")
    @MainActor
    func emergencyOffPreemptsGroupTransitionMidDwell() async throws {
        let u1 = ACUnitConfig(name: "Living", host: "10.0.0.61", airconId: "ff0000000001", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Office", host: "10.0.0.62", airconId: "ff0000000002", outdoorGroupID: "main")
        let d1 = SimulatedACDevice(airconId: u1.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0))
        let d2 = SimulatedACDevice(airconId: u2.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0))

        let ctx = try makeContext(
            units: [u1, u2],
            devicesByHost: [u1.host: d1, u2.host: d2],
            condenserReversalDwell: .milliseconds(350)
        )
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        await ctx.model.refreshAll()
        await ctx.model.pairUnit(u1.id)
        await ctx.model.pairUnit(u2.id)

        let transitionTask = Task {
            await ctx.model.switchActiveGroupMode(groupID: "main", to: .heat)
        }
        try await Task.sleep(for: .milliseconds(60))
        #expect(ctx.model.activeGroupTransitions.contains("main"))

        // Emergency OFF preempts dwell immediately and prevents Phase 2 from powering units back ON.
        ctx.model.setPower(false, for: u1.id)
        #expect(!ctx.model.activeGroupTransitions.contains("main"))
        await transitionTask.value
        try await Task.sleep(for: .milliseconds(450))
        #expect(await d1.state.power == false)
        #expect(await d2.state.power == false)

        // Verify turnAllOff also preempts active group transition cleanly.
        await ctx.model.applyQuickScene(mode: .cool)
        #expect(await d1.state.power == true)
        #expect(await d2.state.power == true)

        let transitionTask2 = Task {
            await ctx.model.switchActiveGroupMode(groupID: "main", to: .heat)
        }
        try await Task.sleep(for: .milliseconds(60))
        ctx.model.turnAllOff()
        await transitionTask2.value
        try await Task.sleep(for: .milliseconds(450))
        #expect(await d1.state.power == false)
        #expect(await d2.state.power == false)
    }

    @Test("AirconStatCodec handles .fan out-of-range temp, 10 C Frost Protection, modelNrRaw == 64, and selfClean gating")
    func codecHandlesRealHardwareExceptionsWithoutBrickingControl() throws {
        // 1. .fan mode with c[4] == 0 and c[4] == 255 decodes to 24.0 C.
        let fanBase = AirconStatCodec.encode(ACState(power: true, mode: .fan, presetTemp: 24.0))
        var fanBytes = [UInt8](try #require(Data(base64Encoded: fanBase)))
        let fanStart = Int(fanBytes[18]) * 4 + 21
        fanBytes[fanStart + 4] = 0
        #expect(try AirconStatCodec.decode(base64: Data(fanBytes).base64EncodedString()).presetTemp == 24.0)
        fanBytes[fanStart + 4] = 255
        #expect(try AirconStatCodec.decode(base64: Data(fanBytes).base64EncodedString()).presetTemp == 24.0)

        // 2. 10.0 C (c[4] == 20) Frost Protection decodes and preserves across non-temp mutations & round-trip.
        let heatBase = AirconStatCodec.encode(ACState(power: true, mode: .heat, presetTemp: 22.0))
        var frostBytes = [UInt8](try #require(Data(base64Encoded: heatBase)))
        let heatStart = Int(frostBytes[18]) * 4 + 21
        frostBytes[heatStart + 4] = 20
        var frostState = try AirconStatCodec.decode(base64: Data(frostBytes).base64EncodedString())
        #expect(frostState.presetTemp == 10.0)
        frostState.applyingUserMutation { $0.airFlow = .quiet }
        #expect(frostState.presetTemp == 10.0)
        let roundTrippedFrost = try AirconStatCodec.decode(base64: AirconStatCodec.encode(frostState))
        #expect(roundTrippedFrost.presetTemp == 10.0)

        // 3. modelNrRaw == 64 (!hasLeftRightVane) decodes unused c[11] = 0x1F cleanly as windLR == 0.
        let singleAxisBase = AirconStatCodec.encode(ACState(power: true, mode: .cool, presetTemp: 24.0, modelNrRaw: 64, modelNr: -1, hasLeftRightVane: false))
        var singleAxisBytes = [UInt8](try #require(Data(base64Encoded: singleAxisBase)))
        let singleStart = Int(singleAxisBytes[18]) * 4 + 21
        singleAxisBytes[singleStart + 12] &= ~0x03
        singleAxisBytes[singleStart + 11] = 0x1F
        let decodedSingle = try AirconStatCodec.decode(base64: Data(singleAxisBytes).base64EncodedString())
        #expect(decodedSingle.hasLeftRightVane == false)
        #expect(decodedSingle.windLR == 0)

        // 4. .heat with c[4] == 0 / 255 STILL throws .corruptedFrame (preserving ).
        var badHeat = frostBytes
        badHeat[heatStart + 4] = 0
        #expect(throws: AirconStatCodecError.self) {
            _ = try AirconStatCodec.decode(base64: Data(badHeat).base64EncodedString())
        }

        // 5. applyingUserMutation enforces ACUnitCapabilities: modelNr == 0 disables horizontal louvers & selfClean;
        //    unknown dual-axis modelNr == 3 disables selfClean while clamping dual-axis louvers to 4 / 7.
        var entryLevel = ACState(power: true, mode: .cool, presetTemp: 24.0, modelNrRaw: 0, modelNr: 0)
        entryLevel.applyingUserMutation {
            $0.selfClean = true
            $0.windUD = 99
            $0.windLR = 99
        }
        #expect(entryLevel.selfClean == false)
        #expect(entryLevel.windUD == 4)
        #expect(entryLevel.windLR == 0)

        var unknownDualAxis = ACState(power: true, mode: .cool, presetTemp: 24.0, modelNrRaw: 3, modelNr: 3, hasLeftRightVane: true)
        unknownDualAxis.applyingUserMutation {
            $0.selfClean = true
            $0.windUD = 99
            $0.windLR = 99
        }
        #expect(unknownDualAxis.selfClean == false)
        #expect(unknownDualAxis.windUD == 4)
        #expect(unknownDualAxis.windLR == 7)
    }

    @Test("Adjusting presetTemp preserves compressorRunning across 50-byte echoes without triggering false 180s timer")
    @MainActor
    func setpointEditPreservesCompressorRunningAcross50ByteEcho() async throws {
        // Transport that echoes a 50-byte frame (matching real hardware echo lacking live MCU telemetry).
        final class Echo50BTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            let inner: SimulatedACDevice
            init(inner: SimulatedACDevice) { self.inner = inner }
            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                let (data, used) = try await inner.send(host: host, port: port, scheme: scheme, command: command, body: body)
                if command == "setAirconStat",
                   let reqObj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                   let reqContents = reqObj["contents"] as? [String: Any],
                   let sentB64 = reqContents["airconStat"] as? String,
                   var respObj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   var respContents = respObj["contents"] as? [String: Any] {
                    respContents["airconStat"] = sentB64 // 50-byte echo!
                    respObj["contents"] = respContents
                    let patched = try JSONSerialization.data(withJSONObject: respObj, options: [.withoutEscapingSlashes])
                    return (patched, used)
                }
                return (data, used)
            }
        }

        let unit = ACUnitConfig(name: "Living", host: "10.0.0.71", airconId: "aa1122334455", outdoorGroupID: "main")
        let sim = SimulatedACDevice(
            airconId: unit.airconId,
            cloudRemotes: [cloudID],
            state: ACState(power: true, mode: .heat, presetTemp: 22.0, compressorRunning: true)
        )
        let echo50 = Echo50BTransport(inner: sim)

        let ctx = try makeContext(units: [unit], devicesByHost: [unit.host: echo50])
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        await ctx.model.refreshAll()
        await ctx.model.pairUnit(unit.id)
        #expect(ctx.model.unitStates[unit.id]?.snapshot?.state.compressorRunning == true)

        ctx.model.mutateUnit(unit.id, immediate: true) { $0.presetTemp = 23.0 }
        try await Task.sleep(for: .milliseconds(100))

        #expect(ctx.model.unitStates[unit.id]?.snapshot?.state.compressorRunning == true)
        #expect(await sim.state.compressorRunning == true)
        #expect(ctx.model.lastCompressorStopAtByGroup.isEmpty)

        // Powering OFF forces compressorRunning = false.
        ctx.model.setPower(false, for: unit.id)
        try await Task.sleep(for: .milliseconds(100))
        #expect(ctx.model.unitStates[unit.id]?.snapshot?.state.compressorRunning == false)
    }

    @Test("Post-await client fence, custom standalone: prefix safety, E* fault interlock & live compressor countdown")
    @MainActor
    func postAwaitClientFenceCustomGroupPrefixAndHardwareFaultGuard() async throws {
        // 1. Slow refresh finishing after updateUnit(host) or removeUnit cannot resurrect or overwrite state.
        final class SlowGateTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            let inner: SimulatedACDevice
            private let lock = NSLock()
            private var hold = false
            private var waiters: [CheckedContinuation<Void, Never>] = []
            init(inner: SimulatedACDevice) { self.inner = inner }
            func setHold(_ h: Bool) {
                let toResume: [CheckedContinuation<Void, Never>] = lock.withLock {
                    hold = h
                    if !h { let w = waiters; waiters.removeAll(); return w }
                    return []
                }
                for w in toResume { w.resume() }
            }
            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                if lock.withLock({ hold }) {
                    await withCheckedContinuation { cont in lock.withLock { waiters.append(cont) } }
                }
                return try await inner.send(host: host, port: port, scheme: scheme, command: command, body: body)
            }
        }

        let u1 = ACUnitConfig(name: "Unit1", host: "10.0.0.81", airconId: "110000000001", outdoorGroupID: "standalone:floor2")
        let u2 = ACUnitConfig(name: "Unit2", host: "10.0.0.82", airconId: "110000000002", outdoorGroupID: "standalone:floor2")
        let d1 = SimulatedACDevice(airconId: u1.airconId, cloudRemotes: [cloudID], state: ACState(power: false, mode: .heat, presetTemp: 22.0))
        let d2 = SimulatedACDevice(airconId: u2.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0))
        let slow1 = SlowGateTransport(inner: d1)
        let slow2 = SlowGateTransport(inner: d2)

        let ctx = try makeContext(units: [u1, u2], devicesByHost: [u1.host: slow1, u2.host: slow2])
        defer { cleanup(tempDir: ctx.tempDir, suiteName: ctx.suiteName) }

        slow1.setHold(true)
        slow2.setHold(true)
        let slowRefresh1 = Task { await ctx.model.refresh(unitID: u1.id) }
        let slowRefresh2 = Task { await ctx.model.refresh(unitID: u2.id) }
        try await Task.sleep(for: .milliseconds(30))

        // Mutate u1 host & remove u2 while both refreshes are in flight.
        var editedU1 = u1
        editedU1.host = "10.0.0.89"
        #expect(ctx.model.updateUnit(editedU1) == true)
        ctx.model.removeUnit(u2.id, recordUndo: false)

        slow1.setHold(false)
        slow2.setHold(false)
        await slowRefresh1.value
        await slowRefresh2.value

        #expect(ctx.model.units.count == 1)
        #expect(ctx.model.units[0].host == "10.0.0.89")
        #expect(ctx.model.units[0].airconId.isEmpty)
        #expect(ctx.model.unitStates[u2.id] == nil)

        // 2. Custom group "standalone:floor2" enforces Multi-Split interlocks (not bypassed by hasPrefix("standalone:")).
        let u3 = ACUnitConfig(name: "Floor2A", host: "10.0.0.83", airconId: "110000000003", outdoorGroupID: "standalone:floor2")
        let u4 = ACUnitConfig(name: "Floor2B", host: "10.0.0.84", airconId: "110000000004", outdoorGroupID: "standalone:floor2")
        let d3 = SimulatedACDevice(airconId: u3.airconId, cloudRemotes: [cloudID], state: ACState(power: false, mode: .heat, presetTemp: 22.0))
        let d4 = SimulatedACDevice(airconId: u4.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0))
        let ctxGroup = try makeContext(units: [u3, u4], devicesByHost: [u3.host: d3, u4.host: d4])
        defer { cleanup(tempDir: ctxGroup.tempDir, suiteName: ctxGroup.suiteName) }

        await ctxGroup.model.refreshAll()
        await ctxGroup.model.pairUnit(u3.id) // u4 stays unpaired & running .cool!
        await ctxGroup.model.applyQuickScene(mode: .heat)
        #expect(await d3.state.power == false)

        // 3. Active E36 hardware fault blocks power-ON / mode / preset / scene, while allowing power-OFF!
        let faultUnit = ACUnitConfig(name: "Faulted", host: "10.0.0.85", airconId: "110000000005", outdoorGroupID: "standalone")
        let faultDev = SimulatedACDevice(
            airconId: faultUnit.airconId,
            cloudRemotes: [cloudID],
            state: ACState(power: false, mode: .heat, presetTemp: 22.0, errorCode: "E36")
        )
        let ctxFault = try makeContext(units: [faultUnit], devicesByHost: [faultUnit.host: faultDev])
        defer { cleanup(tempDir: ctxFault.tempDir, suiteName: ctxFault.suiteName) }

        await ctxFault.model.refreshAll()
        await ctxFault.model.pairUnit(faultUnit.id)

        ctxFault.model.setPower(true, for: faultUnit.id)
        ctxFault.model.selectMode(.cool, for: faultUnit.id)
        ctxFault.model.applySingleUnitPreset(unitID: faultUnit.id, power: true, mode: .heat, presetTemp: 22.0)
        await ctxFault.model.applyQuickScene(mode: .heat)
        try await Task.sleep(for: .milliseconds(80))
        #expect(await faultDev.state.power == false)
        #expect(ctxFault.model.unitStates[faultUnit.id]?.noticeBanner != nil)

        // If hardware reported fault while power == true, emergency OFF must STILL work!
        await faultDev.simulateIRRemotePress(lockDuration: 0) {
            $0.power = true
            $0.errorCode = "E36"
        }
        await ctxFault.model.refreshAll()
        ctxFault.model.setPower(false, for: faultUnit.id)
        try await Task.sleep(for: .milliseconds(80))
        #expect(await faultDev.state.power == false)

        // 4. UnitCardPresentation countdown flags & dynamic heroSubtitle(for:)
        var presState = UnitViewState(config: faultUnit)
        presState.isReachable = true
        presState.displayedState = ACState(power: true, mode: .heat, presetTemp: 22.0)
        presState.snapshot = UnitSnapshot(
            state: presState.displayedState!,
            airconId: faultUnit.airconId,
            remoteList: [],
            numOfAccount: 1,
            isPaired: true,
            expires: 0,
            lockedForSeconds: 0
        )
        let pres = UnitCardPresentation(
            unitState: presState,
            operatingSubstate: .compressorProtection(remainingSeconds: 120),
            modeConflictReasons: [:],
            language: .de
        )
        #expect(pres.hasActiveLockCountdown == false)
        #expect(pres.hasCompressorProtectionCountdown == true)
        #expect(pres.hasActiveCountdown == true)
        #expect(pres.heroSubtitle(for: .compressorProtection(remainingSeconds: 119)).contains("119"))
    }
}
