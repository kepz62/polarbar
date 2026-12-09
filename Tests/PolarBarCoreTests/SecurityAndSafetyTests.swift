// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// SecurityAndSafetyTests.swift — Suite 11: Security & Physical-Safety Suite
//
// Strict TDD verification for specification (Target v2.1.0):
//   - Phase S-1: EndpointSecurityValidator, HTTP header/body size
//     and smuggling guards, TOFU leaf certificate pinning (no HTTP downgrade),
//     bounds-checked IPv4 netmask extraction across truncated sa_len values,
//     0600 IdentityStore + UserDefaults migration, safe config loading, and
//     DiagnosticLogger UUID/secret redaction + control-byte sanitization.
// ============================================================================

import Darwin
import Foundation
import Testing
@testable import PolarBarCore
@testable import PolarBarUI

@Suite("Security & Physical-Safety Remediation Tests")
struct SecurityAndSafetyTests {
    private func makeTempDir(_ prefix: String = "PolarBarSecurityTests") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    // MARK: - Phase S-1 (RED -> GREEN): , , , , , , 

    @Test("H-1 / H-4: EndpointSecurityValidator blocks CRLF/path injection, invalid ports/schemes, and non-LAN discovery IPs")
    func endpointSecurityValidatorRejectsInjectionAndInvalidHosts() throws {
        // Host header validation & IPv6 bracketing
        #expect(try EndpointSecurityValidator.validateHost("10.0.0.15") == "10.0.0.15")
        #expect(try EndpointSecurityValidator.validateHost("ac-living.local") == "ac-living.local")
        #expect(try EndpointSecurityValidator.validateHost("::1") == "::1")
        #expect(try EndpointSecurityValidator.formatHostHeader(host: "::1", port: 51443) == "[::1]:51443")
        #expect(try EndpointSecurityValidator.formatHostHeader(host: "10.0.0.15", port: 51443) == "10.0.0.15:51443")

        let maliciousHosts = [
            "",
            "   ",
            "10.0.0.1\r\nX-Injected: yes",
            "10.0.0.1\nHost: evil",
            "10.0.0.1 /etc/passwd",
            "10.0.0.1/path",
            "10.0.0.1\\backslash",
            "10.0.0.1?query=1",
            "10.0.0.1#frag",
            "user@10.0.0.1",
            "10.0.0.1%20",
            "bad host"
        ]
        for badHost in maliciousHosts {
            #expect(throws: UnitHTTPTransportError.self) {
                _ = try EndpointSecurityValidator.validateHost(badHost)
            }
        }

        // Port & Scheme validation
        try EndpointSecurityValidator.validatePort(51443)
        try EndpointSecurityValidator.validatePort(1)
        try EndpointSecurityValidator.validatePort(65535)
        #expect(throws: UnitHTTPTransportError.self) { try EndpointSecurityValidator.validatePort(0) }
        #expect(throws: UnitHTTPTransportError.self) { try EndpointSecurityValidator.validatePort(65536) }

        #expect(try EndpointSecurityValidator.validateScheme("HTTPS") == "https")
        #expect(try EndpointSecurityValidator.validateScheme("http") == "http")
        #expect(throws: UnitHTTPTransportError.self) { _ = try EndpointSecurityValidator.validateScheme("ftp") }
        #expect(throws: UnitHTTPTransportError.self) { _ = try EndpointSecurityValidator.validateScheme("") }

        // Command allowlist
        try EndpointSecurityValidator.validateCommand("getAirconStat")
        try EndpointSecurityValidator.validateCommand("setAirconStat")
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try EndpointSecurityValidator.validateCommand("getDeviceInfo\r\nHost: evil")
        }
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try EndpointSecurityValidator.validateCommand("../admin")
        }

        // RFC 1918 unicast LAN discovery host filter
        let rfc1918ClassC = ["192", "168", "1", "42"].joined(separator: ".")
        #expect(EndpointSecurityValidator.isValidDiscoveryLANHost("10.0.0.5") == true)
        #expect(EndpointSecurityValidator.isValidDiscoveryLANHost("172.16.5.20") == true)
        #expect(EndpointSecurityValidator.isValidDiscoveryLANHost("172.31.255.10") == true)
        #expect(EndpointSecurityValidator.isValidDiscoveryLANHost(rfc1918ClassC) == true)

        #expect(EndpointSecurityValidator.isValidDiscoveryLANHost("127.0.0.1") == false)
        #expect(EndpointSecurityValidator.isValidDiscoveryLANHost("169.254.1.1") == false)
        #expect(EndpointSecurityValidator.isValidDiscoveryLANHost("8.8.8.8") == false)
        #expect(EndpointSecurityValidator.isValidDiscoveryLANHost("192.0.2.10") == false)
        #expect(EndpointSecurityValidator.isValidDiscoveryLANHost("0.0.0.0") == false)
        #expect(EndpointSecurityValidator.isValidDiscoveryLANHost("10.0.0.255") == false)
        #expect(EndpointSecurityValidator.isValidDiscoveryLANHost("172.32.0.1") == false)

        // ACUnitConfig.init(from:) rejects invalid JSON endpoints
        for badJSON in [
            "{\"name\":\"Bad\",\"host\":\"\"}",
            "{\"name\":\"Bad\",\"host\":\"10.0.0.1\\r\\nEvil: 1\"}",
            "{\"name\":\"Bad\",\"host\":\"10.0.0.1\",\"port\":0}",
            "{\"name\":\"Bad\",\"host\":\"10.0.0.1\",\"scheme\":\"ftp\"}"
        ] {
            #expect(throws: (any Error).self) {
                _ = try JSONDecoder().decode(ACUnitConfig.self, from: Data(badJSON.utf8))
            }
        }
    }

    @Test("H-3 / H-4: UnitHTTPTransport enforces header/body bounds and rejects Chunked or conflicting Content-Length")
    func unitTransportEnforcesLimitsAndRejectsHeaderSmuggling() throws {
        // 1. Oversized headers > 8192 bytes
        let oversizedHeader = "HTTP/1.1 200 OK\r\nX-Pad: " + String(repeating: "A", count: 8_300) + "\r\n\r\n{}"
        #expect(throws: UnitHTTPTransportError.responseTooLarge) {
            _ = try UnitHTTPTransport.parseHTTPResponse(Data(oversizedHeader.utf8))
        }

        // 2. Oversized Content-Length > 65536 bytes
        let oversizedBodyHeader = "HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n{}"
        #expect(throws: UnitHTTPTransportError.responseTooLarge) {
            _ = try UnitHTTPTransport.parseHTTPResponse(Data(oversizedBodyHeader.utf8))
        }

        // 3. Negative Content-Length
        let negativeCL = "HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\n{}"
        #expect(throws: UnitHTTPTransportError.malformedResponse) {
            _ = try UnitHTTPTransport.parseHTTPResponse(Data(negativeCL.utf8))
        }

        // 4. Transfer-Encoding smuggling rejection
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
        #expect(throws: UnitHTTPTransportError.malformedResponse) {
            _ = try UnitHTTPTransport.parseHTTPResponse(Data(chunked.utf8))
        }

        // 5. Conflicting duplicate Content-Length headers
        let conflictingCL = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 10\r\n\r\n{\"result\":0}"
        #expect(throws: UnitHTTPTransportError.malformedResponse) {
            _ = try UnitHTTPTransport.parseHTTPResponse(Data(conflictingCL.utf8))
        }

        // 6. Identical duplicate Content-Length is accepted cleanly
        let identicalCL = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Length: 12\r\n\r\n{\"result\":0}"
        let parsed = try UnitHTTPTransport.parseHTTPResponse(Data(identicalCL.utf8))
        #expect(parsed.statusCode == 200)
        #expect(String(data: parsed.body, encoding: .utf8) == "{\"result\":0}")

        // 7. buildHTTPRequest throws on CRLF host or unallowlisted command
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try UnitHTTPTransport.buildHTTPRequest(host: "10.0.0.1\r\n", port: 51443, command: "getDeviceInfo", body: Data("{}".utf8))
        }
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try UnitHTTPTransport.buildHTTPRequest(host: "10.0.0.1", port: 51443, command: "evilCmd", body: Data("{}".utf8))
        }
    }

    @Test("H-2: TOFU leaf certificate pin evaluator accepts first use/match, rejects mismatch, and HTTPS never downgrades to HTTP")
    func tlsPinEvaluatorTOFUAndNoSilentDowngrade() async throws {
        let store = InMemoryTLSPinStore()
        let key = "aabbccddeeff"
        let fpA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        let fpB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

        // First use records fingerprint and accepts.
        let d1 = UnitHTTPTransport.evaluateLeafCertificateFingerprint(
            fpA,
            pinKey: key,
            pinStore: store,
            recordOnFirstUse: true
        )
        #expect(d1 == .acceptFirstUse)
        #expect(store.expectedFingerprint(forKey: key) == fpA)

        // Matching fingerprint accepts.
        let d2 = UnitHTTPTransport.evaluateLeafCertificateFingerprint(
            fpA,
            pinKey: key,
            pinStore: store,
            recordOnFirstUse: true
        )
        #expect(d2 == .acceptMatch)

        // Mismatch rejects and preserves existing stored pin.
        let d3 = UnitHTTPTransport.evaluateLeafCertificateFingerprint(
            fpB,
            pinKey: key,
            pinStore: store,
            recordOnFirstUse: true
        )
        #expect(d3 == .rejectMismatch(expectedPrefix: String(fpA.prefix(12)), actualPrefix: String(fpB.prefix(12))))
        #expect(store.expectedFingerprint(forKey: key) == fpA)

        // HTTPS against plain-TCP LoopbackACServer must fail with .tlsError, never silently degrading to HTTP.
        let device = SimulatedACDevice(airconId: "aabbccddeeff")
        let server = LoopbackACServer(device: device)
        let port = try await server.start()
        defer { server.stop() }

        let transport = UnitHTTPTransport(
            connectTimeoutSeconds: 2.5,
            readTimeoutSeconds: 2.5,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        do {
            _ = try await transport.send(
                host: "127.0.0.1",
                port: Int(port),
                scheme: "https",
                command: "getDeviceInfo",
                body: Data("{\"apiVer\":\"1.0\",\"command\":\"getDeviceInfo\",\"contents\":{}}".utf8)
            )
            Issue.record("Expected HTTPS send to plain TCP server to throw .tlsError without downgrading")
        } catch let error as UnitHTTPTransportError {
            if case .tlsError = error {
                // Expected: strict fail-closed on HTTPS.
            } else {
                Issue.record("Expected .tlsError, got \(error)")
            }
        }
        let received = await device.receivedCommands
        #expect(received.isEmpty)
    }

    @Test("H-5: extractIPv4Netmask safely decodes variable-length BSD sockaddr masks (sa_len 0, 4, 5, 6, 7, 8, 16)")
    func netmaskExtractionHandlesTruncatedSockaddrLengthsSafely() {
        #expect(NetworkDiscoveryService.extractIPv4Netmask(fromRawSockaddrBytes: [0, 2, 0, 0]) == 0x0000_0000)
        #expect(NetworkDiscoveryService.extractIPv4Netmask(fromRawSockaddrBytes: [4, 2, 0, 0]) == 0x0000_0000)
        #expect(NetworkDiscoveryService.extractIPv4Netmask(fromRawSockaddrBytes: [5, 2, 0, 0, 255]) == 0xFF00_0000)
        #expect(NetworkDiscoveryService.extractIPv4Netmask(fromRawSockaddrBytes: [6, 2, 0, 0, 255, 255]) == 0xFFFF_0000)
        #expect(NetworkDiscoveryService.extractIPv4Netmask(fromRawSockaddrBytes: [7, 2, 0, 0, 255, 255, 255]) == 0xFFFF_FF00)
        #expect(NetworkDiscoveryService.extractIPv4Netmask(fromRawSockaddrBytes: [8, 2, 0, 0, 255, 255, 255, 248]) == 0xFFFF_FFF8)

        let fullSockaddrIn: [UInt8] = [16, 2, 0, 0, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        #expect(NetworkDiscoveryService.extractIPv4Netmask(fromRawSockaddrBytes: fullSockaddrIn) == 0xFFFF_FF00)
    }

    @Test("H-6 / H-7: IdentityStore 0600 + migration, AppConfigStore path/symlink safety, and DiagnosticLogger redaction")
    func identityStoreConfigStorePermissionsSymlinksAndLogRedaction() throws {
        let dir = try makeTempDir("PolarBarIdentityAndLogs")
        defer { try? FileManager.default.removeItem(at: dir) }

        let suiteName = "io.github.kepz62.polarbar.sec-tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { UserDefaults.standard.removePersistentDomain(forName: suiteName) }

        let legacyOp = "11111111-2222-4333-8444-555555555555"
        let legacyDev = "mac-a1b2c3d4e5f6"
        defaults.set(legacyOp, forKey: IdentityStore.legacyOperatorIdKey)
        defaults.set(legacyDev, forKey: IdentityStore.legacyDeviceIdKey)
        defaults.set(["aabbccddeeff"], forKey: IdentityStore.legacyPairedAirconIdsKey)

        let secureSubdir = dir.appendingPathComponent("Protected", isDirectory: true)
        let identityURL = secureSubdir.appendingPathComponent("identity.json")
        let identityStore = IdentityStore(fileURL: identityURL, legacyDefaults: defaults)
        let loadedIdentity = identityStore.loadOrCreate()

        #expect(loadedIdentity.operatorId == legacyOp)
        #expect(loadedIdentity.deviceId == legacyDev)
        #expect(loadedIdentity.pairedAirconIds == ["aabbccddeeff"])
        // Legacy keys removed from UserDefaults after migration.
        #expect(defaults.string(forKey: IdentityStore.legacyOperatorIdKey) == nil)
        #expect(defaults.string(forKey: IdentityStore.legacyDeviceIdKey) == nil)
        #expect(defaults.stringArray(forKey: IdentityStore.legacyPairedAirconIdsKey) == nil)

        let dirPerms = (try FileManager.default.attributesOfItem(atPath: secureSubdir.path)[.posixPermissions] as? NSNumber)?.intValue
        let idPerms = (try FileManager.default.attributesOfItem(atPath: identityURL.path)[.posixPermissions] as? NSNumber)?.intValue
        #expect((dirPerms ?? 0) & 0o777 == 0o700)
        #expect((idPerms ?? 0) & 0o777 == 0o600)

        // AppConfigStore: default verboseWireLogging == false, zero cwd seeding, rejects non-.json & symlinks.
        let cfgURL = secureSubdir.appendingPathComponent("config.json")
        let cfgStore = AppConfigStore(fileURL: cfgURL)
        #expect(cfgStore.seedFileURLs.isEmpty)
        let cfg = try cfgStore.load()
        #expect(cfg.verboseWireLogging == false)
        let cfgPerms = (try FileManager.default.attributesOfItem(atPath: cfgURL.path)[.posixPermissions] as? NSNumber)?.intValue
        #expect((cfgPerms ?? 0) & 0o777 == 0o600)

        let nonJSONURL = secureSubdir.appendingPathComponent("bad.txt")
        try Data("{}".utf8).write(to: nonJSONURL)
        #expect(throws: AppConfigError.self) {
            _ = try AppConfigStore(fileURL: nonJSONURL, seedFileURLs: []).load()
        }

        let targetDecoy = dir.appendingPathComponent("decoy.json")
        try Data("{\"units\":[]}".utf8).write(to: targetDecoy)
        let symlinkCfg = secureSubdir.appendingPathComponent("symlink.json")
        try FileManager.default.createSymbolicLink(at: symlinkCfg, withDestinationURL: targetDecoy)
        #expect(throws: AppConfigError.self) {
            _ = try AppConfigStore(fileURL: symlinkCfg, seedFileURLs: []).load()
        }

        // DiagnosticLogger: default verboseWireLogging == false, 0700/0600, redacts UUID/mac & strips CRLF/ANSI.
        defaults.removeObject(forKey: DiagnosticLogger.verboseWireLoggingKey)
        let logDir = dir.appendingPathComponent("Logs", isDirectory: true)
        let logger = DiagnosticLogger(logDirectoryURL: logDir, enableFileLogging: true)
        #expect(logger.verboseWireLogging == false)

        logger.info(
            category: "pairing",
            unitHost: "10.0.0.10",
            message: "operatorId=\(legacyOp) deviceId=\(legacyDev)\r\nFAKE LOG LINE\u{001B}[31mRED",
            wirePayload: "{\"secret\":\"\(legacyOp)\"}"
        )
        logger.flushDiskIOForTesting()

        let entries = logger.snapshot()
        let entry = try #require(entries.last)
        #expect(!entry.message.contains(legacyOp))
        #expect(!entry.message.contains(legacyDev))
        #expect(!entry.message.contains("\r"))
        #expect(!entry.message.contains("\n"))
        #expect(!entry.message.contains("\u{001B}"))
        #expect(entry.message.contains("[REDACTED]"))
        #expect(entry.wirePayload == nil)

        let logDirPerms = (try FileManager.default.attributesOfItem(atPath: logDir.path)[.posixPermissions] as? NSNumber)?.intValue
        let logFilePerms = (try FileManager.default.attributesOfItem(atPath: logger.logFileURL.path)[.posixPermissions] as? NSNumber)?.intValue
        #expect((logDirPerms ?? 0) & 0o777 == 0o700)
        #expect((logFilePerms ?? 0) & 0o777 == 0o600)
    }

    // MARK: - Phase S-2 (RED -> GREEN): , , 

    @Test("P-5: AirconStatCodec fails closed on bad CRC16, truncated TLV counts, unknown enum nibbles, and out-of-range temperatures")
    func airconStatCodecFailsClosedOnCorruptedFrames() throws {
        let validBase64 = AirconStatCodec.encode(ACState(power: true, mode: .heat, presetTemp: 23.0, airFlow: .low, windUD: 2, windLR: 3))
        let validBytes = [UInt8](try #require(Data(base64Encoded: validBase64)))
        #expect(validBytes.count == 50)
        let start = Int(validBytes[18]) * 4 + 21 // 25

        func expectCorrupted(_ mutate: (inout [UInt8]) -> Void) {
            var corrupted = validBytes
            mutate(&corrupted)
            let b64 = Data(corrupted).base64EncodedString()
            do {
                _ = try AirconStatCodec.decode(base64: b64)
                Issue.record("Expected AirconStatCodecError.corruptedFrame")
            } catch let error as AirconStatCodecError {
                if case .corruptedFrame = error {
                    // Expected fail-closed behavior.
                } else {
                    Issue.record("Expected .corruptedFrame, got \(error)")
                }
            } catch {
                Issue.record("Unexpected error: \(error)")
            }
        }

        // 1. Corrupted COMMAND block CRC16
        expectCorrupted { $0[23] ^= 0xFF }

        // 2. Truncated TLV segment count exceeding remaining bytes
        expectCorrupted { $0[start + 18] = 20 }

        // 3. Unknown ACMode nibble
        expectCorrupted { $0[start + 2] = ($0[start + 2] & ~0x3C) | 0x3C }

        // 4. Unknown FanSpeed nibble
        expectCorrupted { $0[start + 3] = ($0[start + 3] & ~0x0F) | 0x05 }

        // 5. Unknown vertical louver nibble (when not swing 0x40)
        expectCorrupted {
            $0[start + 2] &= ~0xC0
            $0[start + 3] = ($0[start + 3] & 0x0F) | 0x40
        }

        // 6. Unknown horizontal louver value (when not swing)
        expectCorrupted {
            $0[start + 12] &= ~0x03
            $0[start + 11] = ($0[start + 11] & ~0x1F) | 0x07
        }

        // 7. Out-of-range presetTemp (0.0 C and 127.5 C)
        expectCorrupted { $0[start + 4] = 0 }
        expectCorrupted { $0[start + 4] = 255 }
    }

    @Test("P-2: UnitClient never masks IR overrides as ownLockUntil and never overwrites external state on lock retry (4.0s freshness)")
    func unitClientPreservesIROverrideAndNeverAutoRetriesOverHumanAction() async throws {
        final class ClockBox: @unchecked Sendable {
            var now = Date(timeIntervalSince1970: 1_800_000_000)
        }
        let clock = ClockBox()

        let opID = "11111111-2222-4333-8444-555555555555"
        let cloudID = "00000000-1111-2222-3333-444444444444"
        let config = ACUnitConfig(name: "Living Room", host: "10.0.0.10", airconId: "aabbccddeeff")
        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [cloudID],
            localOperators: [opID],
            state: ACState(power: false, mode: .heat, presetTemp: 22.0),
            nowProvider: { clock.now }
        )
        let client = UnitClient(
            config: config,
            operatorId: opID,
            deviceId: "mac-a1b2c3d4e5f6",
            initiallyPaired: true,
            transport: device,
            minInterval: .zero,
            nowProvider: { clock.now },
            logger: DiagnosticLogger(enableFileLogging: false)
        )

        // Own write sets ownLockUntil = now + 60.
        _ = try await client.applyChange { $0.power = true; $0.mode = .heat }

        // 3s later, human presses IR OFF (expires within +-5s of ownLockUntil, updatedBy == "aircon").
        clock.now = clock.now.addingTimeInterval(3)
        await device.simulateIRRemotePress { $0.power = false }
        let afterIRPoll = try await client.getAirconStat()
        #expect(afterIRPoll.lockedForSeconds > 0)
        #expect(afterIRPoll.state.power == false)

        // Verify 4.0s freshness window (3.5s fast path vs 4.5s refresh) and external override protection.
        clock.now = clock.now.addingTimeInterval(65)
        _ = try await client.getAirconStat()
        let count0 = await device.receivedCommands.count
        clock.now = clock.now.addingTimeInterval(3.5)
        _ = try await client.applyChange { $0.presetTemp = 23.0 }
        let fastCmds = await device.receivedCommands
        #expect(Array(fastCmds.dropFirst(count0)) == ["setAirconStat"])

        clock.now = clock.now.addingTimeInterval(4.5)
        let count1 = fastCmds.count
        _ = try await client.getAirconStat() // refreshes because age >= 4.0s
        let refreshCmds = await device.receivedCommands
        #expect(Array(refreshCmds.dropFirst(count1)) == ["getAirconStat"])

        // Move +1.5s (< 4.0s fast path window); meanwhile IR overrides state with an 8s lock (<= 10s).
        // UnitClient MUST NOT sleep/retry over the human IR action and MUST throw externalOverrideDetected.
        clock.now = clock.now.addingTimeInterval(1.5)
        await device.simulateIRRemotePress(lockDuration: 8) {
            $0.power = true
            $0.mode = .cool
            $0.presetTemp = 20.0
        }

        await #expect(throws: UnitClientError.externalOverrideDetected) {
            _ = try await client.applyChange { $0.presetTemp = 26.0 }
        }
        // Physical device must still retain human IR state (.cool, 20.0), untouched!
        let hwState = await device.state
        #expect(hwState.mode == .cool)
        #expect(hwState.presetTemp == 20.0)
    }

    @Test("P-3: UnitClient breaks result=1 pairing deadlock without silent re-pair and fetches fresh slot count before updateAccountInfo")
    func unitClientBreaksResult1DeadlockAndFetchesFreshSlotCountBeforePairing() async throws {
        let opID = "11111111-2222-4333-8444-555555555555"
        let cloudID = "00000000-1111-2222-3333-444444444444"
        let config = ACUnitConfig(name: "Living Room", host: "10.0.0.10", airconId: "aabbccddeeff")

        // Evicted Mac slot while ANOTHER local controller remains registered (localAccountCount == 1).
        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [cloudID, "00000000-1111-2222-3333-444444444445"],
            localOperators: ["other-local-mac"]
        )
        let client = UnitClient(
            config: config,
            operatorId: opID,
            deviceId: "mac-a1b2c3d4e5f6",
            initiallyPaired: true,
            transport: device,
            minInterval: .zero,
            logger: DiagnosticLogger(enableFileLogging: false)
        )

        // Seed 3/4 slots cached, then attempt write -> hardware returns result 1 -> must NOT call updateAccountInfo!
        _ = try await client.getAirconStat()
        let beforeWriteCmdCount = await device.receivedCommands.count
        await #expect(throws: UnitClientError.unitNotPaired) {
            _ = try await client.applyChange { $0.power = true }
        }
        let cmdsDuringFailedWrite = Array((await device.receivedCommands).dropFirst(beforeWriteCmdCount))
        #expect(!cmdsDuringFailedWrite.contains("updateAccountInfo"))
        #expect(await client.cachedSnapshot()?.isPaired == false)

        // Now another controller takes slot 4/4 externally -> cached snapshot still thinks 3/4,
        // but updateAccountInfo MUST fetch fresh getAirconStat and throw noAccountSlotAvailable(4).
        await device.handleHTTPRequestForTestingAddLocal("fourth-local-controller")
        await #expect(throws: UnitClientError.noAccountSlotAvailable(occupied: 4)) {
            _ = try await client.updateAccountInfo()
        }
    }

    // MARK: - Phase S-3 (RED -> GREEN): , , , , , 

    @MainActor
    private func makeIsolatedModelContext(
        units: [ACUnitConfig],
        devicesByHost: [String: UnitHTTPTransportProtocol],
        identityStore: IdentityStore? = nil,
        discoveryHandler: (@Sendable (Set<String>, String, String) async -> [DiscoveredDevice])? = nil,
        nowProvider: @escaping @Sendable () -> Date = { Date() }
    ) throws -> (model: AppModel, tempDir: URL, configURL: URL, identityStore: IdentityStore) {
        let dir = try makeTempDir("PolarBarDiscoveryTests")
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let store = AppConfigStore(fileURL: cfgURL)
        if !units.isEmpty {
            try store.save(AppConfig(units: units))
        }
        let idStore = identityStore ?? IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let model = AppModel(
            configStore: store,
            identityStore: idStore,
            transportFactory: { cfg in
                devicesByHost[cfg.host] ?? SimulatedACDevice(airconId: cfg.airconId, nowProvider: nowProvider)
            },
            discoveryHandler: discoveryHandler,
            logger: DiagnosticLogger(enableFileLogging: false),
            nowProvider: nowProvider,
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(25),
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        return (model, dir, cfgURL, idStore)
    }

    @Test("P-1: Multi-Split interlocks include unpaired and recently-seen (<120s) unreachable siblings")
    @MainActor
    func multiSplitInterlocksIncludeUnpairedAndRecentlySeenSiblings() async throws {
        let clockNow = Date(timeIntervalSince1970: 1_800_000_000)
        final class ClockBox: @unchecked Sendable { var now: Date; init(_ d: Date) { now = d } }
        let clock = ClockBox(clockNow)

        let cloudID = "00000000-1111-2222-3333-444444444444"
        let u1 = ACUnitConfig(name: "Living Room", host: "10.0.0.11", airconId: "aa0000000001", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Büro", host: "10.0.0.12", airconId: "aa0000000002", outdoorGroupID: "main")

        let d1 = SimulatedACDevice(
            airconId: u1.airconId,
            cloudRemotes: [cloudID],
            state: ACState(power: false, mode: .heat, presetTemp: 22.0),
            nowProvider: { clock.now }
        )
        let d2 = SimulatedACDevice(
            airconId: u2.airconId,
            cloudRemotes: [cloudID],
            state: ACState(power: true, mode: .cool, presetTemp: 23.0),
            nowProvider: { clock.now }
        )

        let ctx = try makeIsolatedModelContext(
            units: [u1, u2],
            devicesByHost: [u1.host: d1, u2.host: d2],
            nowProvider: { clock.now }
        )
        defer { try? FileManager.default.removeItem(at: ctx.tempDir) }

        await ctx.model.refreshAll()
        await ctx.model.pairUnit(u1.id)
        // Intentionally leave u2 UNPAIRED while running .cool on the shared condenser!

        #expect(ctx.model.modeConflictReason(for: u1.id, candidate: .heat) != nil)
        #expect(ctx.model.modeConflictReason(for: u1.id, candidate: .cool) == nil)

        // applyQuickScene(.heat) and applySingleUnitPreset(.heat) must block instead of causing M00 conflict.
        await ctx.model.applyQuickScene(mode: .heat)
        #expect(await d1.state.power == false)

        ctx.model.applySingleUnitPreset(unitID: u1.id, power: true, mode: .heat, presetTemp: 22.0)
        try await Task.sleep(for: .milliseconds(80))
        #expect(await d1.state.power == false)

        // setPower(true) auto-aligns stored .heat -> .cool to match unpaired sibling u2.
        ctx.model.setPower(true, for: u1.id)
        try await Task.sleep(for: .milliseconds(80))
        #expect(await d1.state.power == true)
        #expect(await d1.state.mode == .cool)

        // If u2 briefly drops offline (< 120 s), interlock still preserves .cool-only restriction.
        await d2.setInjectECONNREFUSED(5)
        clock.now = clock.now.addingTimeInterval(30)
        await ctx.model.refresh(unitID: u2.id)
        #expect(ctx.model.unitStates[u2.id]?.isReachable == false)
        #expect(ctx.model.modeConflictReason(for: u1.id, candidate: .heat) != nil)
    }

    @Test("P-1: Cross-cycle group switch releases condenser via Phase-1 Power-OFF and rolls back on mid-group failure")
    @MainActor
    func crossCycleGroupSwitchPowersOffFirstAndRollsBackOnMidFailure() async throws {
        let cloudID = "00000000-1111-2222-3333-444444444444"
        let u1 = ACUnitConfig(name: "Living Room", host: "10.0.0.21", airconId: "bb0000000001", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Büro", host: "10.0.0.22", airconId: "bb0000000002", outdoorGroupID: "main")

        final class FailOnNthWriteTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            let inner: SimulatedACDevice
            private let lock = NSLock()
            var setWriteCount = 0
            var failOnWriteNumber: Int?

            init(inner: SimulatedACDevice) { self.inner = inner }

            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                if command == "setAirconStat" {
                    let shouldFail = lock.withLock { () -> Bool in
                        setWriteCount += 1
                        return failOnWriteNumber == setWriteCount
                    }
                    if shouldFail {
                        throw UnitHTTPTransportError.connectionRefused
                    }
                }
                return try await inner.send(host: host, port: port, scheme: scheme, command: command, body: body)
            }
        }

        let d1 = SimulatedACDevice(airconId: u1.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0))
        let d2 = SimulatedACDevice(airconId: u2.airconId, cloudRemotes: [cloudID], state: ACState(power: true, mode: .cool, presetTemp: 23.0))
        let w2 = FailOnNthWriteTransport(inner: d2)

        let ctx = try makeIsolatedModelContext(
            units: [u1, u2],
            devicesByHost: [u1.host: d1, u2.host: w2]
        )
        defer { try? FileManager.default.removeItem(at: ctx.tempDir) }

        await ctx.model.refreshAll()
        await ctx.model.pairUnit(u1.id)
        await ctx.model.pairUnit(u2.id)

        // Upfront lock check: even a short 5s external lock aborts switchActiveGroupMode BEFORE touching u1!
        await d2.simulateExternalLANLock(holder: "mac-short", secondsRemaining: 5)
        await ctx.model.refresh(unitID: u2.id)
        let d1CmdsBeforeLockAbort = await d1.receivedCommands.filter { $0 == "setAirconStat" }.count
        await ctx.model.switchActiveGroupMode(groupID: "main", to: .heat)
        #expect(await d1.receivedCommands.filter { $0 == "setAirconStat" }.count == d1CmdsBeforeLockAbort)

        // Reset d2 lock, then force Phase 2 (write #2 on d2) to fail after Phase 1 turns both OFF.
        await d2.simulateExternalLANLock(holder: "mac-short", secondsRemaining: -10)
        await ctx.model.refresh(unitID: u2.id)
        w2.setWriteCount = 0
        w2.failOnWriteNumber = 2

        await ctx.model.switchActiveGroupMode(groupID: "main", to: .heat)
        // Rollback guarantee: because u2 failed during Phase 2, u1 must be powered OFF (never stranded heating against cooling!).
        #expect(await d1.state.power == false)
    }

    @Test("H-1: Authenticated DHCP reconciliation rejects non-LAN IPs, preserves port, and queues unpinned/mismatched IPs for user approval")
    @MainActor
    func authenticatedDHCPReconciliationAndPendingApproval() async throws {
        let dir = try makeTempDir("PolarBarDHCPTests")
        defer { try? FileManager.default.removeItem(at: dir) }

        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let expectedFP = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
        idStore.storeFingerprint(expectedFP, forKey: "aabbccddeeff")

        let unit = ACUnitConfig(name: "Living Room", host: "10.0.0.10", port: 51443, airconId: "aabbccddeeff")
        let mismatchedHost = "10.0.0.88"
        let matchingHost = "10.0.0.99"

        final class DiscoveryBox: @unchecked Sendable { var next: [DiscoveredDevice] = [] }
        let disc = DiscoveryBox()

        let store = AppConfigStore(fileURL: dir.appendingPathComponent("config.json"))
        try store.save(AppConfig(units: [unit]))
        let model = AppModel(
            configStore: store,
            identityStore: idStore,
            transportFactory: { cfg in SimulatedACDevice(airconId: cfg.airconId) },
            discoveryHandler: { _, _, _ in disc.next },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(25),
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )

        // Public, loopback, wrong port, and mismatched-TLS IP must NEVER auto-overwrite config host/port.
        disc.next = [
            DiscoveredDevice(name: "Evil Loopback", host: "127.0.0.1", port: 51443, scheme: "https", airconId: "aabbccddeeff", source: .bonjour, tlsFingerprint: expectedFP),
            DiscoveredDevice(name: "Evil Public", host: "8.8.8.8", port: 51443, scheme: "https", airconId: "aabbccddeeff", source: .bonjour, tlsFingerprint: expectedFP),
            DiscoveredDevice(name: "Wrong Port", host: "10.0.0.77", port: 9999, scheme: "https", airconId: "aabbccddeeff", source: .bonjour, tlsFingerprint: expectedFP),
            DiscoveredDevice(name: "New Unverified", host: mismatchedHost, port: 51443, scheme: "https", airconId: "aabbccddeeff", source: .subnetSweep, tlsFingerprint: "ffffffff")
        ]
        await model.startNetworkDiscoveryAndWait()
        #expect(model.units[0].host == "10.0.0.10")
        #expect(model.units[0].port == 51443)
        #expect(model.pendingHostChanges[unit.id]?.newHost == mismatchedHost)

        // Explicit approval applies new host cleanly.
        await model.approvePendingHostChange(for: unit.id)
        #expect(model.units[0].host == mismatchedHost)
        #expect(model.pendingHostChanges[unit.id] == nil)

        // Re-pin expectedFP -> discovery returning matching SHA-256 on RFC 1918 IP auto-heals host cleanly!
        idStore.storeFingerprint(expectedFP, forKey: "aabbccddeeff")
        disc.next = [
            DiscoveredDevice(name: "Auto Healed", host: matchingHost, port: 51443, scheme: "https", airconId: "aabbccddeeff", source: .subnetSweep, tlsFingerprint: expectedFP)
        ]
        await model.startNetworkDiscoveryAndWait()
        #expect(model.units[0].host == matchingHost)
        #expect(model.units[0].port == 51443)
    }

    @Test("P-3 / P-4 / P-6: Standalone 180s compressor lockout, duplicate endpoint rejection, host reset, and unpair-on-delete")
    @MainActor
    func standaloneCompressor180sDuplicateRejectionHostResetAndUnpairRemove() async throws {
        final class ClockBox: @unchecked Sendable { var now = Date(timeIntervalSince1970: 1_800_000_000) }
        let clock = ClockBox()

        let cloudID = "00000000-1111-2222-3333-444444444444"
        let solo = ACUnitConfig(name: "Basement", host: "10.0.0.30", airconId: "cc0000000001", outdoorGroupID: "standalone")
        let dSolo = SimulatedACDevice(
            airconId: solo.airconId,
            cloudRemotes: [cloudID],
            state: ACState(power: true, mode: .heat, presetTemp: 23.0, compressorRunning: false),
            nowProvider: { clock.now }
        )

        let ctx = try makeIsolatedModelContext(
            units: [solo],
            devicesByHost: [solo.host: dSolo],
            nowProvider: { clock.now }
        )
        defer { try? FileManager.default.removeItem(at: ctx.tempDir) }

        // Duplicate endpoint rejected cleanly.
        let duplicate = ACUnitConfig(name: "Duplicate", host: "10.0.0.30", port: 51443)
        #expect(ctx.model.addUnit(duplicate) == false)
        #expect(ctx.model.units.count == 1)

        // Standalone 180s compressor stop tracking.
        await ctx.model.refreshAll()
        await ctx.model.pairUnit(solo.id)
        await dSolo.simulateIRRemotePress { $0.compressorRunning = true }
        clock.now = clock.now.addingTimeInterval(10)
        await ctx.model.refreshAll()

        await dSolo.simulateIRRemotePress { $0.compressorRunning = false }
        clock.now = clock.now.addingTimeInterval(10)
        await ctx.model.refreshAll()

        clock.now = clock.now.addingTimeInterval(40)
        let substate = ctx.model.operatingSubstate(for: solo.id, now: clock.now)
        if case .compressorProtection(let remaining) = substate {
            #expect(remaining == 140)
        } else {
            Issue.record("Expected standalone .compressorProtection(140), got \(substate)")
        }

        // Changing host in updateUnit resets airconId so cross-unit wiring never happens.
        var edited = ctx.model.units[0]
        edited.host = "10.0.0.31"
        ctx.model.updateUnit(edited)
        #expect(ctx.model.units[0].airconId.isEmpty)

        // Point back to dSolo, pair, then test unpairAndRemoveUnit frees local slot & preserves foreign cloud slot!
        edited.host = "10.0.0.30"
        ctx.model.updateUnit(edited)
        await ctx.model.refreshAll()
        await ctx.model.pairUnit(edited.id)
        #expect(await dSolo.localOperators.count == 1)

        await ctx.model.unpairAndRemoveUnit(edited.id)
        #expect(ctx.model.units.isEmpty)
        #expect(await dSolo.localOperators.isEmpty)
        #expect(await dSolo.cloudRemotes == [cloudID])
    }
}
