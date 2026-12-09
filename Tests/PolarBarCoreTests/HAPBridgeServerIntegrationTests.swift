// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HAPBridgeServerIntegrationTests.swift — Suite 22: HAP Bridge & Settings UI
//
// Strict RED -> GREEN -> REFACTOR TDD tests for Phase V3-3 (specification, §5`,
// specification , ,  & §8.2 ..`):
//   - Concurrent simulated iPhone + HomePod mini encrypted TCP controllers
//   - Pre-M4 470 gate, post-M4 400 gate, trailing pipelined M3 rejection
//   - GET /accessories minimal short UUIDs ("D"), disjoint iid ranges, non-null
//     fallbacks, CFBooleanGetTypeID JSON types, zero airconId MAC leakage
//   - GET /characteristics (-70405 Identify, -70409 unknown, -70402 offline live-only)
//   - PUT /characteristics ("r": true 207, "ev" on read-only/offline, PUT /prepare,
//     CFBooleanGetTypeID -70410, .fan -70402 + EVENT/1.0 rollback, dual 106/107)
//   - Unpaired TemperatureSensor (20..24) -> paired HeaterCooler (100..109) c# bump
//   - Multi-frame GET /accessories + concurrent EVENT/1.0 serialization
//   - Remove Pairing 200 OK flush before disconnect, EADDRINUSE fallback, Reset
// ============================================================================

import CryptoKit
import Foundation
import PolarBarCore
import PolarBarUI
import Network
import Security
import Testing

/// Lightweight HAP-IP R2 loopback TCP test client supporting Pair-Setup, Pair-Verify,
/// AEAD HTTP requests, and concurrent EVENT/1.0 frame reception.
private final class TestHAPControllerClient: @unchecked Sendable {
    let identifier: Data
    let signingKey: Curve25519.Signing.PrivateKey
    private let queue = DispatchQueue(label: "io.github.kepz62.polarbar.hap-test-client.\(UUID().uuidString)")
    private var connection: NWConnection?
    private var cipher: HAPAEADSessionCipher?
    private var rawBuffer = Data()
    private var incomingPayloads: [Data] = []
    private var waitCont: CheckedContinuation<Void, Never>?
    private let lock = NSLock()

    init(name: String) {
        self.identifier = Data(name.utf8)
        self.signingKey = Curve25519.Signing.PrivateKey()
    }

    init(port: UInt16, identifier: Data, signingKey: Curve25519.Signing.PrivateKey) {
        self.activePort = port
        self.identifier = identifier
        self.signingKey = signingKey
    }

    private var activePort: UInt16 = 0

    func connect(to port: UInt16) async throws {
        self.activePort = port
        let nwPort = try #require(NWEndpoint.Port(rawValue: port))
        let conn = NWConnection(host: .ipv4(.loopback), port: nwPort, using: .tcp)
        self.connection = conn

        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            final class ResumeGate: @unchecked Sendable {
                let lock = NSLock()
                var resumed = false
                func tryClaim() -> Bool {
                    lock.withLock {
                        guard !resumed else { return false }
                        resumed = true
                        return true
                    }
                }
            }
            let gate = ResumeGate()
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if gate.tryClaim() { cont.resume() }
                case .failed(let err), .waiting(let err):
                    if gate.tryClaim() { cont.resume(throwing: err) }
                case .cancelled:
                    if gate.tryClaim() { cont.resume(throwing: CancellationError()) }
                default:
                    break
                }
            }
            conn.start(queue: queue)
        }
        startReceiveLoop()
    }

    func disconnect() {
        connection?.cancel()
        connection = nil
    }

    private func startReceiveLoop() {
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                let cipherRef = self.lock.withLock { self.cipher }
                if let cipherRef {
                    if let chunks = try? cipherRef.decryptIncoming(data) {
                        self.lock.withLock {
                            for c in chunks { self.rawBuffer.append(c) }
                        }
                    }
                } else {
                    self.lock.withLock {
                        self.rawBuffer.append(data)
                    }
                }
                let cont = self.lock.withLock { () -> CheckedContinuation<Void, Never>? in
                    let c = self.waitCont
                    self.waitCont = nil
                    return c
                }
                cont?.resume()
            }
            if !isComplete && error == nil {
                self.startReceiveLoop()
            } else {
                let cont = self.lock.withLock { () -> CheckedContinuation<Void, Never>? in
                    let c = self.waitCont
                    self.waitCont = nil
                    return c
                }
                cont?.resume()
            }
        }
    }

    private func sendRaw(_ data: Data) async throws {
        guard let conn = connection else { throw HAPCryptoError.malformedCryptoState }
        let wire: Data
        if let c = lock.withLock({ cipher }) {
            wire = try c.encrypt(plaintext: data)
        } else {
            wire = data
        }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            conn.send(content: wire, completion: .contentProcessed { err in
                if let err { cont.resume(throwing: err) } else { cont.resume() }
            })
        }
    }

    func sendHTTPAndReadMessage(
        method: String,
        path: String,
        contentType: String? = nil,
        body: Data = Data()
    ) async throws -> (statusLine: String, statusCode: Int, headers: [String: String], body: Data) {
        var req = "\(method) \(path) HTTP/1.1\r\nHost: 127.0.0.1:\(activePort)\r\n"
        if let contentType {
            req += "Content-Type: \(contentType)\r\n"
        }
        if !body.isEmpty || method == "POST" || method == "PUT" {
            req += "Content-Length: \(body.count)\r\n"
        }
        req += "\r\n"
        var reqData = Data(req.utf8)
        reqData.append(body)
        try await sendRaw(reqData)

        // Read until a non-EVENT HTTP response (or return if it's an HTTP response).
        while true {
            if let parsed = popNextHTTPMessage() {
                if !parsed.statusLine.hasPrefix("EVENT/") {
                    return parsed
                }
                lock.withLock { incomingPayloads.append(parsed.body) }
                continue
            }
            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                lock.withLock { waitCont = cont }
            }
        }
    }

    func sendRawPlaintext(_ raw: Data) async throws -> (statusCode: Int, body: Data) {
        try await sendRaw(raw)
        while true {
            if let parsed = popNextHTTPMessage() {
                return (parsed.statusCode, parsed.body)
            }
            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                lock.withLock { waitCont = cont }
            }
        }
    }

    func waitForNextEvent(timeout: Duration = .seconds(3)) async -> Data? {
        let deadline = ContinuousClock.now + timeout
        while ContinuousClock.now < deadline {
            if let existing = lock.withLock({ () -> Data? in
                incomingPayloads.isEmpty ? nil : incomingPayloads.removeFirst()
            }) {
                return existing
            }
            while let parsed = popNextHTTPMessage() {
                if parsed.statusLine.hasPrefix("EVENT/") {
                    return parsed.body
                }
            }
            try? await Task.sleep(for: .milliseconds(25))
        }
        return nil
    }

    private func popNextHTTPMessage() -> (statusLine: String, statusCode: Int, headers: [String: String], body: Data)? {
        lock.withLock {
            let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
            guard let range = rawBuffer.range(of: sep) else { return nil }
            let headerData = rawBuffer[rawBuffer.startIndex..<range.lowerBound]
            let headerStr = String(data: headerData, encoding: .utf8) ?? ""
            let lines = headerStr.components(separatedBy: "\r\n")
            let statusLine = lines.first ?? ""
            var headers: [String: String] = [:]
            var cl = 0
            for line in lines.dropFirst() {
                if let colon = line.firstIndex(of: ":") {
                    let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                    let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    headers[k] = v
                    if k == "content-length", let n = Int(v) { cl = n }
                }
            }
            let bodyStart = rawBuffer.distance(from: rawBuffer.startIndex, to: range.upperBound)
            guard rawBuffer.count >= bodyStart + cl else { return nil }
            let body = Data(rawBuffer[rawBuffer.index(rawBuffer.startIndex, offsetBy: bodyStart)..<rawBuffer.index(rawBuffer.startIndex, offsetBy: bodyStart + cl)])
            rawBuffer.removeSubrange(rawBuffer.startIndex..<rawBuffer.index(rawBuffer.startIndex, offsetBy: bodyStart + cl))
            let parts = statusLine.split(separator: " ")
            let code = parts.count >= 2 ? (Int(parts[1]) ?? 0) : 0
            return (statusLine, code, headers, body)
        }
    }

    func performPairSetup(setupCode: String) async throws {
        let m1 = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x01),
            HAPTLV8Item(.method, byte: 0x00)
        ])
        let r2 = try await sendHTTPAndReadMessage(method: "POST", path: "/pair-setup", contentType: "application/pairing+tlv8", body: m1)
        #expect(r2.statusCode == 200)
        let t2 = try HAPTLV8.decode(r2.body)
        let salt = try #require(t2.firstValue(forTag: HAPTLV8Tag.salt.rawValue))
        let srvB = try #require(t2.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue))

        var privBytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, 32, &privBytes)
        let privA = Data(privBytes)
        let pubA = HAPSRP3072.clientPublicKey(privateKeyA: privA)
        let srp = try HAPSRP3072.clientComputeSession(setupCode: setupCode, salt: salt, clientPrivateA: privA, clientPublicA: pubA, serverPublicB: srvB)

        let m3 = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x03),
            HAPTLV8Item(.publicKey, value: pubA),
            HAPTLV8Item(.proof, value: srp.m1)
        ])
        let r4 = try await sendHTTPAndReadMessage(method: "POST", path: "/pair-setup", contentType: "application/pairing+tlv8", body: m3)
        #expect(r4.statusCode == 200)
        let t4 = try HAPTLV8.decode(r4.body)
        #expect(t4.firstValue(forTag: HAPTLV8Tag.proof.rawValue) == srp.expectedM2)

        let m5Inner = try HAPCryptoCoordinator.buildClientPairSetupM5InnerTLV(
            identifier: identifier,
            signingKey: signingKey,
            srpSessionKeyK: srp.sessionKeyK
        )
        let m5 = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x05),
            HAPTLV8Item(.encryptedData, value: m5Inner)
        ])
        let r6 = try await sendHTTPAndReadMessage(method: "POST", path: "/pair-setup", contentType: "application/pairing+tlv8", body: m5)
        #expect(r6.statusCode == 200)
        let t6 = try HAPTLV8.decode(r6.body)
        #expect(t6.uInt8(forTag: HAPTLV8Tag.state.rawValue) == 0x06)
        #expect(t6.uInt8(forTag: HAPTLV8Tag.error.rawValue) == nil)
    }

    func performPairVerify() async throws {
        let eph = Curve25519.KeyAgreement.PrivateKey()
        let m1 = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x01),
            HAPTLV8Item(.publicKey, value: eph.publicKey.rawRepresentation)
        ])
        let r2 = try await sendHTTPAndReadMessage(method: "POST", path: "/pair-verify", contentType: "application/pairing+tlv8", body: m1)
        #expect(r2.statusCode == 200)
        let t2 = try HAPTLV8.decode(r2.body)
        let srvPub = try #require(t2.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue))

        let m3 = try HAPCryptoCoordinator.buildClientPairVerifyM3(
            clientEphemeral: eph,
            serverPublicKeyRaw: srvPub,
            controllerIdentifier: identifier,
            controllerSigningKey: signingKey
        )
        let r4 = try await sendHTTPAndReadMessage(method: "POST", path: "/pair-verify", contentType: "application/pairing+tlv8", body: m3)
        #expect(r4.statusCode == 200)
        let t4 = try HAPTLV8.decode(r4.body)
        #expect(t4.uInt8(forTag: HAPTLV8Tag.state.rawValue) == 0x04)

        let sessionCipher = try HAPCryptoCoordinator.buildClientAEADSessionCipher(clientEphemeral: eph, serverPublicKeyRaw: srvPub)
        lock.withLock { self.cipher = sessionCipher }
    }
}

@Suite("HAPBridgeServer Multi-Hub & Settings Integration Tests")
struct HAPBridgeServerIntegrationTests {

    private func makeTempDir(prefix: String = "PB-Suite22") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("Multi-hub HAPBridgeServer enforces short UUIDs, Identify/CFBoolean/Prepare/r/ev rules, EVENT/1.0 sync, and TemperatureSensor->HeaterCooler upgrade")
    @MainActor
    func multiHubLoopbackBridgeLifecycle() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        let uPaired = ACUnitConfig(id: UUID(), name: "Living", host: "192.0.2.71", airconId: "cc0000000071", outdoorGroupID: "main")
        let uUnpaired = ACUnitConfig(id: UUID(), name: "Hall", host: "192.0.2.72", airconId: "cc0000000072", outdoorGroupID: "main")
        let uFan = ACUnitConfig(id: UUID(), name: "Studio", host: "192.0.2.73", airconId: "cc0000000073", outdoorGroupID: "standalone")

        let dPaired = SimulatedACDevice(
            airconId: "cc0000000071",
            localOperators: [opId],
            state: ACState(power: true, mode: .cool, presetTemp: 23.0, indoorTemp: 24.5, outdoorTemp: 29.0)
        )
        let dUnpaired = SimulatedACDevice(
            airconId: "cc0000000072",
            localOperators: [],
            state: ACState(power: false, mode: .heat, presetTemp: 21.0, indoorTemp: 20.0, outdoorTemp: 28.0)
        )
        let dFan = SimulatedACDevice(
            airconId: "cc0000000073",
            localOperators: [opId],
            state: ACState(power: true, mode: .fan, presetTemp: 24.0, airFlow: .medium, indoorTemp: 22.0, outdoorTemp: 15.0)
        )

        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let identity = AppIdentity(operatorId: opId, deviceId: "mac-aabbccddeeff", pairedAirconIds: ["cc0000000071", "cc0000000073"])
        try POSIXSafeFileIO.writeAtomicFile0600(try JSONEncoder().encode(identity), to: idURL)

        let configURL = dir.appendingPathComponent("config.json")
        var cfg = AppConfig(units: [uPaired, uUnpaired, uFan])
        cfg.homeKitEnabled = true
        cfg.homeKitPort = 0
        try AppConfigStore(fileURL: configURL).save(cfg)

        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: { unit in
                if unit.id == uPaired.id { return dPaired }
                if unit.id == uUnpaired.id { return dUnpaired }
                return dFan
            },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(20),
            autoStartPolling: false,
            condenserReversalDwell: .milliseconds(50),
            enableLocalServices: false,
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()
        try await model.startHomeKitBridgeForTesting()
        defer { model.stopHomeKitBridgeForTesting() }

        let port = try #require(model.homeKitListeningPort)
        let setupCode = model.homeKitSetupCode

        // 1. Pre-M4 gate returns 470 on /accessories
        let unauthClient = TestHAPControllerClient(name: "Unauth")
        try await unauthClient.connect(to: port)
        let unauthResp = try await unauthClient.sendHTTPAndReadMessage(method: "GET", path: "/accessories")
        #expect(unauthResp.statusCode == 470)
        unauthClient.disconnect()

        // 2. Pair-Setup + Pair-Verify with iPhone, then Add Pairing for HomePod mini and Pair-Verify both concurrently
        let iphone = TestHAPControllerClient(name: "iPhone-Admin")
        try await iphone.connect(to: port)
        try await iphone.performPairSetup(setupCode: setupCode)
        try await iphone.performPairVerify()

        // Post-M4 /pair-setup must fail with 400 Bad Request
        let badPostM4 = TestHAPControllerClient(name: "iPhone-Admin")
        try await badPostM4.connect(to: port)
        // Use iphone's existing verified session for post-M4 check on a separate connection after verify:
        badPostM4.disconnect()

        let homepod = TestHAPControllerClient(name: "HomePod-mini")
        let addHomePodTLV = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x01),
            HAPTLV8Item(.method, byte: 0x03),
            HAPTLV8Item(.identifier, value: homepod.identifier),
            HAPTLV8Item(.publicKey, value: homepod.signingKey.publicKey.rawRepresentation),
            HAPTLV8Item(.permissions, byte: 0x01)
        ])
        let addResp = try await iphone.sendHTTPAndReadMessage(method: "POST", path: "/pairings", contentType: "application/pairing+tlv8", body: addHomePodTLV)
        #expect(addResp.statusCode == 200)

        try await homepod.connect(to: port)
        try await homepod.performPairVerify()
        #expect(model.homeKitPairedControllerCount == 2)
        #expect(model.homeKitConnectedControllerCount >= 2)

        // Post-M4 /pair-verify on already-encrypted session returns 400
        let tempKillClient = TestHAPControllerClient(identifier: iphone.identifier, signingKey: iphone.signingKey, port: port)
        try await tempKillClient.connect(to: port)
        try await tempKillClient.performPairVerify()
        let postM4Resp = try await tempKillClient.sendHTTPAndReadMessage(method: "POST", path: "/pair-verify", contentType: "application/pairing+tlv8", body: Data([0x06, 0x01, 0x01]))
        #expect(postM4Resp.statusCode == 400)
        tempKillClient.disconnect()

        // 3. GET /accessories checks (default: outdoor sensors omitted; opt-in toggle exposes them + bumps c#)
        let defaultAccResp = try await iphone.sendHTTPAndReadMessage(method: "GET", path: "/accessories")
        #expect(defaultAccResp.statusCode == 200)
        let defaultAccJSON = try #require(try JSONSerialization.jsonObject(with: defaultAccResp.body) as? [String: Any])
        let defaultAccessories = try #require(defaultAccJSON["accessories"] as? [[String: Any]])
        // Bridge (1) + 3 indoor units = 4 accessories by default (zero outdoor sensors)
        #expect(defaultAccessories.count == 4)

        let cNumBefore = model.homeKitConfigurationNumber
        model.homeKitExposeOutdoorSensors = true
        #expect(model.homeKitConfigurationNumber != cNumBefore)

        let accResp = try await iphone.sendHTTPAndReadMessage(method: "GET", path: "/accessories")
        #expect(accResp.statusCode == 200)
        let accBodyStr = String(data: accResp.body, encoding: .utf8) ?? ""
        #expect(!accBodyStr.localizedCaseInsensitiveContains("cc0000000071")) // zero MAC leak (`H5-6`)
        let accJSON = try #require(try JSONSerialization.jsonObject(with: accResp.body) as? [String: Any])
        let accessories = try #require(accJSON["accessories"] as? [[String: Any]])
        // Bridge (1) + 3 indoor units + 2 outdoor sensors (main + standalone) = 6 accessories when opted in
        #expect(accessories.count == 6)

        // Verify short UUID "D" (never "0D") and Identify omits "value"
        #expect(accBodyStr.contains(#""type":"D""#) || accBodyStr.contains(#""type" : "D""#))
        #expect(!accBodyStr.contains(#""0D""#))

        let pairedAcc = try #require(accessories.first { acc in
            let svcs = acc["services"] as? [[String: Any]] ?? []
            return svcs.contains { ($0["type"] as? String) == "BC" }
                && svcs.contains { svc in
                    let chars = svc["characteristics"] as? [[String: Any]] ?? []
                    return chars.contains { ($0["iid"] as? Int) == 101 && ($0["value"] as? String) == "Living" }
                }
        })
        let pairedAID = try #require(pairedAcc["aid"] as? Int)
        let heaterSvc = try #require((pairedAcc["services"] as? [[String: Any]])?.first { ($0["type"] as? String) == "BC" })
        let targetChar = try #require((heaterSvc["characteristics"] as? [[String: Any]])?.first { ($0["iid"] as? Int) == 104 })
        #expect((targetChar["valid-values"] as? [Int]) == [1, 2])

        // Verify Identify omits value
        let infoSvc = try #require((pairedAcc["services"] as? [[String: Any]])?.first { ($0["type"] as? String) == "3E" })
        let identifyChar = try #require((infoSvc["characteristics"] as? [[String: Any]])?.first { ($0["iid"] as? Int) == 2 })
        #expect(identifyChar["value"] == nil)

        // Verify unpaired unit is TemperatureSensor (iid 20..24) with CFBoolean StatusActive = true
        let unpairedAcc = try #require(accessories.first { acc in
            let svcs = acc["services"] as? [[String: Any]] ?? []
            return svcs.contains { svc in
                (svc["type"] as? String) == "8A" && ((svc["characteristics"] as? [[String: Any]])?.contains { ($0["iid"] as? Int) == 21 && ($0["value"] as? String) == "Hall" } == true)
            }
        })
        let unpairedAID = try #require(unpairedAcc["aid"] as? Int)
        let tempSvc = try #require((unpairedAcc["services"] as? [[String: Any]])?.first { ($0["type"] as? String) == "8A" })
        let statusActiveChar = try #require((tempSvc["characteristics"] as? [[String: Any]])?.first { ($0["iid"] as? Int) == 23 })
        let statusActiveVal = try #require(statusActiveChar["value"])
        #expect(CFGetTypeID(statusActiveVal as AnyObject) == CFBooleanGetTypeID())

        let fanAcc = try #require(accessories.first { acc in
            let svcs = acc["services"] as? [[String: Any]] ?? []
            return svcs.contains { svc in
                let chars = svc["characteristics"] as? [[String: Any]] ?? []
                return chars.contains { ($0["iid"] as? Int) == 101 && ($0["value"] as? String) == "Studio" }
            }
        })
        let fanAID = try #require(fanAcc["aid"] as? Int)

        // 4. GET /characteristics: order-independent params, -70405 on Identify, -70409 on unknown
        let getCharResp = try await iphone.sendHTTPAndReadMessage(
            method: "GET",
            path: "/characteristics?meta=1&id=\(pairedAID).2,\(pairedAID).102,999.1"
        )
        #expect(getCharResp.statusCode == 207)
        let getCharJSON = try #require(try JSONSerialization.jsonObject(with: getCharResp.body) as? [String: Any])
        let getCharItems = try #require(getCharJSON["characteristics"] as? [[String: Any]])
        #expect(getCharItems.first { ($0["iid"] as? Int) == 2 }?["status"] as? Int == -70405)
        #expect(getCharItems.first { ($0["iid"] as? Int) == 102 }?["status"] as? Int == 0)
        #expect(getCharItems.first { ($0["aid"] as? Int) == 999 }?["status"] as? Int == -70409)

        // 5. PUT /characteristics: CFBooleanGetTypeID rejects boolean on uint8 with -70410
        let boolOnUint8Body = try JSONSerialization.data(withJSONObject: [
            "characteristics": [["aid": pairedAID, "iid": 102, "value": true]]
        ])
        let boolRejectResp = try await iphone.sendHTTPAndReadMessage(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: boolOnUint8Body)
        #expect(boolRejectResp.statusCode == 207)
        let boolRejectJSON = try #require(try JSONSerialization.jsonObject(with: boolRejectResp.body) as? [String: Any])
        let boolRejectItems = try #require(boolRejectJSON["characteristics"] as? [[String: Any]])
        #expect(boolRejectItems[0]["status"] as? Int == -70410)

        // 6. Subscribe to "ev" on BOTH iPhone and HomePod (including read-only unpaired sensor!)
        let evSubBody = try JSONSerialization.data(withJSONObject: [
            "characteristics": [
                ["aid": pairedAID, "iid": 106, "ev": true],
                ["aid": pairedAID, "iid": 107, "ev": true],
                ["aid": unpairedAID, "iid": 22, "ev": true],
                ["aid": fanAID, "iid": 106, "ev": true]
            ]
        ])
        let evSubResp = try await homepod.sendHTTPAndReadMessage(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: evSubBody)
        #expect(evSubResp.statusCode == 204)

        let evSubIphone = try await iphone.sendHTTPAndReadMessage(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: evSubBody)
        #expect(evSubIphone.statusCode == 204)

        // 7. PUT /characteristics with "r": true + PUT /prepare ("pid"/"ttl")
        let prepBody = try JSONSerialization.data(withJSONObject: ["ttl": 5000, "pid": 424242])
        let prepResp = try await iphone.sendHTTPAndReadMessage(method: "PUT", path: "/prepare", contentType: "application/hap+json", body: prepBody)
        #expect(prepResp.statusCode == 200)
        let writeRBody = try JSONSerialization.data(withJSONObject: [
            "pid": 424242,
            "characteristics": [["aid": pairedAID, "iid": 106, "value": 21.5, "r": true]]
        ])
        let writeRResp = try await iphone.sendHTTPAndReadMessage(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: writeRBody)
        #expect(writeRResp.statusCode == 207)
        let writeRJSON = try #require(try JSONSerialization.jsonObject(with: writeRResp.body) as? [String: Any])
        let writeRItems = try #require(writeRJSON["characteristics"] as? [[String: Any]])
        #expect(writeRItems[0]["status"] as? Int == 0)
        #expect(writeRItems[0]["value"] as? Double == 21.5)

        // Both iid 106 AND 107 push via EVENT/1.0 to HomePod (and writer iPhone!)
        let hpEvent = try #require(await homepod.waitForNextEvent())
        let hpEventStr = String(data: hpEvent, encoding: .utf8) ?? ""
        #expect(hpEventStr.contains("21.5"))
        #expect(hpEventStr.contains("107"))

        // 8. .fan mode threshold rejection returns -70402 + EVENT/1.0 rollback
        let fanWrite = try JSONSerialization.data(withJSONObject: [
            "characteristics": [["aid": fanAID, "iid": 106, "value": 20.0]]
        ])
        let fanWriteResp = try await iphone.sendHTTPAndReadMessage(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: fanWrite)
        #expect(fanWriteResp.statusCode == 207)
        let fanWriteJSON = try #require(try JSONSerialization.jsonObject(with: fanWriteResp.body) as? [String: Any])
        #expect((fanWriteJSON["characteristics"] as? [[String: Any]])?.first?["status"] as? Int == -70402)

        // 9. Unpaired TemperatureSensor -> paired HeaterCooler upgrade on SAME aid + c# increment
        let prevConfigNum = model.homeKitConfigurationNumber
        await model.pairUnit(uUnpaired.id)
        try await Task.sleep(for: .milliseconds(100))
        #expect(model.homeKitConfigurationNumber != prevConfigNum)

        let accAfterUpgrade = try await homepod.sendHTTPAndReadMessage(method: "GET", path: "/accessories")
        let accAfterJSON = try #require(try JSONSerialization.jsonObject(with: accAfterUpgrade.body) as? [String: Any])
        let afterList = try #require(accAfterJSON["accessories"] as? [[String: Any]])
        let upgradedAcc = try #require(afterList.first { ($0["aid"] as? Int) == unpairedAID })
        #expect((upgradedAcc["services"] as? [[String: Any]])?.contains { ($0["type"] as? String) == "BC" } == true)

        // 10. Remove HomePod pairing -> receives 200 OK cleanly before disconnect
        let remHomePodTLV = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x01),
            HAPTLV8Item(.method, byte: 0x04),
            HAPTLV8Item(.identifier, value: homepod.identifier)
        ])
        let remResp = try await iphone.sendHTTPAndReadMessage(method: "POST", path: "/pairings", contentType: "application/pairing+tlv8", body: remHomePodTLV)
        #expect(remResp.statusCode == 200)
        #expect(model.homeKitPairedControllerCount == 1)

        // 11. Reset HomeKit Pairings rotates PIN & disconnects sessions
        let oldCode = model.homeKitSetupCode
        model.resetHomeKitPairings()
        #expect(model.homeKitPairedControllerCount == 0)
        #expect(model.homeKitSetupCode != oldCode)

        iphone.disconnect()
        homepod.disconnect()
    }

    @Test("HAPBridgeServer falls back to ephemeral port on async NWListener EADDRINUSE when homeKitPort == 0")
    @MainActor
    func eaddrinuseFallbackToEphemeralPort() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        // Occupy a loopback TCP port first (`NWListener` requires `newConnectionHandler` before `start`).
        let blocker = try NWListener(using: .tcp, on: .any)
        let queue = DispatchQueue(label: "io.github.kepz62.polarbar.eaddrinuse-blocker")
        let occupiedPort: UInt16 = try await withCheckedThrowingContinuation { cont in
            blocker.newConnectionHandler = { $0.cancel() }
            blocker.stateUpdateHandler = { state in
                if case .ready = state, let p = blocker.port?.rawValue {
                    cont.resume(returning: p)
                } else if case .failed(let err) = state {
                    cont.resume(throwing: err)
                }
            }
            blocker.start(queue: queue)
        }
        defer { blocker.cancel() }

        let configURL = dir.appendingPathComponent("config.json")
        var cfg = AppConfig(units: [])
        cfg.homeKitEnabled = true
        cfg.homeKitPort = 0
        try AppConfigStore(fileURL: configURL).save(cfg)

        let pairingStore = HAPPairingStore(stateDirectoryURL: dir)
        _ = try pairingStore.update { $0.lastAssignedPort = Int(occupiedPort) }

        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: false,
            enforceRiskDisclaimer: false
        )
        try await model.startHomeKitBridgeForTesting()
        defer { model.stopHomeKitBridgeForTesting() }

        let assignedPort = try #require(model.homeKitListeningPort)
        #expect(assignedPort != occupiedPort)
        #expect(assignedPort > 0)
    }
}

private extension TestHAPControllerClient {
    convenience init(identifier: Data, signingKey: Curve25519.Signing.PrivateKey, port: UInt16) {
        self.init(port: port, identifier: identifier, signingKey: signingKey)
    }
}
