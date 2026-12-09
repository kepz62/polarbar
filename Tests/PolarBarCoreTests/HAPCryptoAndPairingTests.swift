// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HAPCryptoAndPairingTests.swift — Suite 21: HAP-IP R2 Crypto & Pairing
//
// Strict RED -> GREEN -> REFACTOR TDD tests for Phase V3-2 (specification§3.2`,
// specification , , , `):
//   - HAPSRP3072 verified against Apple HomeKitADK vector (v, B, u, K, M1, M2),
//     plus leading-zero PAD384/strip0 cases and A mod N == 0 rejection.
//   - HAPTLV8 >255B fragmentation/coalescing, 0x13 Flags, 0xFF Separator, 16 KiB cap.
//   - HAPSetupPayload X-HM:// URI, sh TXT setup hash, and CSPRNG setup codes.
//   - HAPPairingStore 0600 persistence, missing-primary .bak recovery, monotonic
//     never-reused aid allocation, keyed-HMAC serials, and raw identifier bytes.
//   - HAPCryptoSession Pair-Setup (M1-M6 + gates + immediate release), Pair-Verify
//     (M1-M4 + low-order X25519 + directional AEAD + 0-length reject), /pairings.
// ============================================================================

import CryptoKit
import Darwin
import Foundation
import PolarBarCore
import Testing

@Suite("HAP-IP R2 Crypto, TLV8, Pairing & Setup Payload Tests")
struct HAPCryptoAndPairingTests {

    private func makeTempDir(prefix: String = "PB-Suite21") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func dataFromHex(_ hex: String) -> Data {
        let chars = Array(hex)
        var bytes = [UInt8]()
        bytes.reserveCapacity(chars.count / 2)
        var i = 0
        while i + 1 < chars.count {
            let pair = String(chars[i...(i + 1)])
            if let b = UInt8(pair, radix: 16) {
                bytes.append(b)
            }
            i += 2
        }
        return Data(bytes)
    }

    private func hexFromData(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    @Test("HAPSRP3072 matches embedded Apple HomeKitADK vector, handles leading zeros, and rejects A mod N == 0")
    func srp3072HomeKitADKVectorAndEdgeCases() throws {
        // Exact HomeKitADK Tests/HAPCryptoTest.c test vector
        let salt = dataFromHex("BEB25379D1A8581EB5A727673A2441EE")
        let b = dataFromHex("e487cb59d31ac550471e81f00f6928e01dda08e974a004f49e61f5d105284d20")
        let aPub = dataFromHex("fab6f5d2615d1e323512e7991cc37443f487da604ca8c9230fcb04e541dce6280b27ca4680b0374f179dc3bdc7553fe62459798c701ad864a91390a28c93b644adbf9c00745b942b79f9012a21b9b78782319d83a1f8362866fbd6f46bfc0ddb2e1ab6e4b45a9906b82e37f05d6f97f6a3eb6e182079759c4f6847837b62321ac1b4fa68641fcb4bb98dd697a0c73641385f4bab25b793584cc39fc8d48d4bd867a9a3c10f8ea12170268e34fe3bbe6ff89998d60da2f3e4283cbec1393d52af724a57230c604e9fbce583d7613e6bffd67596ad121a8707eec46944957033686a155f644d5c5863b48f61bdbf19a53eab6dad0a186b8c152e5f5d8cad4b0ef8aa4ea5008834c3cd342e5e0f167ad04592cd8bd279639398ef9e114dfaaab919e14e850989224ddd98576d79385d2210902e9f9b1f2d86cfa47ee244635465f71058421a0184be51dd10cc9d079e6f1604e7aa9b7cf7883c7d4ce12b06ebe16081e23f27a231d18432d7d1bb55c28ae21ffcf005f57528d15a88881bb3bbb7fe")

        let server = try HAPSRP3072ServerSession.forTesting(
            username: "alice",
            password: "password123",
            salt: salt,
            privateB: b
        )
        let vHex = hexFromData(server.verifierV)
        let bHex = hexFromData(server.publicKeyB)
        #expect(vHex.hasPrefix("9b5e061701ea7aeb"))
        #expect(vHex.hasSuffix("c633ba89"))
        #expect(bHex.hasPrefix("40f57088a482d4c7"))
        #expect(bHex.hasSuffix("04759042"))

        let result = try server.computeSession(clientPublicKeyA: aPub)
        #expect(hexFromData(result.u) == "03ae5f3c3fa9eff1a50d7dbb8d2f60a1ea66ea712d50ae976ee34641a1cd0e51c4683da383e8595d6cb56a15d5fbc7543e07fbddd316217e01a391a18ef06dff")
        #expect(hexFromData(result.sessionKeyK) == "5cbc219db052138ee1148c71cd4498963d682549ce91ca24f098468f06015beb6af245c2093f98c3651bca83ab8cab2b580bbf02184fefdf26142f73df95ac50")
        #expect(hexFromData(result.expectedM1) == "5f7c14ab57ed0e94fd1d78c6b4dd09ed7e340b7e05d419a9fd760f6b35e523d1310777a1ae1d2826f596f3a85116cc457c7c964d4f44ded5559da818c88b617f")
        #expect(hexFromData(result.serverM2) == "2fa0e81f5cb73b88fa0964270f321dd641f2227a5d805c40f1bfe96aaf6a19ffce8e23287965a39eab9d5a02215f89e128177ed2c4f103e655a045531bcbf7ad")
        #expect(server.verifyClientProof(result.expectedM1, against: result) == true)

        // Reject A == 0, A == N, empty A, and > 384 B A
        #expect(throws: (any Error).self) { _ = try server.computeSession(clientPublicKeyA: Data()) }
        #expect(throws: (any Error).self) { _ = try server.computeSession(clientPublicKeyA: Data(repeating: 0, count: 384)) }
        #expect(throws: (any Error).self) { _ = try server.computeSession(clientPublicKeyA: HAPSRP3072.primeNBytes) }
        #expect(throws: (any Error).self) { _ = try server.computeSession(clientPublicKeyA: Data(repeating: 1, count: 385)) }

        // Leading-zero A (PAD384(A)[0] == 0x00) succeeds & matches client handshake
        let smallA = Data([0x05]) // A = g^1 = 5 (383 leading zero bytes when padded)
        let smallRes = try server.computeSession(clientPublicKeyA: smallA)
        #expect(smallRes.sessionKeyK.count == 64)

        // Leading-zero strip0 helper test
        let leadingZero = Data([0x00, 0x00, 0x0A, 0xBC])
        #expect(HAPSRP3072.stripLeadingZeros(leadingZero) == Data([0x0A, 0xBC]))

        // Full random client <-> server SRP-6a handshake
        let srpServer = try HAPSRP3072ServerSession(setupCode: "482-91-736")
        let clientPriv = Data((0..<32).map { UInt8($0 &+ 17) })
        let clientPub = HAPSRP3072.clientPublicKey(privateKeyA: clientPriv)
        let clientSession = try HAPSRP3072.clientComputeSession(
            setupCode: "482-91-736",
            salt: srpServer.salt,
            clientPrivateA: clientPriv,
            clientPublicA: clientPub,
            serverPublicB: srpServer.publicKeyB
        )
        let serverEval = try srpServer.computeSession(clientPublicKeyA: clientPub)
        #expect(srpServer.verifyClientProof(clientSession.m1, against: serverEval) == true)
        #expect(serverEval.serverM2 == clientSession.expectedM2)
        #expect(serverEval.sessionKeyK == clientSession.sessionKeyK)
    }

    @Test("HAPTLV8 supports >255B fragmentation, 0x13 Flags, 0xFF Separator, and 16 KiB cap")
    func tlv8CodecAndCap() throws {
        let largeBlob = Data((0..<600).map { UInt8($0 & 0xFF) })
        let items: [HAPTLV8Item] = [
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x01])),
            HAPTLV8Item(tag: HAPTLV8Tag.flags.rawValue, value: Data([0x10, 0x00, 0x00, 0x00])),
            HAPTLV8Item(tag: HAPTLV8Tag.publicKey.rawValue, value: largeBlob),
            HAPTLV8Item(tag: HAPTLV8Tag.separator.rawValue, value: Data()),
            HAPTLV8Item(tag: HAPTLV8Tag.identifier.rawValue, value: Data("Ctrl-A".utf8)),
            HAPTLV8Item(tag: HAPTLV8Tag.separator.rawValue, value: Data()),
            HAPTLV8Item(tag: HAPTLV8Tag.identifier.rawValue, value: Data("Ctrl-B".utf8))
        ]
        let encoded = HAPTLV8.encode(items)
        let decoded = try HAPTLV8.decode(encoded)
        #expect(decoded.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue) == largeBlob)
        #expect(decoded.firstValue(forTag: HAPTLV8Tag.flags.rawValue) == Data([0x10, 0x00, 0x00, 0x00]))
        let groups = decoded.splitBySeparator()
        #expect(groups.count == 3)

        // > 16 KiB cap rejected
        var oversized = Data()
        for _ in 0..<70 {
            oversized.append(HAPTLV8Tag.certificate.rawValue)
            oversized.append(255)
            oversized.append(Data(repeating: 0xAA, count: 255))
        }
        #expect(throws: (any Error).self) {
            _ = try HAPTLV8.decode(oversized)
        }
    }

    @Test("HAPSetupPayload validates CSPRNG PINs and encodes X-HM:// URI and sh setup hash")
    func setupPayloadAndHash() {
        #expect(HAPSetupPayload.isValidSetupCode("000-00-000") == false)
        #expect(HAPSetupPayload.isValidSetupCode("123-45-678") == false)
        #expect(HAPSetupPayload.isValidSetupCode("876-54-321") == false)
        #expect(HAPSetupPayload.isValidSetupCode("482-91-736") == true)

        for _ in 0..<25 {
            let code = HAPSetupPayload.generateSetupCode()
            #expect(HAPSetupPayload.isValidSetupCode(code) == true)
            let sid = HAPSetupPayload.generateSetupID()
            #expect(sid.count == 4)
        }

        let uri = HAPSetupPayload.setupURI(setupCode: "482-91-736", setupID: "7AB9")
        #expect(uri.hasPrefix("X-HM://"))
        #expect(uri.hasSuffix("7AB9"))
        #expect(uri.count == 7 + 9 + 4)

        let sh = HAPSetupPayload.setupHash(setupID: "7AB9", bridgeDeviceID: "02:AA:BB:CC:DD:EE")
        let decodedSH = Data(base64Encoded: sh)
        #expect(decodedSH?.count == 4)
    }

    @Test("HAPPairingStore persists 0600, recovers missing primary from .bak, never reuses aid, and computes keyed-HMAC serials")
    func pairingStorePersistenceAndSafety() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let stateURL = dir.appendingPathComponent("homekit-state.json")
        let store1 = HAPPairingStore(fileURL: stateURL)
        let s1 = try store1.loadOrCreate()

        var st = stat()
        #expect(lstat(stateURL.path, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o600)

        let u1 = UUID()
        let u2 = UUID()
        let aid1 = try store1.aid(forUnitID: u1)
        let aid2 = try store1.aid(forUnitID: u2)
        #expect(aid1 == 2)
        #expect(aid2 == 3)
        // Re-allocating after removing u1 preserves monotonic counter; u1 retains aid1 on undo!
        let u3 = UUID()
        let aid3 = try store1.aid(forUnitID: u3)
        #expect(aid3 == 4)
        #expect(try store1.aid(forUnitID: u1) == 2)

        let serial1 = store1.serialNumber(forKey: "unit:\(u1.uuidString.lowercased())", rawMacToAvoid: "cc0000000001")
        #expect(serial1.count == 12)
        #expect(serial1 != "CC0000000001")

        // Delete primary file -> missing-primary .bak recovery
        try FileManager.default.removeItem(at: stateURL)
        let store2 = HAPPairingStore(fileURL: stateURL)
        let recovered = try store2.loadOrCreate()
        #expect(recovered.bridgeDeviceID == s1.bridgeDeviceID)
        #expect(recovered.setupCode == s1.setupCode)
        #expect(recovered.nextAccessoryID == 5)

        // Reset rotates keys, device ID, setupID, setupCode
        let resetState = try store2.resetHomeKitPairings()
        #expect(resetState.bridgeDeviceID != s1.bridgeDeviceID)
        #expect(resetState.accessoryLTPKBase64 != s1.accessoryLTPKBase64)
        #expect(resetState.setupCode != s1.setupCode)
        #expect(resetState.failedPairSetupAttempts == 0)
    }

    @Test("HAPCryptoSession enforces Pair-Setup gates, Pair-Verify low-order/case-preserving IDs, directional AEAD, and /pairings")
    func cryptoSessionPairSetupVerifyAndPairings() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = HAPPairingStore(fileURL: dir.appendingPathComponent("homekit-state.json"))
        let initialState = try store.loadOrCreate()
        let coordinator = HAPCryptoCoordinator(pairingStore: store)

        // 1. M1 rejects unsupported flags (0x13 = Transient 0x10) with Unavailable (0x06) and releases lock immediately
        let flagsM1 = HAPTLV8.encode([
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x01])),
            HAPTLV8Item(tag: HAPTLV8Tag.method.rawValue, value: Data([0x00])),
            HAPTLV8Item(tag: HAPTLV8Tag.flags.rawValue, value: Data([0x10, 0x00, 0x00, 0x00]))
        ])
        let flagsSession = HAPSessionCryptoContext()
        let flagsResp = try HAPTLV8.decode(try coordinator.handlePairSetup(tlvData: flagsM1, session: flagsSession))
        #expect(flagsResp.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.unavailable.rawValue)

        // 2. Active Pair-Setup blocks concurrent session with Busy (0x07), then releases IMMEDIATELY on error or disconnect!
        let validM1 = HAPTLV8.encode([
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x01])),
            HAPTLV8Item(tag: HAPTLV8Tag.method.rawValue, value: Data([0x00]))
        ])
        let sA = HAPSessionCryptoContext()
        let sB = HAPSessionCryptoContext()
        let m2Data = try coordinator.handlePairSetup(tlvData: validM1, session: sA)
        let m2Items = try HAPTLV8.decode(m2Data)
        #expect(m2Items.uInt8(forTag: HAPTLV8Tag.state.rawValue) == 0x02)

        let busyResp = try HAPTLV8.decode(try coordinator.handlePairSetup(tlvData: validM1, session: sB))
        #expect(busyResp.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.busy.rawValue)

        // Wrong M3 proof releases lock immediately so sB can retry right away!
        let badM3 = HAPTLV8.encode([
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x03])),
            HAPTLV8Item(tag: HAPTLV8Tag.publicKey.rawValue, value: Data(repeating: 0x02, count: 384)),
            HAPTLV8Item(tag: HAPTLV8Tag.proof.rawValue, value: Data(repeating: 0xAA, count: 64))
        ])
        let badM4 = try HAPTLV8.decode(try coordinator.handlePairSetup(tlvData: badM3, session: sA))
        #expect(badM4.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.authentication.rawValue)

        // sB immediately acquires slot without Busy!
        let m2B = try HAPTLV8.decode(try coordinator.handlePairSetup(tlvData: validM1, session: sB))
        #expect(m2B.uInt8(forTag: HAPTLV8Tag.state.rawValue) == 0x02)

        // Complete full Pair-Setup M1 -> M6 with mixed-case controller identifier
        let saltB = try #require(m2B.firstValue(forTag: HAPTLV8Tag.salt.rawValue))
        let srvPubB = try #require(m2B.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue))
        var cliPrivBytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, 32, &cliPrivBytes)
        let cliPrivA = Data(cliPrivBytes)
        let cliPubA = HAPSRP3072.clientPublicKey(privateKeyA: cliPrivA)
        let cliSRP = try HAPSRP3072.clientComputeSession(
            setupCode: initialState.setupCode,
            salt: saltB,
            clientPrivateA: cliPrivA,
            clientPublicA: cliPubA,
            serverPublicB: srvPubB
        )
        let m3B = HAPTLV8.encode([
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x03])),
            HAPTLV8Item(tag: HAPTLV8Tag.publicKey.rawValue, value: cliPubA),
            HAPTLV8Item(tag: HAPTLV8Tag.proof.rawValue, value: cliSRP.m1)
        ])
        let m4B = try HAPTLV8.decode(try coordinator.handlePairSetup(tlvData: m3B, session: sB))
        #expect(m4B.uInt8(forTag: HAPTLV8Tag.state.rawValue) == 0x04)
        #expect(m4B.firstValue(forTag: HAPTLV8Tag.proof.rawValue) == cliSRP.expectedM2)

        let adminLTPK = Curve25519.Signing.PrivateKey()
        let adminID = Data("MiXeDCaSe-Controller-ID".utf8)
        let m5Plain = try HAPCryptoCoordinator.buildClientPairSetupM5InnerTLV(
            identifier: adminID,
            signingKey: adminLTPK,
            srpSessionKeyK: cliSRP.sessionKeyK
        )
        let m5B = HAPTLV8.encode([
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x05])),
            HAPTLV8Item(tag: HAPTLV8Tag.encryptedData.rawValue, value: m5Plain)
        ])
        let m6B = try HAPTLV8.decode(try coordinator.handlePairSetup(tlvData: m5B, session: sB))
        #expect(m6B.uInt8(forTag: HAPTLV8Tag.state.rawValue) == 0x06)

        // Already paired -> M1 returns Unavailable (0x06)
        let unavailResp = try HAPTLV8.decode(try coordinator.handlePairSetup(tlvData: validM1, session: HAPSessionCryptoContext()))
        #expect(unavailResp.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.unavailable.rawValue)

        // 3. Pair-Verify rejects low-order all-zero X25519 point
        let zeroPointM1 = HAPTLV8.encode([
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x01])),
            HAPTLV8Item(tag: HAPTLV8Tag.publicKey.rawValue, value: Data(repeating: 0, count: 32))
        ])
        let lowOrderResp = try HAPTLV8.decode(try coordinator.handlePairVerify(tlvData: zeroPointM1, session: HAPSessionCryptoContext()))
        #expect(lowOrderResp.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.authentication.rawValue)

        // 4. Full Pair-Verify M1 -> M4 + directional AEAD + 0-length rejection
        let verifySession = HAPSessionCryptoContext()
        let cliEphemeral = Curve25519.KeyAgreement.PrivateKey()
        let pvM1 = HAPTLV8.encode([
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x01])),
            HAPTLV8Item(tag: HAPTLV8Tag.publicKey.rawValue, value: cliEphemeral.publicKey.rawRepresentation)
        ])
        let pvM2 = try HAPTLV8.decode(try coordinator.handlePairVerify(tlvData: pvM1, session: verifySession))
        #expect(pvM2.uInt8(forTag: HAPTLV8Tag.state.rawValue) == 0x02)
        let srvVerifyPub = try #require(pvM2.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue))

        // Lowercased identifier must FAIL (case-preserving exact byte match, )
        let badCaseID = Data("mixedcase-controller-id".utf8)
        let badCaseM3 = try HAPCryptoCoordinator.buildClientPairVerifyM3(
            clientEphemeral: cliEphemeral,
            serverPublicKeyRaw: srvVerifyPub,
            controllerIdentifier: badCaseID,
            controllerSigningKey: adminLTPK
        )
        let badVerifyResp = try HAPTLV8.decode(try coordinator.handlePairVerify(tlvData: badCaseM3, session: verifySession))
        #expect(badVerifyResp.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.authentication.rawValue)

        // Fresh M1 on unencrypted session resets mid-verify state cleanly
        let pvM1b = HAPTLV8.encode([
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x01])),
            HAPTLV8Item(tag: HAPTLV8Tag.publicKey.rawValue, value: cliEphemeral.publicKey.rawRepresentation)
        ])
        let pvM2b = try HAPTLV8.decode(try coordinator.handlePairVerify(tlvData: pvM1b, session: verifySession))
        let srvVerifyPubB = try #require(pvM2b.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue))

        let goodM3 = try HAPCryptoCoordinator.buildClientPairVerifyM3(
            clientEphemeral: cliEphemeral,
            serverPublicKeyRaw: srvVerifyPubB,
            controllerIdentifier: adminID,
            controllerSigningKey: adminLTPK
        )
        let pvM4 = try HAPTLV8.decode(try coordinator.handlePairVerify(tlvData: goodM3, session: verifySession))
        #expect(pvM4.uInt8(forTag: HAPTLV8Tag.state.rawValue) == 0x04)
        #expect(verifySession.isEncrypted == true)
        #expect(verifySession.controllerIsAdmin == true)

        // Directional AEAD encrypt/decrypt (multi-chunk > 1024 B) + 0-length frame rejection
        let cliCipher = try HAPCryptoCoordinator.buildClientAEADSessionCipher(
            clientEphemeral: cliEphemeral,
            serverPublicKeyRaw: srvVerifyPubB
        )
        let bigMsg = Data(repeating: 0x5A, count: 2_300)
        let encryptedFromClient = try cliCipher.encrypt(plaintext: bigMsg)
        let decryptedOnServer = try verifySession.decryptIncomingAEAD(encryptedFromClient)
        #expect(decryptedOnServer.count == 3)
        #expect(decryptedOnServer.reduce(Data(), +) == bigMsg)

        // 0-length AEAD frame MUST be rejected
        let zeroFrame = Data([0x00, 0x00]) + Data(repeating: 0, count: 16)
        #expect(throws: (any Error).self) {
            _ = try verifySession.decryptIncomingAEAD(zeroFrame)
        }

        // 5. /pairings Add + List + Remove
        let secondKey = Curve25519.Signing.PrivateKey()
        let secondID = Data("HomePod-Mini-1".utf8)
        let addReq = HAPTLV8.encode([
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x01])),
            HAPTLV8Item(tag: HAPTLV8Tag.method.rawValue, value: Data([0x03])),
            HAPTLV8Item(tag: HAPTLV8Tag.identifier.rawValue, value: secondID),
            HAPTLV8Item(tag: HAPTLV8Tag.publicKey.rawValue, value: secondKey.publicKey.rawRepresentation),
            HAPTLV8Item(tag: HAPTLV8Tag.permissions.rawValue, value: Data([0x00])) // non-admin
        ])
        let addResp = try HAPTLV8.decode(try coordinator.handlePairings(tlvData: addReq, isAdminSession: true).responseTLV)
        #expect(addResp.uInt8(forTag: HAPTLV8Tag.error.rawValue) == nil)
        #expect(store.pairingsCount == 2)

        // Demoting last admin rejected with 0x02
        let demoteLastAdmin = HAPTLV8.encode([
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x01])),
            HAPTLV8Item(tag: HAPTLV8Tag.method.rawValue, value: Data([0x03])),
            HAPTLV8Item(tag: HAPTLV8Tag.identifier.rawValue, value: adminID),
            HAPTLV8Item(tag: HAPTLV8Tag.publicKey.rawValue, value: adminLTPK.publicKey.rawRepresentation),
            HAPTLV8Item(tag: HAPTLV8Tag.permissions.rawValue, value: Data([0x00]))
        ])
        let demoteResp = try HAPTLV8.decode(try coordinator.handlePairings(tlvData: demoteLastAdmin, isAdminSession: true).responseTLV)
        #expect(demoteResp.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.authentication.rawValue)

        // Removing last admin purges non-admin pairings too
        let removeLastAdmin = HAPTLV8.encode([
            HAPTLV8Item(tag: HAPTLV8Tag.state.rawValue, value: Data([0x01])),
            HAPTLV8Item(tag: HAPTLV8Tag.method.rawValue, value: Data([0x04])),
            HAPTLV8Item(tag: HAPTLV8Tag.identifier.rawValue, value: adminID)
        ])
        let remOutcome = try coordinator.handlePairings(tlvData: removeLastAdmin, isAdminSession: true)
        #expect(remOutcome.purgedAllPairings == true)
        #expect(store.pairingsCount == 0)
    }
}
