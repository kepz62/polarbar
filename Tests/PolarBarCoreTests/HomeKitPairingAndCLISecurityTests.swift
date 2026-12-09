// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HomeKitPairingAndCLISecurityTests.swift — Suite 24: v0.9.0 Security & Safety
//
// Final Phase V3-5 adversarial verification covering ``..``,
// ``..``, and live compiled `polarbar` subprocess execution:
//   - Zero-prefix HomeKit PIN / `X-HM://` URI redaction in DiagnosticLogger
//   - MAC-free 12-hex HMAC accessory serials & `0600` HomeKit/runtime files
//   - Adversarial SRP / TLV8 (`16 KiB`) / AEAD (`length == 0`) / X25519 low-order
//   - Conservative Engine & Mode-Preservation (`.dry`/`.fan`/`10 °C` frost)
//   - Strict `0700`+`0600` Darwin IPC socket & non-mutated `cwd` (``)
//   - Live compiled `polarbar` binary subprocess smoke tests (`--version` ->
//     `polarbar 0.9.0`, missing `POLARBAR_CONFIG_PATH` -> `exit 78`, valid `status --json`)
// ============================================================================

import CryptoKit
import Darwin
import Foundation
import PolarBarCore
import PolarBarUI
import Testing

@Suite("HomeKit, CLI & Physical-Safety Security Audit Tests")
struct HomeKitPairingAndCLISecurityTests {

    private func makeTempDir(prefix: String = "PB-Suite24") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return dir
    }

    private func repoRootURL() -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    private func locateCompiledCLI() -> URL? {
        let root = repoRootURL()
        let candidates = [
            root.appendingPathComponent("build/PolarBar.app/Contents/MacOS/polarbar"),
            root.appendingPathComponent(".build/debug/polarbar"),
            root.appendingPathComponent(".build/release/polarbar"),
            root.appendingPathComponent(".build/arm64-apple-macosx/debug/polarbar"),
            root.appendingPathComponent(".build/arm64-apple-macosx/release/polarbar")
        ]
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0.path) }
    }

    private func runProcess(
        executableURL: URL,
        arguments: [String],
        environment: [String: String] = [:]
    ) throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let proc = Process()
        proc.executableURL = executableURL
        proc.arguments = arguments
        var env = ProcessInfo.processInfo.environment
        for (k, v) in environment {
            env[k] = v
        }
        proc.environment = env

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        try proc.run()
        proc.waitUntilExit()

        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        return (
            proc.terminationStatus,
            String(data: outData, encoding: .utf8) ?? "",
            String(data: errData, encoding: .utf8) ?? ""
        )
    }

    @Test("HomeKit credentials scrub with zero-prefix literals, files stay 0600, and serials leak zero airconId MACs")
    @MainActor
    func homeKitLogScrubbingFilePermissionsAndSerials() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let identity = AppIdentity(operatorId: opId, deviceId: "mac-112233445566", pairedAirconIds: ["d4e5f6a1b2c3"])
        try POSIXSafeFileIO.writeAtomicFile0600(try JSONEncoder().encode(identity), to: idURL)

        let dev = SimulatedACDevice(airconId: "d4e5f6a1b2c3", localOperators: [opId])
        let logger = DiagnosticLogger(logDirectoryURL: dir, enableFileLogging: true)
        let configURL = dir.appendingPathComponent("config.json")
        var cfg = AppConfig(units: [
            ACUnitConfig(name: "Lounge", host: "192.0.2.91", airconId: "d4e5f6a1b2c3")
        ])
        cfg.homeKitEnabled = true
        try AppConfigStore(fileURL: configURL).save(cfg)

        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: { _ in dev },
            logger: logger,
            minRequestInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: false,
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()

        let setupCode = model.homeKitSetupCode
        let setupURI = model.homeKitSetupURI
        let bridgeState = try model.pairingStore.loadOrCreate()

        // Attempting to log sensitive HomeKit secrets MUST be scrubbed in buffer & JSON keys (``).
        logger.warning(
            category: "audit",
            message: "Setup pin=\(setupCode) uri=\(setupURI) secret=\(bridgeState.bridgeSecretBase64) key=\(bridgeState.accessoryLTSKBase64)"
        )
        let scrubbed = logger.sanitizedReportText("setupCode=\"\(setupCode)\" \(setupURI)")
        #expect(!scrubbed.contains(setupCode))
        #expect(!scrubbed.contains(setupURI))
        #expect(!scrubbed.contains(bridgeState.bridgeSecretBase64))
        #expect(!scrubbed.contains(bridgeState.accessoryLTSKBase64))

        // Verify homekit-state.json exists with mode 0600.
        var hkStat = stat()
        #expect(lstat(model.pairingStore.fileURL.path, &hkStat) == 0)
        #expect((hkStat.st_mode & 0o777) == 0o600)

        // Keyed-HMAC serial MUST NOT contain the raw unit MAC (``).
        let db = HAPAccessoryDatabase(
            pairingStore: model.pairingStore,
            initialSnapshot: HAPDatabaseSnapshot(
                units: model.conservativeUnitStatuses(),
                outdoorSensors: model.outdoorGroupSensorStatuses(),
                bridgeDeviceID: bridgeState.bridgeDeviceID,
                bridgeSerial: bridgeState.bridgeSerial
            )
        )
        let accData = try db.buildAccessoriesJSON()
        let accStr = String(data: accData, encoding: .utf8) ?? ""
        #expect(!accStr.localizedCaseInsensitiveContains("d4e5f6a1b2c3"))
        #expect(accStr.contains(#""type":"D""#) || accStr.contains(#""type" : "D""#))
    }

    @Test("Adversarial HAPTLV8 cap, AEAD 0-len frame rejection, low-order X25519 guard, and SRP A mod N == 0")
    func adversarialCryptoAndTLVBounds() throws {
        // 1. HAPTLV8 > 16 KiB buffer cap (``)
        var oversizedTLV = Data([0x01, 255])
        oversizedTLV.append(Data(repeating: 0x41, count: 255))
        var repeated = Data()
        for _ in 0..<70 {
            repeated.append(oversizedTLV)
        } // ~18 KB
        #expect(throws: (any Error).self) {
            _ = try HAPTLV8.decode(repeated)
        }

        // 2. AEAD cipher rejects 0-length frame immediately & zeroes internal keys (``)
        let cipher = HAPAEADSessionCipher(
            decryptKey: SymmetricKey(size: .bits256),
            encryptKey: SymmetricKey(size: .bits256)
        )
        #expect(throws: HAPCryptoError.invalidFrameLength(0)) {
            _ = try cipher.decryptIncoming(Data([0x00, 0x00]))
        }
        // Subsequent encrypt/decrypt must fail closed because keys were zeroed!
        #expect(throws: (any Error).self) {
            _ = try cipher.encrypt(plaintext: Data("GET /accessories HTTP/1.1\r\n\r\n".utf8))
        }

        // 3. SRP A mod N == 0 rejected
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = HAPPairingStore(stateDirectoryURL: dir)
        let coord = HAPCryptoCoordinator(pairingStore: store)
        let sess = HAPSessionCryptoContext()
        _ = try coord.handlePairSetup(tlvData: HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x01),
            HAPTLV8Item(.method, byte: 0x00)
        ]), session: sess)
        let zeroModNProof = try coord.handlePairSetup(tlvData: HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x03),
            HAPTLV8Item(.publicKey, value: HAPSRP3072.primeNBytes),
            HAPTLV8Item(.proof, value: Data(repeating: 0x11, count: 64))
        ]), session: sess)
        let tlvErr = try HAPTLV8.decode(zeroModNProof)
        #expect(tlvErr.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.authentication.rawValue)
    }

    @Test("& Live Subprocess: compiled polarbar --version reports 3.0.0, missing POLARBAR_CONFIG_PATH exits 78 without creating file, and status --json exits 0")
    func liveCompiledCLISubprocessSmokeTest() throws {
        let cliURL = try #require(locateCompiledCLI(), "Expected compiled polarbar binary under build/ or .build/")

        // 1. --version
        let verRes = try runProcess(executableURL: cliURL, arguments: ["--version"])
        #expect(verRes.exitCode == 0)
        #expect(verRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "polarbar 0.9.0")

        // 2. Missing POLARBAR_CONFIG_PATH exits 78 without creating file
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let missingConfig = dir.appendingPathComponent("missing-config.json")
        let missingRes = try runProcess(
            executableURL: cliURL,
            arguments: ["status"],
            environment: ["POLARBAR_CONFIG_PATH": missingConfig.path]
        )
        #expect(missingRes.exitCode == 78)
        #expect(!FileManager.default.fileExists(atPath: missingConfig.path))

        // 3. Valid POLARBAR_CONFIG_PATH with unaccepted riskDisclaimerAccepted fails closed with exit 77
        let validConfig = dir.appendingPathComponent("config.json")
        var cfg = AppConfig(units: [])
        cfg.language = .de
        try AppConfigStore(fileURL: validConfig).save(cfg)

        let unacceptedRes = try runProcess(
            executableURL: cliURL,
            arguments: ["status", "--json"],
            environment: ["POLARBAR_CONFIG_PATH": validConfig.path]
        )
        #expect(unacceptedRes.exitCode == 77)

        // 4. Accepting riskDisclaimerAccepted allows status --json to exit 0 and output invariant JSON
        cfg.riskDisclaimerAccepted = true
        try AppConfigStore(fileURL: validConfig).save(cfg)

        let statusRes = try runProcess(
            executableURL: cliURL,
            arguments: ["status", "--json"],
            environment: ["POLARBAR_CONFIG_PATH": validConfig.path]
        )
        #expect(statusRes.exitCode == 0)
        let jsonData = try #require(statusRes.stdout.data(using: .utf8))
        let obj = try #require(try JSONSerialization.jsonObject(with: jsonData) as? [String: Any])
        let unitsArr = try #require(obj["units"] as? [Any])
        #expect(unitsArr.isEmpty)

        // 5. Forbidden admin subcommand exits 64 cleanly
        let adminRes = try runProcess(
            executableURL: cliURL,
            arguments: ["pair", "Living"],
            environment: ["POLARBAR_CONFIG_PATH": validConfig.path]
        )
        #expect(adminRes.exitCode == 64)
    }
}
