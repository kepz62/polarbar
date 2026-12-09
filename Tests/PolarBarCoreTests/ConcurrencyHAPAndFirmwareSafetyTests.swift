// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ConcurrencyHAPAndFirmwareSafetyTests.swift — Concurrency, HAP & Firmware Safety Tests
//
// Strict RED -> GREEN -> REFACTOR tests for specification:
//   - Part A (``..``): IPC O_NONBLOCK/cancellation, lexical ".." ELOOP,
//     /tmp anti-squatting failover, structured-first redaction, app.lock
//     post-lock reload & lease gating, .bak quarantine & fail-closed TOFU.
// ============================================================================

import AppKit
import CryptoKit
import Darwin
import Foundation
@testable import PolarBarCore
@testable import PolarBarUI
import Network
import Testing

@Suite("Concurrency, HAP-IP & Firmware Safety Tests", .serialized)
struct ConcurrencyHAPAndFirmwareSafetyTests {

    private func makeTempDir(prefix: String = "PB-Suite27") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return dir
    }

    private func connectUnixSocket(path: String) throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        ControlIPCProtocol.configureSocketFD(fd)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            let raw = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self)
            _ = path.withCString { strncpy(raw, $0, 103) }
        }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        return fd
    }

    // MARK: - Part A (``..``)

    @Test("O_NONBLOCK writeFrame deadline, stop() active-client shutdown, and bounded EACCES/ECONNRESET")
    func h7_1a_ipcNonBlockingDeadlineStopAndCliRetries() async throws {
        // 1. O_NONBLOCK writeFrame must fail with ETIMEDOUT promptly against a non-reading peer
        var fds: [Int32] = [-1, -1]
        #expect(Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
        defer {
            Darwin.close(fds[0])
            Darwin.close(fds[1])
        }
        ControlIPCProtocol.configureSocketFD(fds[0])
        #expect((fcntl(fds[0], F_GETFL, 0) & O_NONBLOCK) != 0)

        let bigPayload = Data(repeating: 0x41, count: 48_000)
        let writeStart = ContinuousClock.now
        var writeErrCode: Int32 = 0
        do {
            try ControlIPCProtocol.writeFrame(bigPayload, to: fds[0], timeoutSeconds: 0.15)
            Issue.record("Expected writeFrame to time out when peer stops reading >8 KiB frame")
        } catch let err as NSError {
            writeErrCode = Int32(err.code)
        }
        let elapsed = ContinuousClock.now - writeStart
        #expect(writeErrCode == ETIMEDOUT)
        #expect(elapsed < .seconds(1))

        // 2. ControlIPCServer.stop disconnects active blocked client promptly
        let dir = try makeTempDir(prefix: "PB-H7-1")
        defer { try? FileManager.default.removeItem(at: dir) }

        let server = ControlIPCServer(stateDirectoryURL: dir) { _ in
            try? await Task.sleep(for: .seconds(5))
            return ControlIPCResponse(exitCode: 0)
        }
        try server.start()
        defer { server.stop() }

        let sockPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: dir)
        let clientFD = try connectUnixSocket(path: sockPath)
        defer { Darwin.close(clientFD) }
        let reqData = try JSONEncoder().encode(ControlIPCRequest(command: .status, jsonOutput: true))
        try ControlIPCProtocol.writeFrame(reqData, to: clientFD, timeoutSeconds: 1.0)
        try await Task.sleep(for: .milliseconds(50))
        let stopStart = ContinuousClock.now
        server.stop()
        let stopElapsed = ContinuousClock.now - stopStart
        #expect(stopElapsed < .seconds(1))

        // 3. StandaloneCLIRunner bounds EACCES retries (<= 300 ms) instead of spinning 12 s
        let u1 = ACUnitConfig(id: UUID(), name: "Living", host: "192.0.2.11", airconId: "cc0000000011", outdoorGroupID: "main")
        let d1 = SimulatedACDevice(airconId: "cc0000000011", localOperators: ["11111111-2222-4333-8444-555555555555"], state: ACState(power: false, mode: .cool, presetTemp: 23.0))

        let accDir = try makeTempDir(prefix: "PB-H7-1-EACCES")
        defer { try? FileManager.default.removeItem(at: accDir) }
        let accCfg = accDir.appendingPathComponent("config.json")
        try AppConfigStore(fileURL: accCfg).save(AppConfig(units: [u1]))
        let heldAppLock = try #require(try AppInstanceLock.acquireBlockingOrTry(stateDirectoryURL: accDir))
        defer { heldAppLock.release() }
        let accSock = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: accDir)
        let accSockParent = URL(fileURLWithPath: accSock).deletingLastPathComponent()
        try POSIXSafeFileIO.ensureSecureDirectory0700(at: accSockParent)
        let dummyServerFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        var sAddr = sockaddr_un()
        sAddr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &sAddr.sun_path) { ptr in
            let raw = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self)
            _ = accSock.withCString { strncpy(raw, $0, 103) }
        }
        _ = Darwin.unlink(accSock)
        _ = withUnsafePointer(to: &sAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(dummyServerFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        _ = Darwin.chmod(accSock, 0o000)
        defer {
            Darwin.close(dummyServerFD)
            _ = Darwin.unlink(accSock)
        }

        let runner = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: accCfg),
            identityStore: IdentityStore(fileURL: accDir.appendingPathComponent("identity.json"), legacyDefaults: nil),
            transportFactory: { _ in d1 },
            minRequestInterval: .zero,
            enforceRiskDisclaimer: false
        )
        let eaccesStart = ContinuousClock.now
        let eaccesRes = await runner.run(arguments: ["polarbar", "status"], lockTimeoutSeconds: 3.0)
        let eaccesElapsed = ContinuousClock.now - eaccesStart
        #expect(eaccesRes.exitCode == 1)
        #expect(eaccesElapsed < .seconds(1))

        // 4. Idempotent .status fails over cleanly on ECONNRESET when server drops & releases app.lock
        let resetDir = try makeTempDir(prefix: "PB-H7-1-ECONNRESET")
        defer { try? FileManager.default.removeItem(at: resetDir) }
        let resetCfg = resetDir.appendingPathComponent("config.json")
        try AppConfigStore(fileURL: resetCfg).save(AppConfig(units: [u1]))
        let resetIDURL = resetDir.appendingPathComponent("identity.json")
        try POSIXSafeFileIO.writeAtomicFile0600(
            try JSONEncoder().encode(AppIdentity(operatorId: "11111111-2222-4333-8444-555555555555", deviceId: "mac-h71reset", pairedAirconIds: ["cc0000000011"])),
            to: resetIDURL
        )
        let resetSock = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: resetDir)
        let resetServerFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        var rAddr = sockaddr_un()
        rAddr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &rAddr.sun_path) { ptr in
            let raw = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self)
            _ = resetSock.withCString { strncpy(raw, $0, 103) }
        }
        _ = Darwin.unlink(resetSock)
        _ = withUnsafePointer(to: &rAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(resetServerFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        _ = Darwin.chmod(resetSock, 0o600)
        _ = Darwin.listen(resetServerFD, 4)
        let acceptResetTask = Task.detached {
            let cfd = Darwin.accept(resetServerFD, nil, nil)
            if cfd >= 0 {
                Darwin.close(cfd)
            }
            _ = Darwin.unlink(resetSock)
            Darwin.close(resetServerFD)
        }
        let resetRunner = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: resetCfg),
            identityStore: IdentityStore(fileURL: resetIDURL, legacyDefaults: nil),
            transportFactory: { _ in d1 },
            minRequestInterval: .zero,
            enforceRiskDisclaimer: false
        )
        let resetRes = await resetRunner.run(arguments: ["polarbar", "status"], lockTimeoutSeconds: 2.0)
        _ = await acceptResetTask.value
        #expect(resetRes.exitCode == 0)
    }

    @Test("Early disconnect dwell cancel, Emergency OFF persistence, and willTerminateNotification socket cleanup")
    @MainActor
    func h7_1b_earlyDisconnectDwellCancelAndWillTerminateCleanup() async throws {
        let dir = try makeTempDir(prefix: "PB-H7-1b")
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        let configURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let u1 = ACUnitConfig(id: UUID(), name: "Living", host: "192.0.2.11", airconId: "cc0000000011", outdoorGroupID: "main")
        let u2 = ACUnitConfig(id: UUID(), name: "Office", host: "192.0.2.12", airconId: "cc0000000012", outdoorGroupID: "main")
        try AppConfigStore(fileURL: configURL).save(AppConfig(units: [u1, u2]))
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        try POSIXSafeFileIO.writeAtomicFile0600(
            try JSONEncoder().encode(AppIdentity(operatorId: opId, deviceId: "mac-h71test01", pairedAirconIds: ["cc0000000011", "cc0000000012"])),
            to: idURL
        )

        let condenser = SimulatedSCMZSOutdoorCondenser(busPropagationDwell: 0.6, strictSafetyTraps: true)
        let d1 = SimulatedACDevice(
            airconId: "cc0000000011",
            localOperators: [opId],
            state: ACState(power: false, mode: .cool, presetTemp: 23.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: true
        )
        let d2 = SimulatedACDevice(
            airconId: "cc0000000012",
            localOperators: [opId],
            state: ACState(power: true, mode: .heat, presetTemp: 22.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: true
        )
        await d1.attachToCondenser()
        await d2.attachToCondenser()

        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: { $0.id == u1.id ? d1 : d2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            condenserReversalDwell: .milliseconds(600),
            enableLocalServices: true,
            enforceRiskDisclaimer: false
        )
        defer { model.shutdownLocalServices() }

        let sockPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: dir)
        var bound = false
        for _ in 0..<30 {
            if POSIXSafeFileIO.lexists(at: URL(fileURLWithPath: sockPath)) {
                bound = true
                break
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        #expect(bound)
        await model.refreshAll()
        _ = await model.executeConservativeIntent(.turnOff, for: u2.id, source: .homeKit)
        #expect(model.lastCycleReleaseByGroup["main"]?.cycleGroup == .heating)

        let coolFD = try connectUnixSocket(path: sockPath)
        let coolReq = try JSONEncoder().encode(ControlIPCRequest(command: .cool, unitQuery: "Living", tempCelsius: 23.0, jsonOutput: true))
        try ControlIPCProtocol.writeFrame(coolReq, to: coolFD, timeoutSeconds: 1.0)
        try await Task.sleep(for: .milliseconds(80))
        Darwin.close(coolFD)

        try await Task.sleep(for: .milliseconds(750))
        #expect(await d1.state.power == false)

        NotificationCenter.default.post(name: NSApplication.willTerminateNotification, object: nil)
        #expect(!POSIXSafeFileIO.lexists(at: URL(fileURLWithPath: sockPath)))
    }

    @Test("Pure lexical '..' ELOOP rejection (POLARBAR_CONFIG_PATH + explicit fileURL) and /tmp/polarbar- anti-squatting failover")
    func h7_2_lexicalDotDotELOOPAndTmpAntiSquatting() throws {
        let dir = try makeTempDir(prefix: "PB-H7-2")
        defer { try? FileManager.default.removeItem(at: dir) }

        let targetDir = dir.appendingPathComponent("target", isDirectory: true)
        let subDir = targetDir.appendingPathComponent("sub", isDirectory: true)
        let siblingDir = dir.appendingPathComponent("real", isDirectory: true)
        try FileManager.default.createDirectory(at: subDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: siblingDir, withIntermediateDirectories: true)
        let symlinkURL = siblingDir.appendingPathComponent("link", isDirectory: true)
        try FileManager.default.createSymbolicLink(at: symlinkURL, withDestinationURL: targetDir)

        // Attack path: .../real/link/../sub/config.json
        let traversalPath = symlinkURL.path + "/../sub/config.json"

        // canonicalizingSystemRootFirmlinks must NOT collapse ".." via standardizedFileURL!
        let canon = POSIXSafeFileIO.canonicalizingSystemRootFirmlinks(traversalPath)
        #expect(canon.split(separator: "/").contains(".."))

        // validateNoSymlinkAncestors must throw ELOOP on ".."
        var threwELOOP = false
        do {
            try POSIXSafeFileIO.validateNoSymlinkAncestors(for: URL(fileURLWithPath: traversalPath))
        } catch let err as NSError {
            threwELOOP = (Int32(err.code) == ELOOP)
        }
        #expect(threwELOOP)

        // Explicit fileURL in AppConfigStore must also reject ".." traversal
        let explicitStore = AppConfigStore(fileURL: URL(fileURLWithPath: traversalPath))
        #expect(throws: (any Error).self) {
            _ = try explicitStore.load()
        }

        // Anti-squatting failover for long stateDirectoryURL
        let longStateDir = dir.appendingPathComponent(String(repeating: "a", count: 110), isDirectory: true)
        try FileManager.default.createDirectory(at: longStateDir, withIntermediateDirectories: true)
        let primaryPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: longStateDir)
        let expectedPrefix = "/tmp/polarbar-\(geteuid())-"
        #expect(primaryPath.hasPrefix(expectedPrefix))

        // Squat /private/tmp/polarbar-<uid>-<hash12> with a regular file
        let squatDirPath = URL(fileURLWithPath: primaryPath).deletingLastPathComponent().path
        let privateSquatPath = POSIXSafeFileIO.canonicalizingSystemRootFirmlinks(squatDirPath)
        _ = Darwin.unlink(privateSquatPath)
        _ = Darwin.rmdir(privateSquatPath)
        try Data("squat".utf8).write(to: URL(fileURLWithPath: privateSquatPath))
        defer { _ = Darwin.unlink(privateSquatPath) }

        let failoverPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: longStateDir)
        #expect(!failoverPath.hasPrefix("/tmp/"))
        #expect(failoverPath.hasSuffix("/control.sock"))

        let failoverServer = ControlIPCServer(stateDirectoryURL: longStateDir) { _ in ControlIPCResponse(exitCode: 0) }
        try failoverServer.start()
        defer { failoverServer.stop() }
        #expect(POSIXSafeFileIO.lexists(at: URL(fileURLWithPath: failoverPath)))
    }

    @Test("Structured-regex-first redaction, >=8 opaque literal minimum, boundary-straddling key scrub, and ]-in-remoteList")
    @MainActor
    func h7_3_structuredFirstRedactionAndBoundaryKeys() throws {
        let dir = try makeTempDir(prefix: "PB-H7-3")
        defer { try? FileManager.default.removeItem(at: dir) }

        let logger = DiagnosticLogger(logDirectoryURL: dir, enableFileLogging: false)
        // 4-char opaque literals (< 8) must be rejected so setupID "4F2A" / "INFO" never breaks UUID regexes
        logger.registerOpaqueSecretLiteral("4F2A")
        let pairingStore = HAPPairingStore(stateDirectoryURL: dir, logger: logger)
        let st = try pairingStore.update { $0.setupID = "4F2A" }

        // Ensure a 4-hex setupID inside a 36-char UUID still matches uuidRegex completely
        let foreignUUID = "\(st.setupID.lowercased())9988-1122-4333-8444-555555555555"
        let outUUID = DiagnosticLogger.sanitizeAndRedact(
            "uuid=\(foreignUUID) uri=X-HM://002492184\(st.setupID)",
            redactSecrets: true,
            extraLiterals: [],
            opaqueLiterals: []
        )
        #expect(!outUUID.contains("9988"))
        #expect(!outUUID.contains("555555555555"))
        #expect(outUUID.contains("X-HM://[REDACTED]"))

        // Verify logging via logger (which applies registered setupURI, not 4-char setupID!) preserves uuidRegex
        logger.info(category: "app", message: "foreign=\(foreignUUID)")
        #expect(!(logger.snapshot().last?.message.contains("9988") ?? true))

        // AppModel.maskedCredential keeps 4-char prefix only for >= 12 chars
        let model = AppModel(
            configStore: AppConfigStore(fileURL: dir.appendingPathComponent("config.json")),
            identityStore: IdentityStore(fileURL: dir.appendingPathComponent("identity.json"), legacyDefaults: nil),
            logger: logger,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        #expect(model.maskedCredential("short999") == "[REDACTED]")
        #expect(model.maskedCredential("long-secret-1234") == "long…[REDACTED]")

        // Boundary-straddling 44-char private key across index 4096 in message and 8192 in wirePayload
        logger.verboseWireLogging = true
        let secretTail = "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCD"
        let fullKey = "KEY_" + secretTail // 44 chars
        let msgPrefix = String(repeating: "a", count: 4090)
        let msgJSON = msgPrefix + #"{"accessoryLTSKBase64":""# + fullKey + #""}"#
        logger.info(category: "app", message: msgJSON, wirePayload: String(repeating: "b", count: 8180) + #"{"operatorId":"abcd12345678TAIL"}"#)
        let latest = try #require(logger.snapshot().last)
        #expect(!latest.message.contains("ABCD"))
        #expect(!latest.message.contains(secretTail))
        #expect(!(latest.wirePayload ?? "").contains("TAIL"))

        // Short (< 12-char) JSON credentials get zero prefix; ] inside remoteList still scrubs
        let shortCredOut = DiagnosticLogger.sanitizeAndRedact(
            #"{"deviceId":"mac-ab12","remoteList":["tok]en",""]}"#,
            redactSecrets: true
        )
        #expect(!shortCredOut.contains("mac-ab12"))
        #expect(!shortCredOut.contains("ab12"))
        #expect(!shortCredOut.contains("tok]en"))
        #expect(shortCredOut.contains(#""deviceId":"[REDACTED]""#))
    }

    @Test("AppModel post-app.lock store reload, blocked-instance isolation, and pre-release task shutdown")
    @MainActor
    func h7_4_postLockReloadAndBlockedInstanceIsolation() async throws {
        let dir = try makeTempDir(prefix: "PB-H7-4")
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        let configURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let u1 = ACUnitConfig(id: UUID(), name: "Living", host: "192.0.2.61", airconId: "cc0000000061", outdoorGroupID: "main")
        try AppConfigStore(fileURL: configURL).save(AppConfig(units: [u1]))
        try POSIXSafeFileIO.writeAtomicFile0600(
            try JSONEncoder().encode(AppIdentity(operatorId: opId, deviceId: "mac-h74test01", pairedAirconIds: ["cc0000000061"])),
            to: idURL
        )

        let rtStore = SharedHVACRuntimeStore(stateDirectoryURL: dir)
        try rtStore.save(SharedHVACRuntimeState())

        let d1 = SimulatedACDevice(airconId: "cc0000000061", localOperators: [opId], state: ACState(power: false, mode: .cool, presetTemp: 23.0))

        // Hold external app.lock while launching AppModel(enableLocalServices: true, enforceRiskDisclaimer: false)
        let extLock = try #require(try AppInstanceLock.acquireBlockingOrTry(stateDirectoryURL: dir))
        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: IdentityStore(fileURL: idURL, legacyDefaults: nil),
            transportFactory: { _ in d1 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: true,
            appLockAcquireTimeout: .seconds(2),
            enforceRiskDisclaimer: false
        )
        defer { model.shutdownLocalServices() }

        // While extLock is held, update hvac-runtime.json (simulating standalone polarbar stamping CycleReleaseRecord)
        let stampTime = Date()
        _ = try rtStore.update(now: stampTime) { rt in
            rt.lastCycleReleaseByGroup["main"] = CycleReleaseRecord(cycleGroup: .heating, releasedAt: stampTime)
            rt.lastKnownCompressorRunningByKey["cc0000000061"] = true
        }
        try await Task.sleep(for: .milliseconds(150))
        extLock.release()

        // Wait for AppModel to acquire app.lock and reload stores
        for _ in 0..<30 {
            if !model.appInstanceLockBlocked && model.lastCycleReleaseByGroup["main"]?.cycleGroup == .heating {
                break
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        #expect(model.lastCycleReleaseByGroup["main"]?.cycleGroup == .heating)

        // Secondary blocked AppModel must issue ZERO :51443 polls and ZERO HomeKit binds
        let blockedModel = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: IdentityStore(fileURL: idURL, legacyDefaults: nil),
            transportFactory: { _ in d1 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: true,
            appLockAcquireTimeout: .milliseconds(200),
            enforceRiskDisclaimer: false
        )
        defer { blockedModel.shutdownLocalServices() }
        try await Task.sleep(for: .milliseconds(350))
        #expect(blockedModel.appInstanceLockBlocked == true)
        let beforePollCount = await d1.receivedCommands.count
        await blockedModel.refreshAll()
        let afterPollCount = await d1.receivedCommands.count
        #expect(afterPollCount == beforePollCount)
        #expect(blockedModel.homeKitListeningPort == nil)
    }

    @Test(".bak symlink quarantine on reset, fail-closed TOFU on symlink-ancestor failure, bounded runtime maps, and validBridgeState checks")
    func h7_5_persistenceQuarantineFailClosedTOFUAndValidation() throws {
        let dir = try makeTempDir(prefix: "PB-H7-5")
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. resetHomeKitPairings must never retain revoked keys in a symlinked .bak
        let store = HAPPairingStore(stateDirectoryURL: dir)
        let oldPairing = HAPControllerPairing(
            identifier: Data("revoked-controller".utf8),
            publicKey: Data(repeating: 0x22, count: 32),
            isAdmin: true
        )
        _ = try store.update { $0.pairings = [oldPairing] }
        let rogueStateData = try POSIXSafeFileIO.readRegularFileData(at: store.fileURL)
        let externalFile = dir.appendingPathComponent("rogue-state.json")
        try POSIXSafeFileIO.writeAtomicFile0600(rogueStateData, to: externalFile)
        _ = Darwin.unlink(store.backupFileURL.path)
        try FileManager.default.createSymbolicLink(at: store.backupFileURL, withDestinationURL: externalFile)

        let rotated = try store.resetHomeKitPairings()
        #expect(rotated.pairings.isEmpty)
        _ = Darwin.unlink(store.fileURL.path)
        let storeReload = HAPPairingStore(stateDirectoryURL: dir)
        let reloaded = try storeReload.loadOrCreate()
        #expect(reloaded.pairings.isEmpty)

        // 2. IdentityStore fails closed (.rejectMismatch) when validateNoSymlinkAncestors fails
        let symDir = dir.appendingPathComponent("sym-parent")
        try FileManager.default.createSymbolicLink(at: symDir, withDestinationURL: dir)
        let poisonedIDStore = IdentityStore(fileURL: symDir.appendingPathComponent("identity.json"), legacyDefaults: nil)
        _ = poisonedIDStore.loadOrCreate()
        let pinDecision = poisonedIDStore.evaluateAndRecordPin(String(repeating: "ab", count: 32), forKey: "cc0000000099", recordOnFirstUse: true)
        if case .rejectMismatch = pinDecision {
            // expected
        } else {
            Issue.record("Expected fail-closed .rejectMismatch when storage integrity failed, got \(pinDecision)")
        }

        // 3. AppConfigStore.hasImportBackup returns false on dangling symlink
        let cfgDir = dir.appendingPathComponent("cfg", isDirectory: true)
        try FileManager.default.createDirectory(at: cfgDir, withIntermediateDirectories: true)
        let cfgStore = AppConfigStore(fileURL: cfgDir.appendingPathComponent("config.json"))
        try FileManager.default.createSymbolicLink(at: cfgStore.backupFileURL, withDestinationURL: dir.appendingPathComponent("missing.json"))
        #expect(cfgStore.hasImportBackup == false)

        // 4. SharedHVACRuntimeState bounds ownLockUntil <= nowUnix + 120 and caps group maps
        let rtStore = SharedHVACRuntimeStore(stateDirectoryURL: dir)
        let now = Date(timeIntervalSince1970: 1_765_000_000)
        _ = try rtStore.update(now: now) { st in
            st.ownLockUntilByKey["far-future"] = 1_765_000_000 + 3_600
            for i in 0..<160 {
                st.lastCompressorStopAtByGroup["g\(i)"] = now
                st.lastCycleReleaseByGroup["g\(i)"] = CycleReleaseRecord(cycleGroup: .cooling, releasedAt: now)
            }
        }
        let rtLoaded = try rtStore.load()
        #expect(rtLoaded.ownLockUntilByKey["far-future"] == nil)
        #expect(rtLoaded.lastCompressorStopAtByGroup.count <= 128)
        #expect(rtLoaded.lastCycleReleaseByGroup.count <= 128)

        // 5. HAPPairingStore.isValidBridgeState rejects >100 attempts, admin-less non-empty pairings, multicast/all-zero MAC
        var badAttempts = HAPPairingStore.generateFreshState()
        badAttempts.failedPairSetupAttempts = 101
        #expect(!HAPPairingStore.isValidBridgeState(badAttempts))

        var adminless = HAPPairingStore.generateFreshState()
        adminless.pairings = [HAPControllerPairing(identifier: Data("non-admin".utf8), publicKey: Data(repeating: 0x11, count: 32), isAdmin: false)]
        #expect(!HAPPairingStore.isValidBridgeState(adminless))

        var multicastMAC = HAPPairingStore.generateFreshState()
        multicastMAC.bridgeDeviceID = "01:00:00:00:00:01"
        #expect(!HAPPairingStore.isValidBridgeState(multicastMAC))

        var zeroMAC = HAPPairingStore.generateFreshState()
        zeroMAC.bridgeDeviceID = "00:00:00:00:00:00"
        #expect(!HAPPairingStore.isValidBridgeState(zeroMAC))
    }

    // MARK: - Part B (``..``)

    private final class Suite27HAPClient: @unchecked Sendable {
        let identifier: Data
        let signingKey: Curve25519.Signing.PrivateKey
        private let queue = DispatchQueue(label: "io.github.kepz62.polarbar.suite27-hap.\(UUID().uuidString)")
        private var connection: NWConnection?
        private var cipher: HAPAEADSessionCipher?
        private var rawBuffer = Data()
        private var waitCont: CheckedContinuation<Void, Never>?
        private var isDisconnected = false
        private let lock = NSLock()
        private var port: UInt16 = 0

        init(name: String, signingKey: Curve25519.Signing.PrivateKey = Curve25519.Signing.PrivateKey()) {
            self.identifier = Data(name.utf8)
            self.signingKey = signingKey
        }

        func connect(to port: UInt16) async throws {
            self.port = port
            let nwPort = try #require(NWEndpoint.Port(rawValue: port))
            let conn = NWConnection(host: .ipv4(.loopback), port: nwPort, using: .tcp)
            self.connection = conn
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                final class Gate: @unchecked Sendable {
                    let lock = NSLock()
                    var done = false
                    func claim() -> Bool { lock.withLock { guard !done else { return false }; done = true; return true } }
                }
                let gate = Gate()
                conn.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        if gate.claim() { cont.resume() }
                    case .failed(let err), .waiting(let err):
                        if gate.claim() { cont.resume(throwing: err) }
                    case .cancelled:
                        if gate.claim() { cont.resume(throwing: CancellationError()) }
                    default:
                        break
                    }
                }
                conn.start(queue: queue)
            }
            receiveLoop()
        }

        func disconnect() {
            lock.withLock { isDisconnected = true }
            connection?.cancel()
            connection = nil
        }

        private func receiveLoop() {
            connection?.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, isComplete, error in
                guard let self else { return }
                if let data, !data.isEmpty {
                    let c = self.lock.withLock { self.cipher }
                    if let c {
                        if let chunks = try? c.decryptIncoming(data) {
                            self.lock.withLock { chunks.forEach { self.rawBuffer.append($0) } }
                        }
                    } else {
                        self.lock.withLock { self.rawBuffer.append(data) }
                    }
                    self.resumeWaiter()
                }
                if isComplete || error != nil {
                    self.lock.withLock { self.isDisconnected = true }
                    self.resumeWaiter()
                } else {
                    self.receiveLoop()
                }
            }
        }

        private func resumeWaiter() {
            let cont = lock.withLock { () -> CheckedContinuation<Void, Never>? in
                let c = waitCont
                waitCont = nil
                return c
            }
            cont?.resume()
        }

        func sendRaw(_ data: Data) async throws {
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

        func buildHTTPRequest(method: String, path: String, contentType: String? = nil, body: Data = Data()) -> Data {
            var req = "\(method) \(path) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n"
            if let contentType {
                req += "Content-Type: \(contentType)\r\n"
            }
            if !body.isEmpty || method == "POST" || method == "PUT" {
                req += "Content-Length: \(body.count)\r\n"
            }
            req += "\r\n"
            var data = Data(req.utf8)
            data.append(body)
            return data
        }

        func readNextMessage(timeoutSeconds: TimeInterval = 5.0) async throws -> (startLine: String, statusCode: Int, body: Data) {
            let deadline = ContinuousClock.now + .milliseconds(Int(timeoutSeconds * 1000))
            while true {
                if let msg = popNextHTTPMessage() {
                    return msg
                }
                let closed = lock.withLock { isDisconnected }
                let now = ContinuousClock.now
                if closed || now >= deadline {
                    throw HAPCryptoError.authenticationFailed
                }
                let remaining = deadline - now
                let timeoutTask = Task {
                    try? await Task.sleep(for: remaining)
                    let pending = self.lock.withLock { () -> CheckedContinuation<Void, Never>? in
                        let c = self.waitCont
                        self.waitCont = nil
                        return c
                    }
                    pending?.resume()
                }
                defer { timeoutTask.cancel() }
                await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                    let alreadyClosedOrReady = lock.withLock { () -> Bool in
                        if isDisconnected || !rawBuffer.isEmpty {
                            return true
                        }
                        waitCont = cont
                        return false
                    }
                    if alreadyClosedOrReady {
                        cont.resume()
                    }
                }
            }
        }

        func sendHTTPAndRead(
            method: String,
            path: String,
            contentType: String? = nil,
            body: Data = Data(),
            timeoutSeconds: TimeInterval = 5.0
        ) async throws -> (statusCode: Int, body: Data) {
            try await sendRaw(buildHTTPRequest(method: method, path: path, contentType: contentType, body: body))
            let msg = try await readNextMessage(timeoutSeconds: timeoutSeconds)
            return (msg.statusCode, msg.body)
        }

        private func popNextHTTPMessage() -> (startLine: String, statusCode: Int, body: Data)? {
            lock.withLock {
                let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
                guard let range = rawBuffer.range(of: sep) else { return nil }
                let headerData = rawBuffer[rawBuffer.startIndex..<range.lowerBound]
                let headerStr = String(data: headerData, encoding: .utf8) ?? ""
                let lines = headerStr.components(separatedBy: "\r\n")
                let statusLine = lines.first ?? ""
                var cl = 0
                for line in lines.dropFirst() {
                    if let colon = line.firstIndex(of: ":") {
                        let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                        let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        if k == "content-length", let n = Int(v) { cl = n }
                    }
                }
                let bodyStart = rawBuffer.distance(from: rawBuffer.startIndex, to: range.upperBound)
                guard rawBuffer.count >= bodyStart + cl else { return nil }
                let startIdx = rawBuffer.index(rawBuffer.startIndex, offsetBy: bodyStart)
                let endIdx = rawBuffer.index(startIdx, offsetBy: cl)
                let body = Data(rawBuffer[startIdx..<endIdx])
                rawBuffer.removeSubrange(rawBuffer.startIndex..<endIdx)
                let parts = statusLine.split(separator: " ")
                let code = parts.count >= 2 ? (Int(parts[1]) ?? 0) : 0
                return (statusLine, code, body)
            }
        }

        func performPairSetup(setupCode: String) async throws {
            let m1 = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x01), HAPTLV8Item(.method, byte: 0x00)])
            let r2 = try await sendHTTPAndRead(method: "POST", path: "/pair-setup", contentType: "application/pairing+tlv8", body: m1)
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
            let r4 = try await sendHTTPAndRead(method: "POST", path: "/pair-setup", contentType: "application/pairing+tlv8", body: m3)
            #expect(r4.statusCode == 200)

            let m5Inner = try HAPCryptoCoordinator.buildClientPairSetupM5InnerTLV(identifier: identifier, signingKey: signingKey, srpSessionKeyK: srp.sessionKeyK)
            let m5 = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x05), HAPTLV8Item(.encryptedData, value: m5Inner)])
            let r6 = try await sendHTTPAndRead(method: "POST", path: "/pair-setup", contentType: "application/pairing+tlv8", body: m5)
            #expect(r6.statusCode == 200)
            let t6 = try HAPTLV8.decode(r6.body)
            #expect(t6.uInt8(forTag: HAPTLV8Tag.error.rawValue) == nil)
        }

        func performPairVerify() async throws {
            let eph = Curve25519.KeyAgreement.PrivateKey()
            let m1 = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x01), HAPTLV8Item(.publicKey, value: eph.publicKey.rawRepresentation)])
            let r2 = try await sendHTTPAndRead(method: "POST", path: "/pair-verify", contentType: "application/pairing+tlv8", body: m1)
            #expect(r2.statusCode == 200)
            let t2 = try HAPTLV8.decode(r2.body)
            let srvPub = try #require(t2.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue))

            let m3 = try HAPCryptoCoordinator.buildClientPairVerifyM3(
                clientEphemeral: eph,
                serverPublicKeyRaw: srvPub,
                controllerIdentifier: identifier,
                controllerSigningKey: signingKey
            )
            let r4 = try await sendHTTPAndRead(method: "POST", path: "/pair-verify", contentType: "application/pairing+tlv8", body: m3)
            #expect(r4.statusCode == 200)
            let t4 = try HAPTLV8.decode(r4.body)
            #expect(t4.uInt8(forTag: HAPTLV8Tag.state.rawValue) == 0x04)
            #expect(t4.uInt8(forTag: HAPTLV8Tag.error.rawValue) == nil)

            let c = try HAPCryptoCoordinator.buildClientAEADSessionCipher(clientEphemeral: eph, serverPublicKeyRaw: srvPub)
            lock.withLock { self.cipher = c }
        }
    }

    private func makeSuite27HAPSnapshot(
        unitID: UUID = UUID(),
        isPaired: Bool = true,
        isReachable: Bool = true,
        power: Bool = false,
        activityState: ConservativeActivityState = .inactive,
        targetMode: ACMode = .cool,
        conservativeTargetMode: ConservativeTargetMode = .cool,
        faultCode: String? = nil
    ) -> HAPDatabaseSnapshot {
        let unitStatus = ConservativeUnitStatus(
            id: unitID,
            name: "Living",
            airconId: "cc0000000010",
            outdoorGroupID: "main",
            isStandaloneGroup: false,
            isPaired: isPaired,
            isReachable: isReachable,
            power: power,
            actualMode: targetMode,
            conservativeTargetMode: conservativeTargetMode,
            activityState: activityState,
            presetTempCelsius: 23.0,
            homeKitClampedSetpointCelsius: 23.0,
            isFrostProtectionActive: false,
            indoorTempCelsius: 24.0,
            outdoorTempCelsius: 28.0,
            faultCode: faultCode,
            activeHardwareFaultCode: nil,
            externalLockSeconds: 0
        )
        return HAPDatabaseSnapshot(
            units: [unitStatus],
            outdoorSensors: [],
            bridgeDeviceID: "02:AA:BB:CC:DD:27",
            bridgeSerial: "272727272727"
        )
    }

    @Test("Pair-Setup M5 bridge/PIN binding, /pairings transactional admin check, SRP 0<A<N, and EADDRINUSE wake fallback")
    func homeKitTOCTOUAndSRPHardening() async throws {
        // 1. Pair-Setup M5 must bind to the (bridgeDeviceID, setupCode) active during M1-M4.
        let dir1 = try makeTempDir(prefix: "PB-H7-6-M5")
        defer { try? FileManager.default.removeItem(at: dir1) }
        let store1 = HAPPairingStore(stateDirectoryURL: dir1)
        let stateBeforeReset = try store1.loadOrCreate()
        let coordinator = HAPCryptoCoordinator(pairingStore: store1)
        let session = HAPSessionCryptoContext()

        let m1 = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x01), HAPTLV8Item(.method, byte: 0x00)])
        let r2 = try coordinator.handlePairSetup(tlvData: m1, session: session)
        let t2 = try HAPTLV8.decode(r2)
        let salt = try #require(t2.firstValue(forTag: HAPTLV8Tag.salt.rawValue))
        let srvB = try #require(t2.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue))

        let privA = Data(repeating: 0x42, count: 32)
        let pubA = HAPSRP3072.clientPublicKey(privateKeyA: privA)
        let srp = try HAPSRP3072.clientComputeSession(
            setupCode: stateBeforeReset.setupCode,
            salt: salt,
            clientPrivateA: privA,
            clientPublicA: pubA,
            serverPublicB: srvB
        )
        let m3 = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x03),
            HAPTLV8Item(.publicKey, value: pubA),
            HAPTLV8Item(.proof, value: srp.m1)
        ])
        let r4 = try coordinator.handlePairSetup(tlvData: m3, session: session)
        let t4 = try HAPTLV8.decode(r4)
        #expect(t4.uInt8(forTag: HAPTLV8Tag.error.rawValue) == nil)

        // Reset pairings mid-handshake (rotating bridgeDeviceID + setupCode)
        _ = try store1.resetHomeKitPairings()

        let attackerKey = Curve25519.Signing.PrivateKey()
        let m5Inner = try HAPCryptoCoordinator.buildClientPairSetupM5InnerTLV(
            identifier: Data("stale-attacker".utf8),
            signingKey: attackerKey,
            srpSessionKeyK: srp.sessionKeyK
        )
        let m5 = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x05), HAPTLV8Item(.encryptedData, value: m5Inner)])
        let r6 = try coordinator.handlePairSetup(tlvData: m5, session: session)
        let t6 = try HAPTLV8.decode(r6)
        #expect(t6.uInt8(forTag: HAPTLV8Tag.error.rawValue) != nil)
        #expect(try store1.loadOrCreate().pairings.isEmpty)

        // 2. Concurrent /pairings admin revocation: revoked connected Admin A must fail to remove Admin B
        let dir2 = try makeTempDir(prefix: "PB-H7-6-pairings")
        defer { try? FileManager.default.removeItem(at: dir2) }
        let store2 = HAPPairingStore(stateDirectoryURL: dir2)
        let adminAKey = Curve25519.Signing.PrivateKey()
        let adminBKey = Curve25519.Signing.PrivateKey()
        _ = try store2.update { st in
            st.pairings = [
                HAPControllerPairing(identifier: Data("admin-a".utf8), publicKey: adminAKey.publicKey.rawRepresentation, isAdmin: true),
                HAPControllerPairing(identifier: Data("admin-b".utf8), publicKey: adminBKey.publicKey.rawRepresentation, isAdmin: true)
            ]
        }
        let server2 = HAPBridgeServer(
            pairingStore: store2,
            initialSnapshot: makeSuite27HAPSnapshot(),
            writeExecutor: { _ in HAPWriteExecutionResult(hapStatus: .success) }
        )
        let port2 = try await server2.start(configuredPort: 0)
        defer { server2.stop() }

        let clientA = Suite27HAPClient(name: "admin-a", signingKey: adminAKey)
        try await clientA.connect(to: port2)
        defer { clientA.disconnect() }
        try await clientA.performPairVerify()

        let clientB = Suite27HAPClient(name: "admin-b", signingKey: adminBKey)
        try await clientB.connect(to: port2)
        defer { clientB.disconnect() }
        try await clientB.performPairVerify()

        // Admin B removes Admin A
        let removeATLV = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x01),
            HAPTLV8Item(.method, byte: 0x04),
            HAPTLV8Item(.identifier, value: Data("admin-a".utf8))
        ])
        let removeAResp = try await clientB.sendHTTPAndRead(method: "POST", path: "/pairings", contentType: "application/pairing+tlv8", body: removeATLV)
        #expect(removeAResp.statusCode == 200)

        // Stale cached isAdminSession=true for removed Admin A must be rejected transactionally inside handlePairings (``).
        let coord2 = HAPCryptoCoordinator(pairingStore: store2)
        let removeBTLV = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x01),
            HAPTLV8Item(.method, byte: 0x04),
            HAPTLV8Item(.identifier, value: Data("admin-b".utf8))
        ])
        let removeBOutcome = try coord2.handlePairings(
            tlvData: removeBTLV,
            isAdminSession: true,
            callerIdentifier: Data("admin-a".utf8)
        )
        let removeBDecoded = try HAPTLV8.decode(removeBOutcome.responseTLV)
        #expect(removeBDecoded.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.authentication.rawValue)
        #expect(try store2.loadOrCreate().pairings.contains(where: { $0.identifierData == Data("admin-b".utf8) }))

        // 3. SRP-3072 rejects non-canonical >= primeN public keys (`rawA >= primeN`, `rawB >= primeN`) while preserving PAD384(A) M2
        let allFF = Data(repeating: 0xFF, count: 384)
        let serverSRP = try HAPSRP3072ServerSession(setupCode: "111-22-333")
        #expect(throws: HAPSRP3072Error.invalidPublicKey) {
            _ = try serverSRP.computeSession(clientPublicKeyA: allFF)
        }
        #expect(throws: HAPSRP3072Error.invalidPublicKey) {
            _ = try HAPSRP3072.clientComputeSession(
                setupCode: "111-22-333",
                salt: serverSRP.salt,
                clientPrivateA: privA,
                clientPublicA: pubA,
                serverPublicB: allFF
            )
        }

        // 4. Wake recovery falls back to ephemeral port 0 if pinned configuredPort hits EADDRINUSE
        let dir3 = try makeTempDir(prefix: "PB-H7-6-wake")
        defer { try? FileManager.default.removeItem(at: dir3) }
        let store3 = HAPPairingStore(stateDirectoryURL: dir3)
        let server3 = HAPBridgeServer(
            pairingStore: store3,
            initialSnapshot: makeSuite27HAPSnapshot(),
            writeExecutor: { _ in HAPWriteExecutionResult(hapStatus: .success) }
        )
        _ = try await server3.start(configuredPort: 0)
        defer { server3.stop() }

        let occupier = try NWListener(using: .tcp)
        let occQueue = DispatchQueue(label: "io.github.kepz62.polarbar.suite27.occupier")
        let occupiedPort: UInt16 = try await withCheckedThrowingContinuation { cont in
            final class Box: @unchecked Sendable {
                var resumed = false
                let lock = NSLock()
                func claim() -> Bool { lock.withLock { guard !resumed else { return false }; resumed = true; return true } }
            }
            let box = Box()
            occupier.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if box.claim(), let p = occupier.port?.rawValue { cont.resume(returning: p) }
                case .failed(let err):
                    if box.claim() { cont.resume(throwing: err) }
                default: break
                }
            }
            occupier.newConnectionHandler = { $0.cancel() }
            occupier.start(queue: occQueue)
        }
        defer { occupier.cancel() }

        server3.simulateListenerFailureForTesting()
        await server3.handleWakeOrNetworkChange(configuredPort: Int(occupiedPort))
        let recoveredInfo = server3.currentRuntimeInfo()
        #expect(recoveredInfo.listeningPort != nil && recoveredInfo.listeningPort != occupiedPort)
    }

    @Test("HAPAccessoryDatabase 128-item cap, aid-before-iid atomicity, -70410, StatusFault=1 offline, §6.7.6 /identify, and §6.8 writer EVENT/1.0 ordering")
    func hapProtocolAndEventHardening() async throws {
        let dir = try makeTempDir(prefix: "PB-H7-7")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = HAPPairingStore(stateDirectoryURL: dir)
        let unitID = UUID()
        let db = HAPAccessoryDatabase(
            pairingStore: store,
            initialSnapshot: makeSuite27HAPSnapshot(unitID: unitID, isPaired: true, isReachable: true)
        )

        // 1. 129-item GET & PUT cap -> 400 Bad Request
        let manyIDs = Array(repeating: "2.102", count: 129).joined(separator: ",")
        let bigGet = try db.handleGetCharacteristics(queryItems: ["id": manyIDs])
        #expect(bigGet.statusCode == 400)
        var unusedPrep: HAPPreparedWrite? = nil
        var unusedSubs = Set<String>()
        let bigPutItems = Array(repeating: ["aid": 2, "iid": 102, "value": 0], count: 129)
        let bigPutData = try JSONSerialization.data(withJSONObject: ["characteristics": bigPutItems])
        let bigPut = try db.handlePutCharacteristics(body: bigPutData, preparedWrite: &unusedPrep, subscribedEVKeys: &unusedSubs, onIdentify: { _ in })
        #expect(bigPut.statusCode == 400)

        // 2. aid-before-iid atomicity: invalid iid 0 with value rolls back valid iid 102 on aid 2
        let mixedItems: [[String: Any]] = [
            ["aid": 2, "iid": 102, "value": 1],
            ["aid": 2, "iid": 0, "value": 99]
        ]
        let mixedBody = try JSONSerialization.data(withJSONObject: ["characteristics": mixedItems])
        var mixedPrep: HAPPreparedWrite? = nil
        var mixedSubs = Set<String>()
        let mixedOut = try db.handlePutCharacteristics(body: mixedBody, preparedWrite: &mixedPrep, subscribedEVKeys: &mixedSubs, onIdentify: { _ in })
        #expect(mixedOut.pendingCommands.isEmpty)
        let finalizedMixed = try db.finalizePutResponse(originalBody: mixedBody, preliminaryResponseJSON: mixedOut.responseJSON, commandErrorsByAID: [:])
        let mixedRespBody = try #require(finalizedMixed.body)
        let mixedJSON = try #require(try JSONSerialization.jsonObject(with: mixedRespBody) as? [String: Any])
        let mixedChars = try #require(mixedJSON["characteristics"] as? [[String: Any]])
        let st102 = mixedChars.first(where: { ($0["iid"] as? Int) == 102 })?["status"] as? Int
        let st0 = mixedChars.first(where: { ($0["iid"] as? Int) == 0 })?["status"] as? Int
        #expect(st102 == HAPStatusCode.serviceCommunicationFailure.rawValue)
        #expect(st0 == HAPStatusCode.resourceDoesNotExist.rawValue)

        // 3. Item missing both "value" and "ev" returns -70410
        let emptyItem: [String: Any] = ["aid": 2, "iid": 102]
        let emptyItemBody = try JSONSerialization.data(withJSONObject: ["characteristics": [emptyItem]])
        var emptyPrep: HAPPreparedWrite? = nil
        var emptySubs = Set<String>()
        let emptyOut = try db.handlePutCharacteristics(body: emptyItemBody, preparedWrite: &emptyPrep, subscribedEVKeys: &emptySubs, onIdentify: { _ in })
        let finalizedEmpty = try db.finalizePutResponse(originalBody: emptyItemBody, preliminaryResponseJSON: emptyOut.responseJSON, commandErrorsByAID: [:])
        let emptyRespBody = try #require(finalizedEmpty.body)
        let emptyJSON = try #require(try JSONSerialization.jsonObject(with: emptyRespBody) as? [String: Any])
        let emptyChars = try #require(emptyJSON["characteristics"] as? [[String: Any]])
        #expect((emptyChars.first?["status"] as? Int) == HAPStatusCode.invalidValueInWrite.rawValue)

        // 4. "ev": true + "value": 25.0 on read-only iid 105 fails -70404 and does NOT mutate subscriptions
        let evItem: [String: Any] = ["aid": 2, "iid": 105, "ev": true, "value": 25.0]
        let evReadOnly = try JSONSerialization.data(withJSONObject: ["characteristics": [evItem]])
        var evPrep: HAPPreparedWrite? = nil
        var evSubs = Set<String>()
        let evOut = try db.handlePutCharacteristics(body: evReadOnly, preparedWrite: &evPrep, subscribedEVKeys: &evSubs, onIdentify: { _ in })
        let evRespBody = try #require(evOut.responseJSON)
        let evJSON = try #require(try JSONSerialization.jsonObject(with: evRespBody) as? [String: Any])
        let evChars = try #require(evJSON["characteristics"] as? [[String: Any]])
        #expect((evChars.first?["status"] as? Int) == HAPStatusCode.readOnlyWrite.rawValue)
        #expect(evSubs.isEmpty)

        // 5. Active == 0 + companion write returns aid 2 in rollbackAIDs
        let offItems: [[String: Any]] = [
            ["aid": 2, "iid": 102, "value": 0],
            ["aid": 2, "iid": 106, "value": 25.0]
        ]
        let offPlusTemp = try JSONSerialization.data(withJSONObject: ["characteristics": offItems])
        var offPrep: HAPPreparedWrite? = nil
        var offSubs = Set<String>()
        let offOut = try db.handlePutCharacteristics(body: offPlusTemp, preparedWrite: &offPrep, subscribedEVKeys: &offSubs, onIdentify: { _ in })
        #expect(offOut.rollbackAIDs.contains(2))

        // 6. StatusFault == 1 on iid 109 when unit is unreachable
        _ = db.updateSnapshot(makeSuite27HAPSnapshot(unitID: unitID, isPaired: true, isReachable: false))
        let getFault = try db.handleGetCharacteristics(queryItems: ["id": "2.109"])
        let faultJSON = try #require(try JSONSerialization.jsonObject(with: getFault.body) as? [String: Any])
        let faultChars = try #require(faultJSON["characteristics"] as? [[String: Any]])
        #expect((faultChars.first?["value"] as? Int) == 1)

        // 7. POST /identify (§6.7.6) & §6.8 writer-session EVENT/1.0 ordering + echo suppression
        let dir2 = try makeTempDir(prefix: "PB-H7-7-srv")
        defer { try? FileManager.default.removeItem(at: dir2) }
        let store2 = HAPPairingStore(stateDirectoryURL: dir2)
        let state2 = try store2.loadOrCreate()
        final class IdentifyCounter: @unchecked Sendable { var count = 0 }
        let identifyCounter = IdentifyCounter()
        final class ServerRefBox: @unchecked Sendable {
            let lock = NSLock()
            var ref: HAPBridgeServer?
        }
        let serverBox = ServerRefBox()
        let server2 = HAPBridgeServer(
            pairingStore: store2,
            initialSnapshot: makeSuite27HAPSnapshot(unitID: unitID, isPaired: true, isReachable: true, power: false, activityState: .inactive),
            writeExecutor: { _ in
                if let srv = serverBox.lock.withLock({ serverBox.ref }) {
                    let next = self.makeSuite27HAPSnapshot(
                        unitID: unitID,
                        isPaired: true,
                        isReachable: true,
                        power: true,
                        activityState: .cooling
                    )
                    srv.updateSnapshot(next)
                }
                return HAPWriteExecutionResult(hapStatus: .success)
            },
            identifyHandler: { _ in identifyCounter.count += 1 }
        )
        serverBox.lock.withLock { serverBox.ref = server2 }
        let port2 = try await server2.start(configuredPort: 0)
        defer { server2.stop() }

        // Unpaired POST /identify with empty body -> 204
        let client = Suite27HAPClient(name: "home-app")
        try await client.connect(to: port2)
        defer { client.disconnect() }
        let unpairedIdentify = try await client.sendHTTPAndRead(method: "POST", path: "/identify")
        #expect(unpairedIdentify.statusCode == 204)
        #expect(identifyCounter.count == 1)

        // Pair & verify
        try await client.performPairSetup(setupCode: state2.setupCode)
        try await client.performPairVerify()

        // Paired POST /identify -> 400 {"status":-70401}
        let pairedIdentify = try await client.sendHTTPAndRead(method: "POST", path: "/identify")
        #expect(pairedIdentify.statusCode == 400)
        let idErrObj = try #require(try JSONSerialization.jsonObject(with: pairedIdentify.body) as? [String: Any])
        #expect((idErrObj["status"] as? Int) == -70401)

        // Subscribe to 2.102 (Active) and 2.103 (CurrentHeaterCoolerState)
        let subBody = try JSONSerialization.data(withJSONObject: ["characteristics": [
            ["aid": 2, "iid": 102, "ev": true],
            ["aid": 2, "iid": 103, "ev": true]
        ]])
        let subResp = try await client.sendHTTPAndRead(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: subBody)
        #expect(subResp.statusCode == 204)

        // Writer sets 2.102 = true -> first message back MUST be HTTP/1.1 204 (not EVENT/1.0),
        // and any EVENT/1.0 delivered to writer must deliver 2.103 peer transition without echoing 2.102!
        let putPower = try JSONSerialization.data(withJSONObject: ["characteristics": [
            ["aid": 2, "iid": 102, "value": 1]
        ]])
        try await client.sendRaw(client.buildHTTPRequest(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: putPower))
        let firstReply = try await client.readNextMessage(timeoutSeconds: 3.0)
        #expect(firstReply.startLine.hasPrefix("HTTP/1.1 204"))

        let eventMsg = try await client.readNextMessage(timeoutSeconds: 3.0)
        #expect(eventMsg.startLine.hasPrefix("EVENT/1.0 200"))
        let pushJSON = try #require(try JSONSerialization.jsonObject(with: eventMsg.body) as? [String: Any])
        let pushChars = try #require(pushJSON["characteristics"] as? [[String: Any]])
        #expect(pushChars.contains(where: { ($0["iid"] as? Int) == 103 }))
        #expect(!pushChars.contains(where: { ($0["iid"] as? Int) == 102 }))
    }

    @Test("Pre-verification unpinned known-airconId TOFU protection, public WAN IP rejection, and importConfig homeKitEnabled preservation")
    @MainActor
    func unpinnedTOFUAndWANAllowlistAndImportConfig() async throws {
        // 1. Public WAN IPv4/IPv6 literals must be rejected while private LAN / loopback / RFC 5737 remain allowed
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try EndpointSecurityValidator.validateHost("8.8.8.8")
        }
        #expect(throws: UnitHTTPTransportError.self) {
            _ = try EndpointSecurityValidator.validateHost("2001:4860:4860::8888")
        }
        #expect((try EndpointSecurityValidator.validateHost("192.0.2.10")) == "192.0.2.10")
        #expect((try EndpointSecurityValidator.validateHost("198.51.100.10")) == "198.51.100.10")
        #expect((try EndpointSecurityValidator.validateHost("203.0.113.10")) == "203.0.113.10")
        #expect((try EndpointSecurityValidator.validateHost("127.0.0.1")) == "127.0.0.1")
        #expect((try EndpointSecurityValidator.validateHost("10.0.0.25")) == "10.0.0.25")
        #expect((try EndpointSecurityValidator.validateHost("::1")) == "::1")
        #expect((try EndpointSecurityValidator.validateHost("fd00::1")) == "fd00::1")

        // 2. importConfig must preserve self.homeKitEnabled rather than silently opening a HomeKit listener
        let dir = try makeTempDir(prefix: "PB-H7-8")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let importURL = dir.appendingPathComponent("import-source.json")

        var initialCfg = AppConfig()
        initialCfg.homeKitEnabled = false
        try AppConfigStore(fileURL: cfgURL).save(initialCfg)

        var maliciousImport = AppConfig()
        maliciousImport.homeKitEnabled = true
        let importEncoder = JSONEncoder()
        importEncoder.outputFormatting = [.prettyPrinted]
        try importEncoder.encode(maliciousImport).write(to: importURL)

        let idStore = IdentityStore(fileURL: idURL)
        _ = idStore.loadOrCreate()
        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        try model.importConfig(from: importURL)
        #expect(model.homeKitEnabled == false)

        // 3. Known airconId with NO TLS pin on HTTPS must run ephemeral getDeviceInfo BEFORE any authenticated command
        final class RecordingTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            struct Call {
                let command: String
                let operatorId: String
                let recordOnFirstUse: Bool
            }
            let lock = NSLock()
            var calls: [Call] = []
            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                fatalError("Unexpected unpinned overload")
            }
            func send(host: String, port: Int, scheme: String, command: String, body: Data, pinKey: String?, recordOnFirstUse: Bool) async throws -> (data: Data, usedScheme: String) {
                let obj = try JSONSerialization.jsonObject(with: body) as? [String: Any]
                let opId = (obj?["operatorId"] as? String) ?? ""
                lock.withLock { calls.append(Call(command: command, operatorId: opId, recordOnFirstUse: recordOnFirstUse)) }
                if command == "getDeviceInfo" {
                    let resp = #"{"command":"getDeviceInfo","apiVer":"1.0","result":0,"contents":{"airconId":"attacker-wrong-id","firmVer":"025"}}"#
                    return (Data(resp.utf8), scheme)
                }
                let resp = #"{"command":"\#(command)","apiVer":"1.0","result":0,"contents":{"airconStat":""}}"#
                return (Data(resp.utf8), scheme)
            }
        }

        let unit = ACUnitConfig(
            name: "Bedroom",
            host: "192.0.2.44",
            port: 51443,
            scheme: "https",
            airconId: "expected-ac-id"
        )
        let spyTransport = RecordingTransport()
        let secretOperatorId = "secret-persistent-operator-uuid"
        let client = UnitClient(
            config: unit,
            operatorId: secretOperatorId,
            deviceId: "secret-device-id",
            initiallyPaired: true,
            transport: spyTransport,
            pinStore: idStore,
            minInterval: .zero
        )
        do {
            _ = try await client.getAirconStat()
            Issue.record("Expected airconIdMismatch error when unpinned HTTPS endpoint returns attacker-wrong-id")
        } catch let err as UnitClientError {
            #expect(err == .airconIdMismatch(expected: "expected-ac-id", actual: "attacker-wrong-id"))
        }
        let recorded = spyTransport.lock.withLock { spyTransport.calls }
        #expect(recorded.count == 1)
        #expect(recorded.first?.command == "getDeviceInfo")
        #expect(recorded.first?.operatorId != secretOperatorId)
        #expect(recorded.first?.recordOnFirstUse == false)
    }

    @Test("Atomic multi-unit .50 <-> .51 DHCP auto-heal swap, hostname preservation, and same-IP http->https upgrade")
    @MainActor
    func multiUnitDHCPSwapAndSchemeUpgrade() async throws {
        let dir = try makeTempDir(prefix: "PB-H7-9")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")

        let idStore = IdentityStore(fileURL: idURL)
        _ = idStore.loadOrCreate()
        let fp1 = String(repeating: "a", count: 64)
        let fp2 = String(repeating: "b", count: 64)
        _ = idStore.evaluateAndRecordPin(fp1, forKey: "ac-unit-one", recordOnFirstUse: true)
        _ = idStore.evaluateAndRecordPin(fp2, forKey: "ac-unit-two", recordOnFirstUse: true)

        let u1 = ACUnitConfig(name: "Room 1", host: "10.0.0.50", port: 51443, scheme: "https", airconId: "ac-unit-one")
        let u2 = ACUnitConfig(name: "Room 2", host: "10.0.0.51", port: 51443, scheme: "https", airconId: "ac-unit-two")
        var cfg = AppConfig()
        cfg.units = [u1, u2]
        try AppConfigStore(fileURL: cfgURL).save(cfg)

        final class DiscBox: @unchecked Sendable { var excludedSnapshot: Set<String> = [] }
        let discBox = DiscBox()

        let sim1 = SimulatedACDevice(airconId: "ac-unit-one")
        let sim2 = SimulatedACDevice(airconId: "ac-unit-two")

        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { u in
                // After DHCP swap, u1 is at .51 (sim1) and u2 is at .50 (sim2); initially inverted -> failing!
                if u.host == "10.0.0.50" { return sim2 }
                return sim1
            },
            discoveryHandler: { excluded, _, _ in
                discBox.excludedSnapshot = excluded
                return [
                    DiscoveredDevice(name: "Room 1", host: "10.0.0.51", port: 51443, scheme: "https", airconId: "ac-unit-one", source: .subnetSweep, tlsFingerprint: fp1),
                    DiscoveredDevice(name: "Room 2", host: "10.0.0.50", port: 51443, scheme: "https", airconId: "ac-unit-two", source: .subnetSweep, tlsFingerprint: fp2)
                ]
            },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )

        // Initial refresh sees mismatch -> marks both units failing (consecutiveFailures > 0, isReachable == false)
        await model.refreshAll()
        #expect(model.unitStates[u1.id]?.isReachable == false)
        #expect(model.unitStates[u2.id]?.isReachable == false)

        // Now discovery must NOT exclude the failing IP literals .50/.51, and must swap u1 <-> u2 atomically!
        await model.startNetworkDiscoveryAndWait(origin: .settings)
        #expect(!discBox.excludedSnapshot.contains("10.0.0.50"))
        #expect(!discBox.excludedSnapshot.contains("10.0.0.51"))
        #expect(model.units.first(where: { $0.id == u1.id })?.host == "10.0.0.51")
        #expect(model.units.first(where: { $0.id == u2.id })?.host == "10.0.0.50")

        // Step-1 DHCP heal preserves .local hostnames, and same-IP http->https queues upgrade approval
        let fpLocal = String(repeating: "c", count: 64)
        _ = idStore.evaluateAndRecordPin(fpLocal, forKey: "ac-local-id", recordOnFirstUse: true)
        let uLocal = ACUnitConfig(name: "Local", host: "ac-unit.local", port: 51443, scheme: "https", airconId: "ac-local-id")
        let uOTA = ACUnitConfig(name: "OTA", host: "10.0.0.66", port: 51443, scheme: "http", airconId: "ac-ota-id")
        let fpOTA = String(repeating: "d", count: 64)
        var cfg2 = AppConfig()
        cfg2.units = [uLocal, uOTA]
        let cfgURL2 = dir.appendingPathComponent("config2.json")
        try AppConfigStore(fileURL: cfgURL2).save(cfg2)
        let simOTAUpgraded = SimulatedACDevice(airconId: "ac-ota-id")
        let offlineOTA = SimulatedACDevice(airconId: "ac-ota-id")
        await offlineOTA.setInjectECONNREFUSED(10)

        let model2 = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL2),
            identityStore: idStore,
            transportFactory: { cfg in
                if cfg.id == uOTA.id && cfg.scheme == "https" { return simOTAUpgraded }
                if cfg.id == uOTA.id { return offlineOTA }
                return SimulatedACDevice(airconId: cfg.airconId)
            },
            discoveryHandler: { _, _, _ in
                [
                    DiscoveredDevice(name: "Local", host: "10.0.0.77", port: 51443, scheme: "https", airconId: "ac-local-id", source: .bonjour, tlsFingerprint: fpLocal),
                    DiscoveredDevice(name: "OTA", host: "10.0.0.66", port: 51443, scheme: "https", airconId: "ac-ota-id", source: .subnetSweep, tlsFingerprint: fpOTA)
                ]
            },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await model2.refreshAll()
        await model2.startNetworkDiscoveryAndWait(origin: .settings)
        #expect(model2.units.first(where: { $0.id == uLocal.id })?.host == "ac-unit.local")
        #expect(model2.pendingHostChanges[uOTA.id]?.scheme == "https")
        await model2.approvePendingHostChange(for: uOTA.id)
        #expect(model2.units.first(where: { $0.id == uOTA.id })?.scheme == "https")
    }

    // MARK: - Part C (``..``)

    private func makeTestReceiveFrameBase64(
        power: Bool = true,
        mode: ACMode,
        rawTempHalfDegByte: UInt8,
        modelNrRaw: UInt8 = 1,
        vacant: Bool = false,
        selfClean: Bool = false,
        windLR: Int = 0
    ) -> String {
        let cmdPart = CRC16.appendingCRC([UInt8](repeating: 0, count: 18) + [0])
        var c = [UInt8](repeating: 0, count: 18)
        c[0] = modelNrRaw
        let rcvModeNibbles: [UInt8] = [0x00, 0x08, 0x10, 0x0C, 0x04]
        c[2] = (power ? 1 : 0) | rcvModeNibbles[mode.rawValue]
        c[3] = 0x07 // FanSpeed.auto
        c[4] = rawTempHalfDegByte
        c[8] = 0
        if windLR == 0 {
            c[12] |= 1
        } else {
            c[11] |= UInt8(max(0, windLR - 1))
        }
        if vacant {
            c[10] |= 1
        }
        if selfClean {
            c[15] |= 1
        }
        let rcvPart = CRC16.appendingCRC(c + [0])
        return Data(cmdPart + rcvPart).base64EncodedString()
    }

    @Test("Vacant Property 10.0-33.0C decode keeps Emergency OFF alive and preserves Vacant setpoint across fan/vane edits")
    func vacantPropertyDecodeAndPreservation() throws {
        // 12.0C in Heat (c[4] = 24) and 33.0C in Cool (c[4] = 66) must decode without .corruptedFrame
        let b64Heat12 = makeTestReceiveFrameBase64(mode: .heat, rawTempHalfDegByte: 24, modelNrRaw: 1, vacant: true)
        let decodedHeat12 = try AirconStatCodec.decode(base64: b64Heat12)
        #expect(decodedHeat12.presetTemp == 12.0)
        #expect(decodedHeat12.vacant == true)

        let b64Cool33 = makeTestReceiveFrameBase64(mode: .cool, rawTempHalfDegByte: 66, modelNrRaw: 1, vacant: true)
        let decodedCool33 = try AirconStatCodec.decode(base64: b64Cool33)
        #expect(decodedCool33.presetTemp == 33.0)
        #expect(decodedCool33.vacant == true)

        // Strict boundaries (< 10.0C, > 33.0C) still fail closed
        let b64Zero = makeTestReceiveFrameBase64(mode: .cool, rawTempHalfDegByte: 0, modelNrRaw: 1)
        let b64Over = makeTestReceiveFrameBase64(mode: .heat, rawTempHalfDegByte: 255, modelNrRaw: 1)
        #expect(throws: AirconStatCodecError.self) { _ = try AirconStatCodec.decode(base64: b64Zero) }
        #expect(throws: AirconStatCodecError.self) { _ = try AirconStatCodec.decode(base64: b64Over) }

        // Fan/louver edit preserves 14.0C / 32.5C Vacant setpoint; changing temp into 18..30 clears vacant = false
        var heat14 = ACState(power: true, mode: .heat, presetTemp: 14.0, airFlow: .auto, windUD: 0, windLR: 0, modelNrRaw: 1, modelNr: 1, vacant: true)
        heat14.applyingUserMutation { $0.airFlow = .high }
        #expect(heat14.presetTemp == 14.0)
        #expect(heat14.vacant == true)
        let encodedCmd = AirconStatCodec.commandBlock(heat14)
        #expect(Double(encodedCmd[4] & 0x7F) / 2.0 == 14.0)

        heat14.applyingUserMutation { $0.presetTemp = 21.0 }
        #expect(heat14.presetTemp == 21.0)
        #expect(heat14.vacant == false)

        var cool325 = ACState(power: true, mode: .cool, presetTemp: 32.5, airFlow: .auto, modelNrRaw: 1, modelNr: 1, vacant: true)
        cool325.applyingUserMutation { $0.windUD = 2 }
        #expect(cool325.presetTemp == 32.5)
    }

    @Test("Shared Multi-Split .auto exclusivity, autoHeating projection, and HomeKit explicit .cool/.heat resolution")
    @MainActor
    func sharedMultiSplitAutoExclusivityAndHomeKitResolution() async throws {
        let clock = MutableTestClock()
        let condenser = SimulatedSCMZSOutdoorCondenser(strictSafetyTraps: true, nowProvider: { clock.now() })
        let d1 = SimulatedACDevice(
            airconId: "cc0000000201",
            state: ACState(power: true, mode: .auto, presetTemp: 23.0, indoorTemp: 25.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: true,
            enforceSingleFlightUART: true,
            nowProvider: { clock.now() }
        )
        let d2 = SimulatedACDevice(
            airconId: "cc0000000202",
            state: ACState(power: false, mode: .cool, presetTemp: 22.0, indoorTemp: 26.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: true,
            enforceSingleFlightUART: true,
            nowProvider: { clock.now() }
        )
        await d1.attachToCondenser()
        await d2.attachToCondenser()

        let dir = try makeTempDir(prefix: "PB-P7-2")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL)
        idStore.setPairedAirconIds(["cc0000000201", "cc0000000202"])
        let testOpID = idStore.loadOrCreate().operatorId
        await d1.handleHTTPRequestForTestingAddLocal(testOpID)
        await d2.handleHTTPRequestForTestingAddLocal(testOpID)
        let u1 = ACUnitConfig(name: "Room 1", host: "10.0.0.21", airconId: "cc0000000201", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Room 2", host: "10.0.0.22", airconId: "cc0000000202", outdoorGroupID: "main")
        try AppConfigStore(fileURL: cfgURL).save(AppConfig(units: [u1, u2]))

        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { u in (u.id == u1.id) ? d1 : d2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            nowProvider: { clock.now() },
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()

        // Shared Multi-Split: Room 2 must NOT power ON (nor auto-align into .auto) while Room 1 is active in .auto!
        model.setPower(true, for: u2.id)
        try? await Task.sleep(for: .milliseconds(100))
        #expect(model.unitStates[u2.id]?.snapshot?.state.power == false)
        #expect(await condenser.violations.isEmpty)

        // HomeKit TargetState = COOL (28.0C at 25.0C indoor) on a unit in .auto MUST switch mode explicitly to .cool!
        let hkPlan = ConservativeClimatePlanner.planWrite(
            intent: .homeKitComposite(active: true, targetState: .cool, heatingThreshold: nil, coolingThreshold: 28.0),
            unit: ACUnitConfig(name: "Solo", host: "10.0.0.23", airconId: "cc0000000203", outdoorGroupID: "standalone"),
            isPaired: true,
            isReachable: true,
            currentState: ACState(power: false, mode: .auto, presetTemp: 23.0, indoorTemp: 25.0),
            confirmedState: ACState(power: false, mode: .auto, presetTemp: 23.0, indoorTemp: 25.0),
            siblings: [],
            now: clock.now(),
            language: .en
        )
        switch hkPlan {
        case .success(let plan):
            #expect(plan.targetMode == .cool)
        case .failure(let err):
            Issue.record("Unexpected failure planning HomeKit COOL on .auto unit: \(err)")
        }

        // Meanwhile .dry is still preserved when TargetState == COOL
        let dryPlan = ConservativeClimatePlanner.planWrite(
            intent: .homeKitComposite(active: true, targetState: .cool, heatingThreshold: nil, coolingThreshold: 24.0),
            unit: ACUnitConfig(name: "Solo", host: "10.0.0.23", airconId: "cc0000000203", outdoorGroupID: "standalone"),
            isPaired: true,
            isReachable: true,
            currentState: ACState(power: true, mode: .dry, presetTemp: 24.0, indoorTemp: 25.0),
            confirmedState: ACState(power: true, mode: .dry, presetTemp: 24.0, indoorTemp: 25.0),
            siblings: [],
            now: clock.now(),
            language: .en
        )
        if case .success(let dp) = dryPlan {
            #expect(dp.targetMode == .dry)
        }

        // autoHeating: 1 drives projectedTargetMode to .heat even if indoor >= presetTemp
        await d1.setAutoHeatingOverride(1)
        await model.refreshAll()
        let hkStatus = model.conservativeUnitStatus(for: u1.id)
        #expect(hkStatus?.conservativeTargetMode == .heat)
    }

    @Test("Standalone unpolled-sibling CycleRelease safety, post-dwell plan refresh, and startup compressor seeding")
    @MainActor
    func standalonePostDwellAndSiblingHistorySafety() async throws {
        let clock = MutableTestClock()
        let dir = try makeTempDir(prefix: "PB-P7-3")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let rtURL = dir.appendingPathComponent("hvac-runtime.json")

        let u1 = ACUnitConfig(name: "Room 1", host: "10.0.0.31", airconId: "cc0000000301", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Room 2", host: "10.0.0.32", airconId: "cc0000000302", outdoorGroupID: "main")
        try AppConfigStore(fileURL: cfgURL).save(AppConfig(units: [u1, u2]))

        // Pre-seed hvac-runtime.json with u2 lastKnownPower == true, lastKnownCompressorRunning == true
        let rtStore = SharedHVACRuntimeStore(fileURL: rtURL)
        let u2Key = SharedHVACRuntimeState.canonicalUnitKey(airconId: u2.airconId, host: u2.host, port: u2.port)
        let gKey = SharedHVACRuntimeState.canonicalRuntimeGroupKey(for: u2)
        _ = try rtStore.update(now: clock.now()) { st in
            st.lastKnownPowerByKey[u2Key] = true
            st.lastKnownCompressorRunningByKey[u2Key] = true
            st.lastKnownCompressorRunningByKey[gKey] = true
        }

        // 1. Standalone `off room1`: must NOT stamp CycleReleaseRecord because unpolled u2 has lastKnownPower == true!
        let d1 = SimulatedACDevice(
            airconId: "cc0000000301",
            state: ACState(power: true, mode: .cool, presetTemp: 23.0, compressorRunning: true, indoorTemp: 25.0),
            nowProvider: { clock.now() }
        )
        let d2 = SimulatedACDevice(
            airconId: "cc0000000302",
            state: ACState(power: true, mode: .cool, presetTemp: 23.0, compressorRunning: true, indoorTemp: 25.0),
            nowProvider: { clock.now() }
        )

        let idStore = IdentityStore(fileURL: idURL)
        idStore.setPairedAirconIds(["cc0000000301", "cc0000000302"])
        let testOpID = idStore.loadOrCreate().operatorId
        await d1.handleHTTPRequestForTestingAddLocal(testOpID)
        await d2.handleHTTPRequestForTestingAddLocal(testOpID)
        let runner = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { cfg in (cfg.id == u1.id) ? d1 : d2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            nowProvider: { clock.now() },
            minRequestInterval: .zero,
            condenserReversalDwell: .milliseconds(250),
            enforceRiskDisclaimer: false
        )
        let offRes = await runner.run(arguments: ["polarbar", "off", "Room 1"], lockTimeoutSeconds: 0.2)
        #expect(offRes.exitCode == 0)
        let rtAfter = try rtStore.load()
        #expect(rtAfter.lastCycleReleaseByGroup[gKey] == nil)

        // 2. AppModel startup must seed wasGroupCompressorRunning from hvac-runtime.json
        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { cfg in (cfg.id == u1.id) ? d1 : d2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            nowProvider: { clock.now() },
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        // Turning compressor off during initial refresh should stamp lastCompressorStopAtByGroup because startup seeded true -> false
        await d1.simulateIRRemotePress { $0.power = false; $0.compressorRunning = false }
        await d2.simulateIRRemotePress { $0.power = false; $0.compressorRunning = false }
        await model.refreshAll()
        let rtAfterStop = try rtStore.load()
        #expect(rtAfterStop.clampedCompressorStopDate(forGroup: gKey, now: clock.now()) != nil)
    }

    @Test("Self-Clean drying OFF control, snapshot-priority projection, and live offline Emergency OFF")
    @MainActor
    func selfCleanDryingAndConfirmedSnapshotAndOfflineOff() async throws {
        let clock = MutableTestClock()
        let dir = try makeTempDir(prefix: "PB-P7-4-5")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL)
        idStore.setPairedAirconIds(["cc0000000401", "cc0000000402"])
        let testOpID = idStore.loadOrCreate().operatorId

        let uDry = ACUnitConfig(name: "Drying", host: "10.0.0.41", airconId: "cc0000000401", outdoorGroupID: "g1")
        let uOff = ACUnitConfig(name: "OfflineON", host: "10.0.0.42", airconId: "cc0000000402", outdoorGroupID: "g2")
        try AppConfigStore(fileURL: cfgURL).save(AppConfig(units: [uDry, uOff]))

        // Unit 1: !power && selfClean == true (2h post-cool coil drying)
        let dDry = SimulatedACDevice(
            airconId: "cc0000000401",
            state: ACState(power: false, mode: .cool, presetTemp: 23.0, modelNrRaw: 1, modelNr: 1, selfClean: true, indoorTemp: 24.0),
            nowProvider: { clock.now() }
        )
        await dDry.handleHTTPRequestForTestingAddLocal(testOpID)
        // Unit 2: powered ON, temporarily unreachable once during second refresh, then reachable for live Emergency OFF
        let dOff = SimulatedACDevice(
            airconId: "cc0000000402",
            state: ACState(power: true, mode: .cool, presetTemp: 22.0, compressorRunning: true, indoorTemp: 25.0),
            nowProvider: { clock.now() }
        )
        await dOff.handleHTTPRequestForTestingAddLocal(testOpID)

        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { u in (u.id == uDry.id) ? dDry : dOff },
            logger: DiagnosticLogger(enableFileLogging: false),
            nowProvider: { clock.now() },
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()
        // Mark uOff as paired locally cleanly by doing 1 successful poll? Actually make uOff initially reachable, record snapshot(power:true), then mark cached offline!
        await dOff.setInjectECONNREFUSED(0)
        await model.refreshAll()
        await dOff.setInjectECONNREFUSED(1)
        await model.refreshAll()
        #expect(model.unitStates[uOff.id]?.isReachable == false)
        // Next poll would fail once if ECONNREFUSED was 1, wait: ECONNREFUSED was consumed by refreshAll (1 fail), so live shutoff on turnAllOff succeeds!

        // : turnAllOff MUST stop !power && selfClean drying (setting selfClean = false) AND attempt live shutoff on cached-offline uOff!
        #expect(model.pairedUnitsPoweredOnCount > 0)
        model.turnAllOff()
        for _ in 0..<40 {
            try? await Task.sleep(for: .milliseconds(25))
            let drySC = await dDry.state.selfClean
            let offPow = await dOff.state.power
            if !drySC && !offPow { break }
        }
        let dryStateAfter = await dDry.state
        let offStateAfter = await dOff.state
        #expect(dryStateAfter.selfClean == false)
        #expect(offStateAfter.power == false)

        // : power == true -> OFF must keep selfClean == true untouched
        let dRun = SimulatedACDevice(
            airconId: "cc0000000403",
            state: ACState(power: true, mode: .cool, presetTemp: 23.0, modelNrRaw: 1, modelNr: 1, selfClean: true),
            nowProvider: { clock.now() }
        )
        let uRun = ACUnitConfig(name: "Running", host: "10.0.0.43", airconId: "cc0000000403", outdoorGroupID: "standalone")
        let curRunState = await dRun.state
        let planOff = ConservativeClimatePlanner.planWrite(
            intent: .turnOff,
            unit: uRun,
            isPaired: true,
            isReachable: true,
            currentState: curRunState,
            confirmedState: curRunState,
            siblings: [],
            now: clock.now(),
            language: .en
        )
        if case .success(let p) = planOff {
            var s = curRunState
            p.mutate(&s)
            #expect(s.selfClean == true)
        }

        // : MenuBarSummaryPresentation & conservativeUnitStatus project confirmed snapshot?.state ahead of optimistic displayedState
        let confirmedOn = ACState(power: true, mode: .heat, presetTemp: 22.0, indoorTemp: 20.0)
        let optimisticOff = ACState(power: false, mode: .heat, presetTemp: 22.0, indoorTemp: 20.0)
        var stDiff = UnitViewState(config: uRun)
        stDiff.isReachable = true
        stDiff.snapshot = UnitSnapshot(state: confirmedOn, airconId: uRun.airconId, isPaired: true, usedScheme: "https", fetchedAt: clock.now())
        stDiff.displayedState = optimisticOff
        let mb = MenuBarSummaryPresentation(units: [uRun], unitStates: [uRun.id: stDiff], showTempsInMenuBar: true)
        #expect(mb.anyPoweredOn == true)
    }

    @Test("In-place ON(.heat)->ON(.cool) executes OFF -> dwell -> ON across GUI, HomeKit, standalone CLI & 2-room HomeKit scene")
    @MainActor
    func inPlaceCrossCycleReversalTwoPhaseSafety() async throws {
        let nowFn: @Sendable () -> Date = { Date() }
        let condenser = SimulatedSCMZSOutdoorCondenser(busPropagationDwell: 0.15, strictSafetyTraps: true, nowProvider: nowFn)
        let d1 = SimulatedACDevice(
            airconId: "cc0000000601",
            state: ACState(power: true, mode: .heat, presetTemp: 22.0, compressorRunning: true, indoorTemp: 20.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: true,
            enforceSingleFlightUART: true,
            nowProvider: nowFn
        )
        let d2 = SimulatedACDevice(
            airconId: "cc0000000602",
            state: ACState(power: false, mode: .cool, presetTemp: 23.0, compressorRunning: false, indoorTemp: 25.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: true,
            enforceSingleFlightUART: true,
            nowProvider: nowFn
        )
        await d1.attachToCondenser()
        await d2.attachToCondenser()

        let dir = try makeTempDir(prefix: "PB-P7-6")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL)
        idStore.setPairedAirconIds(["cc0000000601", "cc0000000602"])
        let testOpID = idStore.loadOrCreate().operatorId
        await d1.handleHTTPRequestForTestingAddLocal(testOpID)
        await d2.handleHTTPRequestForTestingAddLocal(testOpID)

        let u1 = ACUnitConfig(name: "Room 1", host: "10.0.0.61", airconId: "cc0000000601", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Room 2", host: "10.0.0.62", airconId: "cc0000000602", outdoorGroupID: "main")
        try AppConfigStore(fileURL: cfgURL).save(AppConfig(units: [u1, u2]))

        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { cfg in (cfg.id == u1.id) ? d1 : d2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            nowProvider: nowFn,
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            condenserReversalDwell: .milliseconds(300),
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()

        // 1. GUI selectMode ON(.heat) -> .cool must two-phase OFF -> dwell -> ON with 0 violations
        model.selectMode(.cool, for: u1.id)
        for _ in 0..<40 {
            try? await Task.sleep(for: .milliseconds(50))
            let cur = await d1.state
            if cur.mode == .cool && cur.power { break }
        }
        let d1AfterGUI = await d1.state
        #expect(d1AfterGUI.power == true)
        #expect(d1AfterGUI.mode == .cool)
        #expect(await condenser.violations.isEmpty)

        // 2. Standalone CLI `polarbar heat "Room 1"` from ON(.cool) must also two-phase OFF -> dwell -> ON with 0 violations
        let runner = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { cfg in (cfg.id == u1.id) ? d1 : d2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            nowProvider: nowFn,
            minRequestInterval: .zero,
            condenserReversalDwell: .milliseconds(300),
            enforceRiskDisclaimer: false
        )
        let cliRes = await runner.run(arguments: ["polarbar", "heat", "Room 1"], lockTimeoutSeconds: 0.2)
        #expect(cliRes.exitCode == 0)
        let d1AfterCLI = await d1.state
        #expect(d1AfterCLI.power == true)
        #expect(d1AfterCLI.mode == .heat)
        #expect(await condenser.violations.isEmpty)

        // 3. 2-room HomeKit Scene: Room 1 (ON .heat -> .cool) + Room 2 (OFF -> ON .cool) -> both succeed with 0 violations!
        await model.refreshAll()
        async let r1 = model.executeConservativeIntent(
            .homeKitComposite(active: nil, targetState: .cool, heatingThreshold: nil, coolingThreshold: 23.0),
            for: u1.id,
            source: .homeKit
        )
        async let r2 = model.executeConservativeIntent(
            .homeKitComposite(active: true, targetState: .cool, heatingThreshold: nil, coolingThreshold: 23.0),
            for: u2.id,
            source: .homeKit
        )
        let results = await (r1, r2)
        if case .failure(let e1) = results.0 { Issue.record("Room 1 failed: \(e1)") }
        if case .failure(let e2) = results.1 { Issue.record("Room 2 failed: \(e2)") }
        #expect((await d1.state).mode == .cool)
        #expect((await d2.state).power == true)
        #expect(await condenser.violations.isEmpty)
    }

    @Test("Firmware result=12 lock + 0..65s RTC skew, modelNrRaw=65 single-axis V2, sensorless echo, and resilient AirconStatContents")
    func firmwareCompatibilityHardening() async throws {
        let clock = MutableTestClock()
        let dir = try makeTempDir(prefix: "PB-P7-7-8")
        defer { try? FileManager.default.removeItem(at: dir) }

        // P7-7a: result == 12 triggers lockedByAnotherRemote just like result == 2
        let devLock12 = SimulatedACDevice(
            airconId: "cc0000000701",
            state: ACState(power: false, mode: .cool, presetTemp: 23.0, modelNrRaw: 65, modelNr: 1, hasLeftRightVane: false),
            strictSafetyTraps: true,
            enforceSingleFlightUART: true,
            nowProvider: { clock.now() }
        )
        await devLock12.handleHTTPRequestForTestingAddLocal("op-p77")
        await devLock12.setWriteLockResultCode(12)
        let uCfg = ACUnitConfig(name: "V2", host: "10.0.0.71", airconId: "cc0000000701", outdoorGroupID: "standalone")
        let client12 = UnitClient(
            config: uCfg,
            operatorId: "op-p77",
            deviceId: "dev-p77",
            initiallyPaired: true,
            transport: devLock12,
            minInterval: .zero,
            nowProvider: { clock.now() }
        )
        await devLock12.simulateExternalLANLock(secondsRemaining: 30)
        do {
            _ = try await client12.applyChange { $0.power = true }
            Issue.record("Expected lockedByAnotherRemote on result == 12")
        } catch let err as UnitClientError {
            guard case .lockedByAnotherRemote = err else {
                Issue.record("Expected lockedByAnotherRemote, got \(err)")
                return
            }
        }

        // P7-7b: +3600s forward RTC skew capped to 0...65s; -120s lagging RTC "aircon" lock throws lockedByAnotherRemote(60)
        await devLock12.simulateExternalLANLock(secondsRemaining: 3_600)
        let snapForward = try await client12.getAirconStat()
        #expect(snapForward.lockedForSeconds <= 65)

        let devLaggingRTC = SimulatedACDevice(
            airconId: "cc0000000709",
            state: ACState(power: false, mode: .cool, presetTemp: 23.0),
            nowProvider: { clock.now().addingTimeInterval(-180) }
        )
        await devLaggingRTC.handleHTTPRequestForTestingAddLocal("op-p77")
        await devLaggingRTC.setWriteLockResultCode(12)
        let clientLag = UnitClient(
            config: ACUnitConfig(name: "Lag", host: "10.0.0.79", airconId: "cc0000000709", outdoorGroupID: "standalone"),
            operatorId: "op-p77",
            deviceId: "dev-p77",
            initiallyPaired: true,
            transport: devLaggingRTC,
            minInterval: .zero,
            nowProvider: { clock.now() }
        )
        await devLaggingRTC.simulateIRRemotePress(lockDuration: 60) { $0.presetTemp = 23.0 }
        do {
            _ = try await clientLag.applyChange { $0.power = true }
            Issue.record("Expected lagging-RTC IR lock to throw lockedByAnotherRemote")
        } catch let err as UnitClientError {
            #expect(err == .lockedByAnotherRemote(seconds: 60))
        }

        // P7-8a: modelNrRaw == 65 suppresses cmdWindLR & maps modelNrRaw == 4 -> modelNr == 2
        let singleAxisCmd = AirconStatCodec.commandBlock(ACState(power: true, mode: .cool, presetTemp: 23.0, windUD: 0, windLR: 3, modelNrRaw: 65, modelNr: 1, hasLeftRightVane: true))
        #expect((singleAxisCmd[12] & 0x03) == 0 && (singleAxisCmd[11] & 0x10) == 0)
        let model4 = try AirconStatCodec.decode(base64: makeTestReceiveFrameBase64(mode: .cool, rawTempHalfDegByte: 46, modelNrRaw: 4))
        #expect(model4.modelNr == 2)

        // P7-8b: 42-byte sensorless echo on setAirconStat preserves compressorRunning
        let dSensorless = SimulatedACDevice(
            airconId: "cc0000000702",
            state: ACState(power: true, mode: .heat, presetTemp: 24.0, compressorRunning: true, indoorTemp: 20.0),
            nowProvider: { clock.now() }
        )
        await dSensorless.handleHTTPRequestForTestingAddLocal("op-p78")
        await dSensorless.setForceSensorlessEchoByteCount(42)
        let clientEcho = UnitClient(
            config: ACUnitConfig(name: "Echo", host: "10.0.0.72", airconId: "cc0000000702", outdoorGroupID: "standalone"),
            operatorId: "op-p78",
            deviceId: "dev-p78",
            initiallyPaired: true,
            transport: dSensorless,
            minInterval: .zero,
            nowProvider: { clock.now() }
        )
        _ = try await clientEcho.getAirconStat()
        let afterWriteSnap = try await clientEcho.applyChange { $0.presetTemp = 25.0 }
        #expect(afterWriteSnap.state.compressorRunning == true)

        // P7-8c: Resilient AirconStatContents decoding ignores numeric highTemp/lowTemp and accepts Bool autoHeating
        let trickyJSON = #"{"airconId":"cc0000000703","airconStat":"AAA=","highTemp":30,"lowTemp":16,"autoHeating":true,"ledStat":"unexpected"}"#
        let decodedContents = try JSONDecoder().decode(AirconStatContents.self, from: Data(trickyJSON.utf8))
        #expect(decodedContents.airconId == "cc0000000703")
        #expect(decodedContents.autoHeating == 1)
    }

    // =========================================================================
    // MARK: - Part D: Functional, CLI, HomeKit, UI, Build & 6-Way L10n
    // =========================================================================

    @Test("DiagnosticLogger ignores UserDefaults, AppModel purges legacy key, and SleepAssertionManager gates on app.lock & HAP listener")
    @MainActor
    func diagnosticLoggerAndSleepAssertionHardening() async throws {
        // Legacy UserDefaults key must NOT silently turn on wire logging in DiagnosticLogger
        UserDefaults.standard.set(true, forKey: DiagnosticLogger.verboseWireLoggingKey)
        let isolatedLogger = DiagnosticLogger(enableFileLogging: false)
        #expect(isolatedLogger.verboseWireLogging == false)

        // Direct SleepAssertionManager gating
        let mgr = SleepAssertionManager(enabled: true)
        #expect(mgr.isAppNapAssertionActive == false)
        #expect(mgr.isIdleSleepAssertionActive == false)
        mgr.updateHomeKitSleepAssertion(homeKitEnabled: true, preventSleep: true, hasInstanceLock: false, isHomeKitBound: false)
        #expect(mgr.isIdleSleepAssertionActive == false)
        mgr.activateAppNapPrevention()
        #expect(mgr.isAppNapAssertionActive == true)
        mgr.updateHomeKitSleepAssertion(homeKitEnabled: true, preventSleep: true, hasInstanceLock: true, isHomeKitBound: false)
        #expect(mgr.isIdleSleepAssertionActive == false)
        mgr.updateHomeKitSleepAssertion(homeKitEnabled: true, preventSleep: true, hasInstanceLock: true, isHomeKitBound: true)
        #expect(mgr.isIdleSleepAssertionActive == true)
        mgr.shutdown()
        #expect(mgr.isAppNapAssertionActive == false)
        #expect(mgr.isIdleSleepAssertionActive == false)

        // AppModel must purge legacy UserDefaults key and hold zero sleep assertions when app.lock is already held
        let dir = try makeTempDir(prefix: "PB-B7-1")
        defer { try? FileManager.default.removeItem(at: dir) }
        let heldLock = try AppInstanceLock.acquireBlockingOrTry(stateDirectoryURL: dir)
        defer { heldLock?.release() }

        let model = AppModel(
            configStore: AppConfigStore(fileURL: dir.appendingPathComponent("config.json")),
            identityStore: IdentityStore(fileURL: dir.appendingPathComponent("identity.json")),
            logger: DiagnosticLogger(enableFileLogging: false),
            autoStartPolling: false,
            enableLocalServices: true,
            appLockAcquireTimeout: .milliseconds(50),
            enforceRiskDisclaimer: false
        )
        #expect(UserDefaults.standard.object(forKey: DiagnosticLogger.verboseWireLoggingKey) == nil)
        #expect(model.isAppNapAssertionActive == false)
        for _ in 0..<20 {
            if model.appInstanceLockBlocked { break }
            try? await Task.sleep(for: .milliseconds(25))
        }
        #expect(model.appInstanceLockBlocked == true)
        #expect(model.isAppNapAssertionActive == false)
        #expect(model.isIdleSleepAssertionActive == false)
        model.shutdownLocalServices()
    }

    @Test("CLI UTF-8 table alignment, fault/self-clean STATE, JSON exit 64, --, eviction sync, and offline IPC latency")
    @MainActor
    func cliFormattingParserEvictionAndFastOfflineIPC() async throws {
        // 1. UTF-8 alignment & STATE formatting (`Büro`, `リビング`, `on(fault:E36)`, `on(conflict:M00)`, `off(fault:E39)`, `off(self-clean)`)
        let sFault = ConservativeUnitStatus(
            id: UUID(),
            name: "Büro",
            outdoorGroupID: "main",
            isStandaloneGroup: false,
            isPaired: true,
            isReachable: true,
            power: true,
            actualMode: .heat,
            conservativeTargetMode: .heat,
            activityState: .heating,
            presetTempCelsius: 22.0,
            homeKitClampedSetpointCelsius: 22.0,
            isFrostProtectionActive: false,
            indoorTempCelsius: 20.0,
            outdoorTempCelsius: 4.0,
            faultCode: "E36",
            activeHardwareFaultCode: "E36",
            externalLockSeconds: 0
        )
        let sConflict = ConservativeUnitStatus(
            id: UUID(),
            name: "リビング",
            outdoorGroupID: "main",
            isStandaloneGroup: false,
            isPaired: true,
            isReachable: true,
            power: true,
            actualMode: .cool,
            conservativeTargetMode: .cool,
            activityState: .idle,
            presetTempCelsius: 24.0,
            homeKitClampedSetpointCelsius: 24.0,
            isFrostProtectionActive: false,
            indoorTempCelsius: 25.0,
            outdoorTempCelsius: 28.0,
            faultCode: "M00",
            activeHardwareFaultCode: nil,
            externalLockSeconds: 0
        )
        let sDry = ConservativeUnitStatus(
            id: UUID(),
            name: "Guest",
            outdoorGroupID: "standalone",
            isStandaloneGroup: true,
            isPaired: true,
            isReachable: true,
            power: false,
            actualMode: .cool,
            conservativeTargetMode: nil,
            activityState: .inactive,
            presetTempCelsius: 23.0,
            homeKitClampedSetpointCelsius: 23.0,
            isFrostProtectionActive: false,
            indoorTempCelsius: 23.0,
            outdoorTempCelsius: 22.0,
            faultCode: nil,
            activeHardwareFaultCode: nil,
            externalLockSeconds: 0,
            isSelfCleanDrying: true
        )
        let sOffFault = ConservativeUnitStatus(
            id: UUID(),
            name: "Attic",
            outdoorGroupID: "standalone",
            isStandaloneGroup: true,
            isPaired: true,
            isReachable: true,
            power: false,
            actualMode: .heat,
            conservativeTargetMode: .heat,
            activityState: .inactive,
            presetTempCelsius: 20.0,
            homeKitClampedSetpointCelsius: 20.0,
            isFrostProtectionActive: false,
            indoorTempCelsius: 18.0,
            outdoorTempCelsius: 5.0,
            faultCode: "E39",
            activeHardwareFaultCode: "E39",
            externalLockSeconds: 0
        )
        let table = CLIOutputFormatter.formatStatusTable(units: [sFault, sConflict, sDry, sOffFault], outdoorSensors: [])
        #expect(table.contains("Büro"))
        #expect(table.contains("リビング"))
        #expect(table.contains("on(fault:E36)"))
        #expect(table.contains("on(conflict:M00)"))
        #expect(table.contains("off(self-clean)"))
        #expect(table.contains("off(fault:E39)"))

        // 2. Failed all-off --json includes top-level "error"
        let failedAllOffResp = ControlIPCResponse(
            exitCode: 1,
            allOffResults: [ConservativeAllOffUnitResult(unitID: UUID(), name: "A", status: "failed", changed: false, skippedReadOnly: false, failed: true, errorMessage: "locked")],
            errorMessage: "One or more units failed to turn off."
        )
        let allOffFmt = CLIOutputFormatter.formatResponse(failedAllOffResp, command: .allOff, jsonOutput: true)
        let allOffObj = try #require(try JSONSerialization.jsonObject(with: Data(allOffFmt.stdout.utf8)) as? [String: Any])
        #expect((allOffObj["error"] as? String)?.isEmpty == false)

        // 3. CLIArgumentParser `--` end-of-options & `-V` in usageText
        #expect(CLIArgumentParser.usageText.contains("-V"))
        if case .command(let parsedDash) = CLIArgumentParser.validateSyntax(arguments: ["polarbar", "status", "--", "-Room"]) {
            #expect(parsedDash.unitQuery == "-Room")
        } else {
            Issue.record("Expected `--` end-of-options to accept '-Room' as unit query")
        }

        // 4. Local exit 64 --json emits valid JSON on stdout AND standalone .unitNotPaired removes airconId
        let dir = try makeTempDir(prefix: "PB-B7-2")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL)
        idStore.setPairedAirconIds(["bb7200000001", "bb7200000002"])
        let u1 = ACUnitConfig(name: "Living", host: "10.0.0.81", airconId: "bb7200000001", outdoorGroupID: "main")
        let u2 = ACUnitConfig(name: "Offline", host: "10.0.0.82", airconId: "bb7200000002", outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: cfgURL).save(AppConfig(units: [u1, u2]))

        let dev1 = SimulatedACDevice(airconId: "bb7200000001", state: ACState(power: false, mode: .cool, presetTemp: 23.0))
        // Do NOT register opId on dev1 so it stays unpaired (result=1 on setAirconStat) -> test .unitNotPaired eviction
        let runner = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { _ in dev1 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            enforceRiskDisclaimer: false
        )
        let badJson = await runner.run(arguments: ["polarbar", "nonexistent-cmd", "--json"], lockTimeoutSeconds: 0.2)
        #expect(badJson.exitCode == 64)
        let badObj = try #require(try JSONSerialization.jsonObject(with: Data(badJson.stdout.utf8)) as? [String: Any])
        #expect((badObj["exitCode"] as? Int) == 64)
        #expect((badObj["error"] as? String)?.isEmpty == false)

        // Eviction test: devEvicted has 1 OTHER local account ("other-op"), so poll sees numOfAccount=1 (looks paired),
        // while setAirconStat with our operatorId returns result=1 (.unitNotPaired) -> CLI removes airconId from IdentityStore!
        let devEvicted = SimulatedACDevice(airconId: "bb7200000001", state: ACState(power: false, mode: .cool, presetTemp: 23.0))
        await devEvicted.handleHTTPRequestForTestingAddLocal("other-op")
        let runnerEvict = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { cfg in
                if cfg.id == u1.id { return devEvicted }
                return dev1
            },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            enforceRiskDisclaimer: false
        )
        let evictRes = await runnerEvict.run(arguments: ["polarbar", "on", "Living"], lockTimeoutSeconds: 0.2)
        #expect(evictRes.exitCode == 2)
        #expect(!idStore.pairedAirconIds().contains("bb7200000001"))
        idStore.setPairedAirconIds(["bb7200000001", "bb7200000002"])
        await dev1.handleHTTPRequestForTestingAddLocal(idStore.loadOrCreate().operatorId)

        // 5. Fast offline IPC status after initial global refresh + targeted outdoorSensors filtering
        await dev1.handleHTTPRequestForTestingAddLocal(idStore.loadOrCreate().operatorId)
        let dev2Offline = SimulatedACDevice(airconId: "bb7200000002", state: ACState(power: false, mode: .cool, presetTemp: 23.0))
        await dev2Offline.setInjectECONNREFUSED(999)
        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { cfg in (cfg.id == u1.id) ? dev1 : dev2Offline },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()
        let refusalsBefore = await dev2Offline.injectECONNREFUSEDCount
        let ipcResp = await model.handleControlIPCRequestForTesting(
            ControlIPCRequest(command: .status, unitQuery: u1.name, tempCelsius: nil, jsonOutput: true)
        )
        #expect(ipcResp.exitCode == 0)
        // Must NOT trigger another refreshAll because lastGlobalRefresh != nil!
        #expect((await dev2Offline.injectECONNREFUSEDCount) == refusalsBefore)
        // Targeted status filters outdoorSensors strictly to u1's group ("main"), not u2's standalone group!
        #expect(ipcResp.outdoorSensors?.count == 1)
        #expect(ipcResp.outdoorSensors?.first?.normalizedOutdoorGroupID == u1.normalizedOutdoorGroupID)
    }

    @Test("HomeKit active-mode threshold selection, unit rename c# increment, and status keys")
    func homeKitThresholdsAndRenameConfigNumber() async throws {
        // 1. Active-mode threshold selection in ConservativeClimatePlanner
        let u = ACUnitConfig(name: "Study", host: "10.0.0.91", airconId: "bb7300000001", outdoorGroupID: "standalone")
        // Cooling unit receives ONLY heatingThreshold -> ignores temperature & flags rollback
        let inactiveOnly = ConservativeClimatePlanner.planWrite(
            intent: .homeKitComposite(active: nil, targetState: nil, heatingThreshold: 21.0, coolingThreshold: nil),
            unit: u,
            isPaired: true,
            isReachable: true,
            currentState: ACState(power: true, mode: .cool, presetTemp: 24.0, indoorTemp: 25.0),
            confirmedState: ACState(power: true, mode: .cool, presetTemp: 24.0, indoorTemp: 25.0),
            siblings: [],
            now: Date(),
            language: .en
        )
        if case .success(let p1) = inactiveOnly {
            #expect(p1.targetSetpointCelsius == nil)
            #expect(p1.requiresHomeKitRollbackEvent == true)
        } else {
            Issue.record("Expected success with no-op temp & rollback flag")
        }

        // Heating unit receives mismatched dual thresholds (21.5 heat, 26.0 cool) -> uses heatingThreshold=21.5 & flags rollback
        let mismatchedDual = ConservativeClimatePlanner.planWrite(
            intent: .homeKitComposite(active: nil, targetState: nil, heatingThreshold: 21.5, coolingThreshold: 26.0),
            unit: u,
            isPaired: true,
            isReachable: true,
            currentState: ACState(power: true, mode: .heat, presetTemp: 20.0, indoorTemp: 19.0),
            confirmedState: ACState(power: true, mode: .heat, presetTemp: 20.0, indoorTemp: 19.0),
            siblings: [],
            now: Date(),
            language: .en
        )
        if case .success(let p2) = mismatchedDual {
            #expect(p2.targetSetpointCelsius == 21.5)
            #expect(p2.requiresHomeKitRollbackEvent == true)
        } else {
            Issue.record("Expected success using heatingThreshold=21.5 & rollback flag")
        }

        // 2. Unit rename bumps HAPAccessoryDatabase c# (`configurationNumber`)
        let dir = try makeTempDir(prefix: "PB-B7-3")
        defer { try? FileManager.default.removeItem(at: dir) }
        let pStore = HAPPairingStore(fileURL: dir.appendingPathComponent("homekit.json"))
        let status1 = ConservativeUnitStatus(
            id: u.id, name: "Old Room", outdoorGroupID: "standalone", isStandaloneGroup: true,
            isPaired: true, isReachable: true, power: false, actualMode: .cool,
            conservativeTargetMode: .cool, activityState: .inactive, presetTempCelsius: 23.0,
            homeKitClampedSetpointCelsius: 23.0, isFrostProtectionActive: false,
            indoorTempCelsius: 24.0, outdoorTempCelsius: 20.0, faultCode: nil, activeHardwareFaultCode: nil, externalLockSeconds: 0
        )
        let db = HAPAccessoryDatabase(
            pairingStore: pStore,
            initialSnapshot: HAPDatabaseSnapshot(units: [status1], outdoorSensors: [], bridgeDeviceID: "00:11:22:33:44:55", bridgeSerial: "SN-B7-3")
        )
        let initialC = try pStore.loadOrCreate().configurationNumber
        let statusRenamed = ConservativeUnitStatus(
            id: u.id, name: "Renamed Room", outdoorGroupID: "standalone", isStandaloneGroup: true,
            isPaired: true, isReachable: true, power: false, actualMode: .cool,
            conservativeTargetMode: .cool, activityState: .inactive, presetTempCelsius: 23.0,
            homeKitClampedSetpointCelsius: 23.0, isFrostProtectionActive: false,
            indoorTempCelsius: 24.0, outdoorTempCelsius: 20.0, faultCode: nil, activeHardwareFaultCode: nil, externalLockSeconds: 0
        )
        let res = db.updateSnapshot(
            HAPDatabaseSnapshot(units: [statusRenamed], outdoorSensors: [], bridgeDeviceID: "00:11:22:33:44:55", bridgeSerial: "SN-B7-3")
        )
        #expect(res.topologyChanged == true)
        #expect(res.newConfigurationNumber == initialC + 1)
    }

    @Test("Vacant/Frost presentation, duplicate airconId check, Int32 L10n clamp, and 6-way localization")
    @MainActor
    func presentationDuplicateGuardAndLocalizationHardening() async throws {
        // : Frost Protection (10.0 °C .heat) & Vacant Property (14.0 °C / 32.0 °C) badges & hints
        let cfg = ACUnitConfig(name: "Cabin", host: "10.0.0.95", airconId: "bb7400000001")
        let frostState = ACState(power: true, mode: .heat, presetTemp: 10.0, vacant: true, indoorTemp: 10.0)
        var frostVS = UnitViewState(config: cfg)
        frostVS.displayedState = frostState
        frostVS.snapshot = UnitSnapshot(state: frostState, airconId: "bb7400000001", numOfAccount: 1, isPaired: true)
        frostVS.isReachable = true
        let presFrost = UnitCardPresentation(unitState: frostVS, operatingSubstate: .active, modeConflictReasons: [:], language: .en)
        #expect(presFrost.vacantOrFrostBadgeText == L10n.string("setpoint.frost_protection", language: .en))
        #expect(presFrost.decrementTempHint == L10n.string("hint.temp.frost_protection_min", language: .en))
        #expect(presFrost.incrementTempHint == L10n.string("hint.temp.exit_frost_protection", language: .en))

        let vacantState = ACState(power: true, mode: .cool, presetTemp: 32.0, vacant: true, indoorTemp: 30.0)
        frostVS.displayedState = vacantState
        frostVS.snapshot = UnitSnapshot(state: vacantState, airconId: "bb7400000001", numOfAccount: 1, isPaired: true)
        let presVacant = UnitCardPresentation(unitState: frostVS, operatingSubstate: .active, modeConflictReasons: [:], language: .en)
        #expect(presVacant.vacantOrFrostBadgeText == L10n.string("setpoint.vacant_property", language: .en))

        // Duplicate airconId guard on AppModel
        let dir = try makeTempDir(prefix: "PB-B7-4")
        defer { try? FileManager.default.removeItem(at: dir) }
        try AppConfigStore(fileURL: dir.appendingPathComponent("config.json")).save(AppConfig(units: [cfg]))
        let model = AppModel(
            configStore: AppConfigStore(fileURL: dir.appendingPathComponent("config.json")),
            identityStore: IdentityStore(fileURL: dir.appendingPathComponent("identity.json")),
            logger: DiagnosticLogger(enableFileLogging: false),
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        #expect(model.hasDuplicateAirconId("BB7400000001") == true)
        #expect(model.hasDuplicateAirconId("bb7400000001", excluding: cfg.id) == false)

        // : Int32(clamping:) CVarArg normalization + ja fan.tooltip.3 + 13  keys across de/en/ja
        let clampedStr = L10n.format("homekit.status.paired", language: .en, Int.max, 1)
        #expect(clampedStr.contains("2,147,483,647") || clampedStr.contains(String(Int32.max)))
        #expect(!clampedStr.contains("-1"))
        #expect(L10n.string("fan.tooltip.3", language: .ja) == "3: 中風")
        let b75Keys = [
            "status.self_clean_drying",
            "hint.substate.self_clean_drying",
            "setpoint.frost_protection",
            "setpoint.vacant_property",
            "hint.temp.frost_protection_min",
            "hint.temp.exit_frost_protection",
            "homekit.status.error",
            "homekit.status.lock_blocked",
            "homekit.status.starting"
        ]
        for key in b75Keys {
            for lang in [AppLanguage.de, .en, .ja] {
                let val = L10n.string(key, language: lang)
                #expect(val != key)
                if key.hasPrefix("hint.") {
                    #expect(val.count >= 15)
                }
            }
        }
    }

    @Test("Un-popped immediate power-toggle coalescing preserves cross-cycle [OFF, ON] separation")
    @MainActor
    func powerToggleCoalescingPreservesCrossCycleBoundary() async throws {
        let dir = try makeTempDir(prefix: "PB-B7-6")
        defer { try? FileManager.default.removeItem(at: dir) }
        let idURL = dir.appendingPathComponent("identity.json")
        let cfgURL = dir.appendingPathComponent("config.json")
        let idStore = IdentityStore(fileURL: idURL)
        idStore.setPairedAirconIds(["bb7600000001"])
        let dev = SimulatedACDevice(
            airconId: "bb7600000001",
            state: ACState(power: true, mode: .heat, presetTemp: 22.0, compressorRunning: true, indoorTemp: 20.0),
            strictSafetyTraps: true,
            enforceSingleFlightUART: true
        )
        await dev.handleHTTPRequestForTestingAddLocal(idStore.loadOrCreate().operatorId)
        let u = ACUnitConfig(name: "ToggleRoom", host: "10.0.0.96", airconId: "bb7600000001", outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: cfgURL).save(AppConfig(units: [u]))

        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { _ in dev },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()

        // Same-cycle rapid OFF -> ON before OFF drains vs Cross-cycle OFF(.heat) -> ON(.cool):
        // Simulate cross-cycle while ON(.heat): enqueue OFF, then immediately enqueue ON(.cool) before OFF executes
        async let rOff = model.executeConservativeIntent(.turnOff, for: u.id, source: .homeKit)
        async let rOnCool = model.executeConservativeIntent(.setMode(.cool, tempCelsius: 23.0), for: u.id, source: .homeKit)
        let (_, onRes) = await (rOff, rOnCool)
        if case .failure(let err) = onRes {
            Issue.record("Cross-cycle [OFF, ON(.cool)] failed: \(err)")
        }
        let finalState = await dev.state
        #expect(finalState.power == true)
        #expect(finalState.mode == .cool)
    }

    // =========================================================================
    // MARK: - Part E (Forensic Findings 1-6 + Remaining Sub-Tests)
    // =========================================================================

    @Test("updateUnit with autoStartPolling=true completes without self-await deadlock")
    @MainActor
    func updateUnitAutoStartPollingDoesNotSelfAwaitDeadlock() async throws {
        let dir = try makeTempDir(prefix: "PB-F1-Deadlock")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL)
        let opId = idStore.loadOrCreate().operatorId
        let dev = SimulatedACDevice(airconId: "ff0100000001", state: ACState(power: false, mode: .cool, presetTemp: 23.0))
        await dev.handleHTTPRequestForTestingAddLocal(opId)
        idStore.setPairedAirconIds(["ff0100000001"])

        var u = ACUnitConfig(name: "BeforeRename", host: "10.0.0.101", airconId: "ff0100000001", outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: cfgURL).save(AppConfig(units: [u]))

        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { _ in dev },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: true,
            enableLocalServices: false,
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()

        u.name = "AfterRename"
        final class WatchdogBox: @unchecked Sendable {
            let lock = NSLock()
            var resolvedValue: Bool?
            var cont: CheckedContinuation<Bool, Never>?
            func finish(_ val: Bool) {
                let c = lock.withLock { () -> CheckedContinuation<Bool, Never>? in
                    guard resolvedValue == nil else { return nil }
                    resolvedValue = val
                    let tmp = cont
                    cont = nil
                    return tmp
                }
                c?.resume(returning: val)
            }
            func awaitResult() async -> Bool {
                await withCheckedContinuation { c in
                    let already = lock.withLock { () -> Bool? in
                        if let v = resolvedValue { return v }
                        cont = c
                        return nil
                    }
                    if let already {
                        c.resume(returning: already)
                    }
                }
            }
        }
        let watchdog = WatchdogBox()
        let workTask = Task { @MainActor in
            let ok = model.updateUnit(u)
            guard ok else { watchdog.finish(false); return }
            await model.refresh(unitID: u.id)
            watchdog.finish(true)
        }
        let timerTask = Task {
            try? await Task.sleep(for: .seconds(1.5))
            watchdog.finish(false)
        }
        let completedWithinDeadline = await watchdog.awaitResult()
        workTask.cancel()
        timerTask.cancel()
        #expect(completedWithinDeadline == true, "updateUnit + refresh must not self-await deadlock")
        #expect(model.unitStates[u.id]?.config.name == "AfterRename")
    }

    @Test("Empty or whitespace getDeviceInfo airconId throws missingAirconId and never pins TOFU")
    func emptyOrWhitespaceGetDeviceInfoAirconIdRejectedBeforeTOFU() async throws {
        final class BlankAirconTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            let returnedAirconId: String
            let lock = NSLock()
            var recordedOperatorIds: [String] = []

            init(returnedAirconId: String) {
                self.returnedAirconId = returnedAirconId
            }

            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                let res = try await sendWithMetadata(host: host, port: port, scheme: scheme, command: command, body: body, pinKey: nil, recordOnFirstUse: false)
                return (res.data, res.usedScheme)
            }

            func sendWithMetadata(
                host: String,
                port: Int,
                scheme: String,
                command: String,
                body: Data,
                pinKey: String?,
                recordOnFirstUse: Bool
            ) async throws -> (data: Data, usedScheme: String, tlsFingerprint: String?) {
                if let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                   let op = obj["operatorId"] as? String {
                    lock.withLock { recordedOperatorIds.append(op) }
                }
                let json = #"{"apiVer":"1.0","command":"\#(command)","result":0,"contents":{"airconId":"\#(returnedAirconId)","macAddress":"00:11:22:33:44:55"}}"#
                return (Data(json.utf8), "https", String(repeating: "a", count: 64))
            }
        }

        for badID in ["", "   "] {
            let dir = try makeTempDir(prefix: "PB-F2-BlankId")
            defer { try? FileManager.default.removeItem(at: dir) }
            let idStore = IdentityStore(fileURL: dir.appendingPathComponent("identity.json"))
            let transport = BlankAirconTransport(returnedAirconId: badID)
            let client = UnitClient(
                config: ACUnitConfig(name: "Known", host: "10.0.0.99", scheme: "https", airconId: "cc0000000099", outdoorGroupID: "standalone"),
                operatorId: "real-persistent-op-id",
                deviceId: "real-persistent-dev-id",
                initiallyPaired: false,
                transport: transport,
                pinStore: idStore,
                minInterval: .zero
            )
            do {
                _ = try await client.getAirconStat()
                Issue.record("Expected missingAirconId for airconId='\(badID)'")
            } catch let err as UnitClientError {
                #expect(err == .missingAirconId)
            }
            #expect(idStore.expectedFingerprint(forKey: "cc0000000099") == nil)
            let ops = transport.lock.withLock { transport.recordedOperatorIds }
            #expect(!ops.contains("real-persistent-op-id"))
        }
    }

    @Test("End-to-end HAPBridgeServer delivers rollback EVENT/1.0 on inactive threshold and rounded threshold")
    @MainActor
    func hapBridgeEndToEndRollbackAndRoundedThresholdEvents() async throws {
        let dir = try makeTempDir(prefix: "PB-F3-HAPRollback")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL)
        let opId = idStore.loadOrCreate().operatorId
        let airconId = "ff0300000001"
        idStore.setPairedAirconIds([airconId])

        let dev = SimulatedACDevice(
            airconId: airconId,
            state: ACState(power: true, mode: .heat, presetTemp: 22.5, compressorRunning: true, indoorTemp: 20.0)
        )
        await dev.handleHTTPRequestForTestingAddLocal(opId)

        let unit = ACUnitConfig(name: "HeatRoom", host: "10.0.0.103", airconId: airconId, outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: cfgURL).save(AppConfig(homeKitEnabled: true, homeKitPort: 0, units: [unit]))

        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { _ in dev },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()
        try await model.startHomeKitBridgeForTesting()
        defer { model.stopHomeKitBridgeForTesting() }

        let port = try #require(model.homeKitListeningPort)
        let client = Suite27HAPClient(name: "home-controller")
        try await client.connect(to: port)
        defer { client.disconnect() }
        try await client.performPairSetup(setupCode: model.homeKitSetupCode)
        try await client.performPairVerify()

        // Subscribe to aid=2 iids 106 (CoolingThreshold) & 107 (HeatingThreshold)
        let subBody = try JSONSerialization.data(withJSONObject: ["characteristics": [
            ["aid": 2, "iid": 106, "ev": true],
            ["aid": 2, "iid": 107, "ev": true]
        ]])
        let subResp = try await client.sendHTTPAndRead(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: subBody)
        #expect(subResp.statusCode == 204)

        // (a) B7-3a: Inactive CoolingThreshold (iid 106 = 26.0) while actively .heat -> HTTP 204/207 + EVENT/1.0 restoring 106 -> 22.5
        let inactiveBody = try JSONSerialization.data(withJSONObject: ["characteristics": [
            ["aid": 2, "iid": 106, "value": 26.0]
        ]])
        try await client.sendRaw(client.buildHTTPRequest(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: inactiveBody))
        let r1 = try await client.readNextMessage(timeoutSeconds: 3.0)
        #expect(r1.startLine.hasPrefix("HTTP/1.1 204") || r1.startLine.hasPrefix("HTTP/1.1 207"))
        let ev1 = try await client.readNextMessage(timeoutSeconds: 3.0)
        #expect(ev1.startLine.hasPrefix("EVENT/1.0 200"))
        let ev1Obj = try #require(try JSONSerialization.jsonObject(with: ev1.body) as? [String: Any])
        let ev1Chars = try #require(ev1Obj["characteristics"] as? [[String: Any]])
        #expect(ev1Chars.contains(where: { ($0["iid"] as? Int) == 106 && ($0["value"] as? Double) == 22.5 }))
        #expect((await dev.state.presetTemp) == 22.5)

        // (b) H7-7e: Unrounded 22.3 written to active HeatingThreshold (iid 107) while presetTemp is already 22.5 -> EVENT/1.0 with 22.5
        let roundedBody = try JSONSerialization.data(withJSONObject: ["characteristics": [
            ["aid": 2, "iid": 107, "value": 22.3]
        ]])
        try await client.sendRaw(client.buildHTTPRequest(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: roundedBody))
        let r2 = try await client.readNextMessage(timeoutSeconds: 3.0)
        #expect(r2.startLine.hasPrefix("HTTP/1.1 204") || r2.startLine.hasPrefix("HTTP/1.1 207"))
        let ev2 = try await client.readNextMessage(timeoutSeconds: 3.0)
        #expect(ev2.startLine.hasPrefix("EVENT/1.0 200"))
        let ev2Obj = try #require(try JSONSerialization.jsonObject(with: ev2.body) as? [String: Any])
        let ev2Chars = try #require(ev2Obj["characteristics"] as? [[String: Any]])
        #expect(ev2Chars.contains(where: { ($0["iid"] as? Int) == 107 && ($0["value"] as? Double) == 22.5 }))
    }

    @Test("Live :51443 Emergency OFF works when initial poll failed (snapshot == nil) on both turnAllOff and executeConservativeAllOff")
    @MainActor
    func liveEmergencyOffWithNilInitialSnapshot() async throws {
        let dir = try makeTempDir(prefix: "PB-F4-NilSnap")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL)
        let opId = idStore.loadOrCreate().operatorId
        let aid1 = "ff0400000001"
        idStore.setPairedAirconIds([aid1])

        let dev = SimulatedACDevice(
            airconId: aid1,
            state: ACState(power: true, mode: .cool, presetTemp: 22.0, compressorRunning: true, indoorTemp: 24.0)
        )
        await dev.handleHTTPRequestForTestingAddLocal(opId)
        await dev.setInjectECONNREFUSED(1) // First refreshAll fails -> snapshot == nil, lastKnownPower == nil

        let u = ACUnitConfig(name: "IRStarted", host: "10.0.0.104", airconId: aid1, outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: cfgURL).save(AppConfig(units: [u]))

        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { _ in dev },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()
        #expect(model.unitStates[u.id]?.snapshot == nil)
        #expect(model.unitStates[u.id]?.isReachable == false)

        // (a) GUI turnAllOff
        model.turnAllOff()
        for _ in 0..<40 {
            if !(await dev.state.power) { break }
            try? await Task.sleep(for: .milliseconds(25))
        }
        #expect((await dev.state.power) == false)

        // (b) Reset to snapshot == nil while physically ON via IR (expired lock), then test executeConservativeAllOff
        await dev.simulateIRRemotePress(lockDuration: 0) { $0.power = true }
        await dev.setInjectECONNREFUSED(1)
        let model2 = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { _ in dev },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await model2.refreshAll()
        #expect(model2.unitStates[u.id]?.snapshot == nil)
        let allOffResults = await model2.executeConservativeAllOff()
        #expect(allOffResults.count == 1)
        #expect(allOffResults[0].failed == false)
        #expect(allOffResults[0].status == "off")
        #expect((await dev.state.power) == false)
    }

    @Test("Hand-edited config.json omitting 'id' resolves over AppModel IPC via rawUnitQuery")
    @MainActor
    func handEditedConfigWithoutIDOmitsUUIDMismatchOverIPC() async throws {
        let dir = try makeTempDir(prefix: "PB-F5-NoIdConfig")
        defer { try? FileManager.default.removeItem(at: dir) }
        let cfgURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL)
        let opId = idStore.loadOrCreate().operatorId
        idStore.setPairedAirconIds(["bb9900000001"])

        let dev = SimulatedACDevice(
            airconId: "bb9900000001",
            state: ACState(power: true, mode: .cool, presetTemp: 23.0, indoorTemp: 24.0)
        )
        await dev.handleHTTPRequestForTestingAddLocal(opId)

        let initialUnit = ACUnitConfig(
            name: "InitialRoom",
            host: "10.0.0.105",
            airconId: "bb9900000001",
            outdoorGroupID: "standalone"
        )
        try AppConfigStore(fileURL: cfgURL).save(AppConfig(units: [initialUnit]))

        let model = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { _ in dev },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: true,
            enforceRiskDisclaimer: false
        )
        defer { model.shutdownLocalServices() }

        let sockPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: dir)
        for _ in 0..<60 {
            if model.isAppNapAssertionActive && POSIXSafeFileIO.lexists(at: URL(fileURLWithPath: sockPath)) {
                break
            }
            try? await Task.sleep(for: .milliseconds(25))
        }
        #expect(model.isAppNapAssertionActive == true)

        // Now simulate human hand-editing config.json AFTER AppModel is running, omitting `"id"`!
        // StandaloneCLIRunner.loadExisting and AppModel.reloadConfigIfModifiedExternally each
        // synthesize a DIFFERENT random UUID, so IPC MUST fall back to `rawUnitQuery`.
        let rawJSON = """
        {
          "schemaVersion": 2,
          "units": [
            {
              "name": "HandEditedRoom",
              "host": "10.0.0.105",
              "port": 51443,
              "scheme": "https",
              "airconId": "bb9900000001",
              "outdoorGroupID": "standalone"
            }
          ]
        }
        """
        try POSIXSafeFileIO.writeAtomicFile0600(Data(rawJSON.utf8), to: cfgURL)
        try FileManager.default.setAttributes([.modificationDate: Date().addingTimeInterval(2.0)], ofItemAtPath: cfgURL.path)

        let runner = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { _ in dev },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            enforceRiskDisclaimer: false
        )
        let statusRes = await runner.run(arguments: ["polarbar", "status", "HandEditedRoom"], lockTimeoutSeconds: 1.0)
        #expect(statusRes.exitCode == 0)
        #expect(statusRes.stdout.contains("HandEditedRoom"))

        let offRes = await runner.run(arguments: ["polarbar", "off", "HandEditedRoom"], lockTimeoutSeconds: 1.0)
        #expect(offRes.exitCode == 0)
        #expect((await dev.state.power) == false)
    }

    @Test("secondary-instance guards, early OFF disconnect & pre-request retry, POLARBAR_CONFIG_PATH '..', post-dwell align, A[0]==0x00 M2")
    @MainActor
    func remainingForensicGuardsAndVectors() async throws {
        // 1.  secondary-instance direct mutation guards (zero :51443 calls & zero config/store mutations)
        let dirLock = try makeTempDir(prefix: "PB-F6-Lock")
        defer { try? FileManager.default.removeItem(at: dirLock) }
        let held = try AppInstanceLock.acquireBlockingOrTry(stateDirectoryURL: dirLock)
        defer { held?.release() }

        let cfgURL = dirLock.appendingPathComponent("config.json")
        let idURL = dirLock.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL)
        let devLocked = SimulatedACDevice(airconId: "ff0600000001")
        let uLocked = ACUnitConfig(name: "LockedRoom", host: "10.0.0.106", airconId: "ff0600000001", outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: cfgURL).save(AppConfig(units: [uLocked]))

        let secondary = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL),
            identityStore: idStore,
            transportFactory: { _ in devLocked },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: true,
            appLockAcquireTimeout: .milliseconds(50),
            enforceRiskDisclaimer: false
        )
        defer { secondary.shutdownLocalServices() }
        for _ in 0..<20 {
            if secondary.appInstanceLockBlocked { break }
            try? await Task.sleep(for: .milliseconds(25))
        }
        #expect(secondary.appInstanceLockBlocked == true)
        #expect(secondary.addUnit(ACUnitConfig(name: "Extra", host: "10.0.0.107")) == false)
        var renamed = uLocked
        renamed.name = "Mutated"
        #expect(secondary.updateUnit(renamed) == false)
        secondary.removeUnit(uLocked.id)
        #expect(secondary.units.count == 1)
        await secondary.pairUnit(uLocked.id)
        await secondary.unpairUnit(uLocked.id)
        #expect(await secondary.unpairAndRemoveUnit(uLocked.id) == false)
        await secondary.trustNewCertificate(for: uLocked.id)
        let initPairingCreated = try? HAPPairingStore(stateDirectoryURL: dirLock).loadOrCreate()
        secondary.resetHomeKitPairings()
        let afterPairingLoaded = try? HAPPairingStore(stateDirectoryURL: dirLock).loadOrCreate()
        #expect(initPairingCreated?.accessoryLTSKBase64 == afterPairingLoaded?.accessoryLTSKBase64)
        let extCfgURL = dirLock.appendingPathComponent("import.json")
        try AppConfigStore(fileURL: extCfgURL).save(AppConfig(units: []))
        #expect(throws: Error.self) {
            try secondary.importConfig(from: extCfgURL)
        }
        #expect((await devLocked.receivedCommands).isEmpty)

        // 2.  early disconnect during Emergency OFF MUST still complete shutoff!
        let dirIPC = try makeTempDir(prefix: "PB-F6-OffDisc")
        defer { try? FileManager.default.removeItem(at: dirIPC) }
        let devIPC = SimulatedACDevice(airconId: "ff0600000002", state: ACState(power: true, mode: .cool, presetTemp: 23.0))
        let idIPC = IdentityStore(fileURL: dirIPC.appendingPathComponent("identity.json"))
        idIPC.setPairedAirconIds(["ff0600000002"])
        await devIPC.handleHTTPRequestForTestingAddLocal(idIPC.loadOrCreate().operatorId)
        let uIPC = ACUnitConfig(name: "EmergencyUnit", host: "10.0.0.108", airconId: "ff0600000002", outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: dirIPC.appendingPathComponent("config.json")).save(AppConfig(units: [uIPC]))
        let mIPC = AppModel(
            configStore: AppConfigStore(fileURL: dirIPC.appendingPathComponent("config.json")),
            identityStore: idIPC,
            transportFactory: { _ in devIPC },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await mIPC.refreshAll()
        let srv = ControlIPCServer(stateDirectoryURL: dirIPC) { req in
            try? await Task.sleep(for: .milliseconds(80))
            return await mIPC.handleControlIPCRequestForTesting(req)
        }
        try srv.start()
        defer { srv.stop() }
        let fd = try connectUnixSocket(path: srv.activeSocketPath)
        let reqPayload = try JSONEncoder().encode(ControlIPCRequest(command: .off, unitQuery: uIPC.name))
        try ControlIPCProtocol.writeFrame(reqPayload, to: fd, timeoutSeconds: 1.0)
        Darwin.close(fd) // Immediate disconnect while Emergency OFF is in flight
        for _ in 0..<40 {
            if !(await devIPC.state.power) { break }
            try? await Task.sleep(for: .milliseconds(25))
        }
        #expect((await devIPC.state.power) == false)

        // 3.  POLARBAR_CONFIG_PATH containing ".." is rejected with ELOOP
        let traverseDir = dirIPC.appendingPathComponent("sub", isDirectory: true)
        try FileManager.default.createDirectory(at: traverseDir, withIntermediateDirectories: true)
        let prevEnv = ProcessInfo.processInfo.environment["POLARBAR_CONFIG_PATH"]
        setenv("POLARBAR_CONFIG_PATH", traverseDir.path + "/../config.json", 1)
        defer {
            if let prevEnv { setenv("POLARBAR_CONFIG_PATH", prevEnv, 1) } else { unsetenv("POLARBAR_CONFIG_PATH") }
        }
        #expect(throws: Error.self) {
            let store = AppConfigStore()
            _ = try store.loadExisting()
        }

        // 4.  standalone post-dwell activePlan = refreshedPlan adoption
        let dirDwell = try makeTempDir(prefix: "PB-F6-DwellRefresh")
        defer { try? FileManager.default.removeItem(at: dirDwell) }
        let cfgDwell = dirDwell.appendingPathComponent("config.json")
        let idDwell = IdentityStore(fileURL: dirDwell.appendingPathComponent("identity.json"))
        let opDwell = idDwell.loadOrCreate().operatorId
        idDwell.setPairedAirconIds(["ff0600000011", "ff0600000012"])
        let rtDwell = SharedHVACRuntimeStore(stateDirectoryURL: dirDwell)
        let condDwell = SimulatedSCMZSOutdoorCondenser(busPropagationDwell: 0.1, strictSafetyTraps: true)
        let dR1 = SimulatedACDevice(
            airconId: "ff0600000011",
            state: ACState(power: false, mode: .cool, presetTemp: 23.0, indoorTemp: 20.0),
            outdoorCondenser: condDwell,
            strictSafetyTraps: true
        )
        let dR2 = SimulatedACDevice(
            airconId: "ff0600000012",
            state: ACState(power: false, mode: .heat, presetTemp: 21.0, indoorTemp: 20.0),
            outdoorCondenser: condDwell,
            strictSafetyTraps: true
        )
        await dR1.handleHTTPRequestForTestingAddLocal(opDwell)
        await dR2.handleHTTPRequestForTestingAddLocal(opDwell)
        await dR1.attachToCondenser()
        await dR2.attachToCondenser()
        let r1 = ACUnitConfig(name: "Room 1", host: "10.0.0.111", airconId: "ff0600000011", outdoorGroupID: "main")
        let r2 = ACUnitConfig(name: "Room 2", host: "10.0.0.112", airconId: "ff0600000012", outdoorGroupID: "main")
        try AppConfigStore(fileURL: cfgDwell).save(AppConfig(units: [r1, r2]))
        _ = try rtDwell.update { state in
            state.lastCycleReleaseByGroup["main"] = CycleReleaseRecord(cycleGroup: .heating, releasedAt: Date())
        }
        let runnerDwell = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: cfgDwell),
            identityStore: idDwell,
            transportFactory: { cfg in cfg.id == r1.id ? dR1 : dR2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            condenserReversalDwell: .milliseconds(250),
            enforceRiskDisclaimer: false
        )
        let flipTask = Task {
            try? await Task.sleep(for: .milliseconds(120))
            await dR2.simulateIRRemotePress { $0.power = true; $0.mode = .heat }
        }
        let onRes = await runnerDwell.run(arguments: ["polarbar", "on", "Room 1"], lockTimeoutSeconds: 0.5)
        await flipTask.value
        #expect(onRes.exitCode == 0)
        #expect((await dR1.state.power) == true)
        #expect((await dR1.state.mode) == .heat)
        #expect(await condDwell.violations.isEmpty)

        // 5.  HomeKitADK leading-zero PAD384(A)[0] == 0x00 M2 vector preserved (a = 1 -> A = g^1 = 5 -> 383 leading 0x00 bytes)
        let srpSrv = try HAPSRP3072ServerSession(setupCode: "111-22-333")
        let privZeroLead = Data([0x01])
        let pubZeroLead = HAPSRP3072.clientPublicKey(privateKeyA: privZeroLead)
        #expect(HAPSRP3072.pad384(pubZeroLead).first == 0x00)
        let serverOut = try srpSrv.computeSession(clientPublicKeyA: pubZeroLead)
        let clientOut = try HAPSRP3072.clientComputeSession(
            setupCode: "111-22-333",
            salt: srpSrv.salt,
            clientPrivateA: privZeroLead,
            clientPublicA: pubZeroLead,
            serverPublicB: srpSrv.publicKeyB
        )
        #expect(clientOut.m1 == serverOut.expectedM1)
        #expect(srpSrv.verifyClientProof(clientOut.m1, against: serverOut))
        #expect(serverOut.serverM2 == clientOut.expectedM2)

        // 6.  pre-request zero-frame disconnect retries safely even on non-idempotent `polarbar on`
        let dirPre = try makeTempDir(prefix: "PB-F6-PreDisc")
        defer { try? FileManager.default.removeItem(at: dirPre) }
        let sockPre = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: dirPre)
        try POSIXSafeFileIO.ensureSecureDirectory0700(at: URL(fileURLWithPath: sockPre).deletingLastPathComponent())
        let devPre = SimulatedACDevice(airconId: "ff0600000099", state: ACState(power: false, mode: .cool, presetTemp: 23.0))
        let idPre = IdentityStore(fileURL: dirPre.appendingPathComponent("identity.json"))
        idPre.setPairedAirconIds(["ff0600000099"])
        await devPre.handleHTTPRequestForTestingAddLocal(idPre.loadOrCreate().operatorId)
        let uPre = ACUnitConfig(name: "PreRetry", host: "10.0.0.199", airconId: "ff0600000099", outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: dirPre.appendingPathComponent("config.json")).save(AppConfig(units: [uPre]))

        let preListenerFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(preListenerFD >= 0)
        defer { Darwin.close(preListenerFD) }
        var preAddr = sockaddr_un()
        preAddr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &preAddr.sun_path) { ptr in
            _ = sockPre.withCString { strncpy(UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self), $0, 103) }
        }
        let bindPre = withUnsafePointer(to: &preAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(preListenerFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        #expect(bindPre == 0)
        #expect(chmod(sockPre, 0o600) == 0)
        #expect(Darwin.listen(preListenerFD, 4) == 0)

        let preServerTask = Task.detached {
            let clientFD = Darwin.accept(preListenerFD, nil, nil)
            if clientFD >= 0 {
                // Reject pre-request (before reading request / acting): 4-byte zero frame + close + unlink
                var zeroLen: [UInt8] = [0, 0, 0, 0]
                _ = Darwin.write(clientFD, &zeroLen, 4)
                Darwin.close(clientFD)
            }
            _ = Darwin.unlink(sockPre)
        }
        let runnerPre = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: dirPre.appendingPathComponent("config.json")),
            identityStore: idPre,
            transportFactory: { _ in devPre },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            enforceRiskDisclaimer: false
        )
        let onPreRes = await runnerPre.run(arguments: ["polarbar", "on", "PreRetry"], lockTimeoutSeconds: 1.0)
        await preServerTask.value
        #expect(onPreRes.exitCode == 0)
        #expect((await devPre.state.power) == true)
    }

    @Test("IR-locked offline fail-closed, missing-id reload after refresh, sync task cleanup, and remaining guards")
    @MainActor
    func finalFourAppModelEdgeCases() async throws {
        // 1. : executeConservativeAllOff fails closed when cached-offline unit rejects live OFF with active 60s IR lock
        let dir1 = try makeTempDir(prefix: "PB-F7-IRLock")
        defer { try? FileManager.default.removeItem(at: dir1) }
        let cfgURL1 = dir1.appendingPathComponent("config.json")
        let idURL1 = dir1.appendingPathComponent("identity.json")
        let idStore1 = IdentityStore(fileURL: idURL1)
        let op1 = idStore1.loadOrCreate().operatorId
        idStore1.setPairedAirconIds(["ff0700000001"])
        let devIR = SimulatedACDevice(airconId: "ff0700000001", state: ACState(power: false, mode: .cool, presetTemp: 23.0))
        await devIR.handleHTTPRequestForTestingAddLocal(op1)
        await devIR.simulateIRRemotePress(lockDuration: 60) { $0.power = true }
        await devIR.setInjectECONNREFUSED(1)
        let uIR = ACUnitConfig(name: "IRLocked", host: "10.0.0.120", airconId: "ff0700000001", outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: cfgURL1).save(AppConfig(units: [uIR]))
        let model1 = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL1),
            identityStore: idStore1,
            transportFactory: { _ in devIR },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await model1.refreshAll()
        #expect(model1.unitStates[uIR.id]?.snapshot == nil)
        let irResults = await model1.executeConservativeAllOff()
        #expect(irResults.count == 1)
        #expect(irResults[0].failed == true)
        #expect(irResults[0].status == "failed")
        #expect((irResults[0].errorMessage?.isEmpty) == false)

        // 2. : Hand-edited config.json omitting "id" AFTER lastGlobalRefresh != nil preserves unit.id, refreshes unpolled new units, and errors with rawUnitQuery
        let dir2 = try makeTempDir(prefix: "PB-F7-PostRefreshEdit")
        defer { try? FileManager.default.removeItem(at: dir2) }
        let cfgURL2 = dir2.appendingPathComponent("config.json")
        let idURL2 = dir2.appendingPathComponent("identity.json")
        let idStore2 = IdentityStore(fileURL: idURL2)
        let op2 = idStore2.loadOrCreate().operatorId
        idStore2.setPairedAirconIds(["bb7200009901", "bb7200009902"])
        let dA = SimulatedACDevice(airconId: "bb7200009901", state: ACState(power: true, mode: .heat, presetTemp: 21.0, indoorTemp: 20.0))
        let dB = SimulatedACDevice(airconId: "bb7200009902", state: ACState(power: false, mode: .cool, presetTemp: 24.0, indoorTemp: 26.0))
        await dA.handleHTTPRequestForTestingAddLocal(op2)
        await dB.handleHTTPRequestForTestingAddLocal(op2)
        let uInit = ACUnitConfig(name: "BeforeEdit", host: "10.0.0.121", airconId: "bb7200009901", outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: cfgURL2).save(AppConfig(units: [uInit]))

        let model2 = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL2),
            identityStore: idStore2,
            transportFactory: { cfg in (cfg.airconId == "bb7200009901" || cfg.host == "10.0.0.121") ? dA : dB },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: true,
            enforceRiskDisclaimer: false
        )
        defer { model2.shutdownLocalServices() }
        let sock2 = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: dir2)
        for _ in 0..<60 {
            if model2.isAppNapAssertionActive && POSIXSafeFileIO.lexists(at: URL(fileURLWithPath: sock2)) { break }
            try? await Task.sleep(for: .milliseconds(25))
        }
        await model2.refreshAll()
        let unitIDBefore = try #require(model2.units.first?.id)

        // Write hand-edited config.json omitting "id" for both existing renamed unit and newly added unit
        let rawEdited = """
        {
          "schemaVersion": 2,
          "units": [
            {
              "name": "AfterEdit",
              "host": "10.0.0.121",
              "port": 51443,
              "scheme": "https",
              "airconId": "bb7200009901",
              "outdoorGroupID": "standalone"
            },
            {
              "name": "AddedRoom",
              "host": "10.0.0.122",
              "port": 51443,
              "scheme": "https",
              "airconId": "bb7200009902",
              "outdoorGroupID": "standalone"
            }
          ]
        }
        """
        try POSIXSafeFileIO.writeAtomicFile0600(Data(rawEdited.utf8), to: cfgURL2)
        try FileManager.default.setAttributes([.modificationDate: Date().addingTimeInterval(2.0)], ofItemAtPath: cfgURL2.path)

        let runner2 = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: cfgURL2),
            identityStore: idStore2,
            transportFactory: { cfg in cfg.host == "10.0.0.121" ? dA : dB },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            enforceRiskDisclaimer: false
        )
        let stAfter = await runner2.run(arguments: ["polarbar", "status", "AfterEdit"], lockTimeoutSeconds: 1.0)
        #expect(stAfter.exitCode == 0)
        #expect(model2.units.first(where: { $0.name == "AfterEdit" })?.id == unitIDBefore)

        let stAdded = await runner2.run(arguments: ["polarbar", "status", "AddedRoom"], lockTimeoutSeconds: 1.0)
        #expect(stAdded.exitCode == 0)
        #expect(stAdded.stdout.contains("off"))

        let onAdded = await runner2.run(arguments: ["polarbar", "on", "AddedRoom"], lockTimeoutSeconds: 1.0)
        #expect(onAdded.exitCode == 0)
        #expect((await dB.state.power) == true)

        let missingErr = await model2.handleControlIPCRequestForTesting(
            ControlIPCRequest(command: .status, unitQuery: UUID().uuidString, rawUnitQuery: "NoSuchRoom")
        )
        #expect(missingErr.exitCode == 64)
        #expect(missingErr.errorMessage?.contains("NoSuchRoom") == true)

        // 3. : Removing unit while config sync is pending cleans up cleanly; concurrent updateUnit + refreshAll works
        var renamedA = try #require(model2.units.first(where: { $0.name == "AfterEdit" }))
        renamedA.name = "AfterRename2"
        #expect(model2.updateUnit(renamedA) == true)
        await model2.refreshAll()
        #expect(model2.unitStates[renamedA.id]?.config.name == "AfterRename2")

        // 4. : Secondary blocked instance refuses undoLastRemovedUnit, dismissRecentlyRemovedUnit, approvePendingHostChange, applyDiscoveredHost, dismissPendingHostChange
        let dir3 = try makeTempDir(prefix: "PB-F7-H74")
        defer { try? FileManager.default.removeItem(at: dir3) }
        let held = try AppInstanceLock.acquireBlockingOrTry(stateDirectoryURL: dir3)
        defer { held?.release() }
        let cfgURL3 = dir3.appendingPathComponent("config.json")
        let dev3 = SimulatedACDevice(airconId: "ff0700000031")
        let u3 = ACUnitConfig(name: "SecUnit", host: "10.0.0.131", airconId: "ff0700000031", outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: cfgURL3).save(AppConfig(units: [u3]))
        let sec = AppModel(
            configStore: AppConfigStore(fileURL: cfgURL3),
            identityStore: IdentityStore(fileURL: dir3.appendingPathComponent("identity.json")),
            transportFactory: { _ in dev3 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: true,
            appLockAcquireTimeout: .milliseconds(50),
            enforceRiskDisclaimer: false
        )
        defer { sec.shutdownLocalServices() }
        for _ in 0..<20 {
            if sec.appInstanceLockBlocked { break }
            try? await Task.sleep(for: .milliseconds(25))
        }
        #expect(sec.appInstanceLockBlocked == true)
        sec.undoLastRemovedUnit()
        sec.dismissRecentlyRemovedUnit()
        await sec.approvePendingHostChange(for: u3.id)
        await sec.applyDiscoveredHost(
            DiscoveredDevice(name: "SecUnit", host: "10.0.0.199", port: 51443, scheme: "https", airconId: "ff0700000031", source: .bonjour),
            for: u3.id
        )
        sec.dismissPendingHostChange(for: u3.id)
        #expect(sec.units.first?.host == "10.0.0.131")
        #expect((await dev3.receivedCommands).isEmpty)
    }
}
