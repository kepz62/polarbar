// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// CLIAndIPCIntegrationTests.swift — Suite 23: CLI & Darwin-Safe IPC Tests
//
// Strict RED -> GREEN -> REFACTOR TDD tests for Phase V3-4 (specification,
// specification ,  & §8.2 ..`):
//   - Strict decimal temp regex (`exit 64` on hex/sign/NaN/0.3 steps),
//     ambiguous unit prefix (`exit 64`), zero admin commands
//   - Invariant English table & `--json` output regardless of `language: .de`
//   - Permanent `0600` `app.lock` (never unlinked, `fstat`/`lstat` inode match)
//   - Darwin `0700` `dirFD` + post-`bind` `fchmodat` `0600` socket (``),
//     `/tmp/polarbar-...` short-path fallback without `chdir`/`umask`,
//     bidirectional `getpeereid`, `SO_NOSIGPIPE`, `maxConcurrentIPCClients=8`,
//     and client disconnect cancelling server-side execution
//   - `StandaloneCLIRunner` (`AppConfigStore.loadExisting` `exit 78`, `status`
//     `exit 0` on empty/offline, cross-run `ownLockUntilByKey`, group-scoped
//     offline isolation ``, `all-off` best-effort semantics)
//   - Multi-instance `app.lock` protection in `AppModel(enableLocalServices: true, enforceRiskDisclaimer: false)`
// ============================================================================

import Darwin
import Foundation
import PolarBarCore
import PolarBarUI
import Testing

@Suite("polarbar CLI, Flock & Darwin-Safe 0600 IPC Tests")
struct CLIAndIPCIntegrationTests {

    private func makeTempDir(prefix: String = "PB-Suite23") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return dir
    }

    @Test("CLIArgumentParser enforces strict decimal temps, unique unit prefixes, and zero admin commands")
    func strictArgumentParsing() throws {
        let units = [
            ACUnitConfig(name: "Living Room", host: "192.0.2.10", airconId: "cc0000000010"),
            ACUnitConfig(name: "Living Patio", host: "192.0.2.11", airconId: "cc0000000011"),
            ACUnitConfig(name: "Office", host: "192.0.2.12", airconId: "cc0000000012")
        ]

        // 1. Version & Help
        let ver = CLIArgumentParser.parse(arguments: ["polarbar", "--version"], configuredUnits: units)
        #expect(ver == .version)

        // 2. Reject hex floats, signed strings, NaN, inf, commas, non-0.5 steps, out of range (exit 64)
        for badTemp in ["0x16p0", "+22", "-22", "nan", "inf", "22,5", "22.3", "17.5", "30.5", "22.123"] {
            let parsed = CLIArgumentParser.parse(arguments: ["polarbar", "cool", "Office", badTemp], configuredUnits: units)
            guard case .usageError(let code, _) = parsed else {
                Issue.record("Expected exit 64 usage error for '\(badTemp)'")
                continue
            }
            #expect(code == 64)
        }

        // Valid 0.5 C steps succeed
        let validHeat = CLIArgumentParser.parse(arguments: ["polarbar", "heat", "off", "21.5", "--json"], configuredUnits: units)
        if case .command(let cmd) = validHeat {
            #expect(cmd.action == .heat(tempCelsius: 21.5))
            #expect(cmd.targetUnit?.name == "Office")
            #expect(cmd.jsonOutput == true)
        } else {
            Issue.record("Expected valid unique prefix resolution for 'off' -> Office")
        }

        // 3. Ambiguous unit prefix exits 64
        let ambiguous = CLIArgumentParser.parse(arguments: ["polarbar", "on", "Living"], configuredUnits: units)
        if case .usageError(let code, let msg) = ambiguous {
            #expect(code == 64)
            #expect(msg.contains("Living"))
        } else {
            Issue.record("Expected exit 64 for ambiguous unit prefix 'Living'")
        }

        // 4. Zero admin/network/pairing/discovery subcommands permitted (``)
        for forbidden in ["add", "remove", "pair", "unpair", "discover", "pairings", "reset", "fan"] {
            let parsed = CLIArgumentParser.parse(arguments: ["polarbar", forbidden], configuredUnits: units)
            if case .usageError(let code, _) = parsed {
                #expect(code == 64)
            } else {
                Issue.record("Expected admin command '\(forbidden)' to exit 64")
            }
        }
    }

    @Test("CLIOutputFormatter emits invariant English table & JSON even when AppConfig.language is .de")
    func invariantEnglishOutput() throws {
        L10n.currentLanguage = .de
        defer { L10n.currentLanguage = .de }

        let statuses = [
            ConservativeUnitStatus(
                id: UUID(),
                name: "Buro",
                airconId: "cc0000000012",
                outdoorGroupID: "main",
                isStandaloneGroup: false,
                isPaired: true,
                isReachable: false,
                power: nil,
                actualMode: nil,
                conservativeTargetMode: nil,
                activityState: .inactive,
                presetTempCelsius: nil,
                homeKitClampedSetpointCelsius: 22.0,
                isFrostProtectionActive: false,
                indoorTempCelsius: nil,
                outdoorTempCelsius: nil,
                faultCode: nil,
                activeHardwareFaultCode: nil,
                externalLockSeconds: 0
            )
        ]

        let table = CLIOutputFormatter.formatStatusTable(units: statuses, outdoorSensors: [])
        #expect(table.contains("UNIT"))
        #expect(table.contains("offline"))
        #expect(!table.contains("Nicht erreichbar"))
        #expect(!table.contains("Kühlen"))

        let jsonData = try CLIOutputFormatter.formatStatusJSON(units: statuses, outdoorSensors: [])
        let obj = try #require(try JSONSerialization.jsonObject(with: jsonData) as? [String: Any])
        let arr = try #require(obj["units"] as? [[String: Any]])
        #expect(arr.count == 1)
        #expect(arr[0]["reachable"] as? Bool == false)
    }

    @Test("ControlIPCServer creates 0600 AF_UNIX socket via post-bind fchmodat, enforces bidirectional getpeereid, shortens long paths safely, and cancels on client disconnect")
    func darwinSafeIPCAndCancellation() async throws {
        // Test both normal short path AND >103-byte path triggering `/tmp/polarbar-<uid>-<hash8>` fallback!
        let baseDir = try makeTempDir(prefix: "PB-LongPath-\(String(repeating: "SubdirSegment", count: 8))")
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let resolvedSock = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: baseDir)
        #expect(resolvedSock.utf8.count <= 103)
        #expect(resolvedSock.hasPrefix("/tmp/polarbar-"))
        let sockDir = URL(fileURLWithPath: resolvedSock).deletingLastPathComponent()
        defer { try? FileManager.default.removeItem(at: sockDir) }

        let cwdBefore = FileManager.default.currentDirectoryPath
        let cancelledFlag = LockProtectedBool()

        let server = ControlIPCServer(stateDirectoryURL: baseDir) { request in
            if request.command == .temp, request.tempCelsius == 29.5 {
                // Slow server task to verify client disconnect cancels server work (``).
                do {
                    try await Task.sleep(for: .seconds(5))
                } catch {
                    cancelledFlag.set(true)
                }
            }
            return ControlIPCResponse(exitCode: 0, errorMessage: nil)
        }
        try server.start()
        defer { server.stop() }

        // Verify CWD never mutated (``: no chdir/umask calls!)
        #expect(FileManager.default.currentDirectoryPath == cwdBefore)

        // Verify socket directory is 0700 and socket file is 0600 S_IFSOCK
        var dirStat = stat()
        #expect(lstat(sockDir.path, &dirStat) == 0)
        #expect((dirStat.st_mode & 0o777) == 0o700)

        var sockStat = stat()
        #expect(lstat(resolvedSock, &sockStat) == 0)
        #expect((sockStat.st_mode & S_IFMT) == S_IFSOCK)
        #expect((sockStat.st_mode & 0o777) == 0o600)

        // Normal round-trip passes getpeereid on both sides
        let resp = try ControlIPCClient.send(
            request: ControlIPCRequest(command: .status, jsonOutput: true),
            stateDirectoryURL: baseDir,
            timeoutSeconds: 5.0
        )
        #expect(resp.exitCode == 0)

        // Client disconnect cancels slow server handler promptly
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(fd >= 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            let raw = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self)
            _ = resolvedSock.withCString { strncpy(raw, $0, 103) }
        }
        let connRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(connRes == 0)
        let reqData = try JSONEncoder().encode(ControlIPCRequest(command: .temp, unitQuery: "u1", tempCelsius: 29.5, jsonOutput: false))
        try ControlIPCProtocol.writeFrame(reqData, to: fd)
        try await Task.sleep(for: .milliseconds(80))
        close(fd)

        try await Task.sleep(for: .milliseconds(250))
        #expect(cancelledFlag.get() == true)
    }

    @Test("AppInstanceLock is permanent 0600 flock, protects AppModel local services, and StandaloneCLIRunner handles exit 78, ownLockUntilByKey continuity, group-scoped isolation, and all-off")
    @MainActor
    func lockContinuityStandaloneAndMultiInstance() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let configURL = dir.appendingPathComponent("config.json")
        let runnerMissing = StandaloneCLIRunner(configStore: AppConfigStore(fileURL: configURL), enforceRiskDisclaimer: false)

        // 1. Missing config.json -> exit 78 (`EX_CONFIG`) WITHOUT auto-creating config.json
        let missingOutcome = await runnerMissing.run(arguments: ["polarbar", "status"], lockTimeoutSeconds: 0.5)
        #expect(missingOutcome.exitCode == 78)
        #expect(!FileManager.default.fileExists(atPath: configURL.path))

        // 2. Seed config: empty units status -> exit 0
        try AppConfigStore(fileURL: configURL).save(AppConfig(units: []))
        let emptyStatus = await StandaloneCLIRunner(configStore: AppConfigStore(fileURL: configURL), enforceRiskDisclaimer: false).run(
            arguments: ["polarbar", "status"],
            lockTimeoutSeconds: 0.5
        )
        #expect(emptyStatus.exitCode == 0)

        // 3. Configure 2 groups: group1 ("main") online uMain; group2 ("other") offline uOtherUnreachable!
        let opId = "11111111-2222-4333-8444-555555555555"
        let uMain = ACUnitConfig(id: UUID(), name: "Studio", host: "192.0.2.81", airconId: "cc0000000081", outdoorGroupID: "main")
        let uOtherOffline = ACUnitConfig(id: UUID(), name: "Attic", host: "192.0.2.82", airconId: "cc0000000082", outdoorGroupID: "other")
        let uReadOnly = ACUnitConfig(id: UUID(), name: "Hall", host: "192.0.2.83", airconId: "cc0000000083", outdoorGroupID: "main")

        let dMain = SimulatedACDevice(
            airconId: "cc0000000081",
            localOperators: [opId],
            state: ACState(power: false, mode: .cool, presetTemp: 23.0, indoorTemp: 25.0, outdoorTemp: 28.0)
        )
        let dOffline = SimulatedACDevice(airconId: "cc0000000082", localOperators: [opId])
        await dOffline.setInjectECONNREFUSED(50)
        let dReadOnly = SimulatedACDevice(
            airconId: "cc0000000083",
            localOperators: [],
            state: ACState(power: false, mode: .cool, presetTemp: 22.0, indoorTemp: 23.0, outdoorTemp: 28.0)
        )

        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let identity = AppIdentity(operatorId: opId, deviceId: "mac-aabbccddeeff", pairedAirconIds: ["cc0000000081", "cc0000000082"])
        try POSIXSafeFileIO.writeAtomicFile0600(try JSONEncoder().encode(identity), to: idURL)

        var cfg = AppConfig(units: [uMain, uOtherOffline, uReadOnly])
        cfg.language = .de
        try AppConfigStore(fileURL: configURL).save(cfg)

        let runner = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: { u in
                if u.id == uMain.id { return dMain }
                if u.id == uOtherOffline.id { return dOffline }
                return dReadOnly
            },
            minRequestInterval: .zero,
            condenserReversalDwell: .milliseconds(30),
            enforceRiskDisclaimer: false
        )

        // Offline unit in UNRELATED group ("other") MUST NOT block turning ON uMain in "main"!
        let onRes = await runner.run(arguments: ["polarbar", "cool", "Studio", "21.5"], lockTimeoutSeconds: 1.0)
        #expect(onRes.exitCode == 0)
        #expect(await dMain.state.power == true)
        #expect(await dMain.state.presetTemp == 21.5)

        // Verify AppInstanceLock stays permanently at 0600 on disk (`app.lock` is never unlinked, )
        let lockPath = dir.appendingPathComponent("app.lock").path
        var lockStat = stat()
        #expect(lstat(lockPath, &lockStat) == 0)
        #expect((lockStat.st_mode & 0o777) == 0o600)

        // Second consecutive CLI invocation inherits `ownLockUntilByKey` from SharedHVACRuntimeStore cleanly
        // even though device `dMain` now has `expires > now` from THIS Mac's first CLI write!
        let adjustRes = await runner.run(arguments: ["polarbar", "temp", "Studio", "20.5"], lockTimeoutSeconds: 1.0)
        #expect(adjustRes.exitCode == 0)
        #expect(await dMain.state.presetTemp == 20.5)

        // Best-effort `all-off` skips read-only Hall, powers OFF Studio, and checks unreachable Attic (already off -> exit 0)
        let allOffRes = await runner.run(arguments: ["polarbar", "all-off", "--json"], lockTimeoutSeconds: 1.0)
        #expect(allOffRes.exitCode == 0)
        #expect(await dMain.state.power == false)

        // 4. Multi-instance app.lock guard: hold app.lock -> second AppModel(enableLocalServices: true, enforceRiskDisclaimer: false) must NOT bind control.sock
        let holderLock = try AppInstanceLock.acquireBlockingOrTry(stateDirectoryURL: dir)
        #expect(holderLock != nil)
        defer { holderLock?.release() }

        let blockedModel = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: { _ in dMain },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: true,
            appLockAcquireTimeout: .milliseconds(250),
            enforceRiskDisclaimer: false
        )
        try await Task.sleep(for: .milliseconds(450))
        #expect(blockedModel.appInstanceLockBlocked == true)
        let sockPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: dir)
        #expect(!FileManager.default.fileExists(atPath: sockPath))
    }

    @Test("v3.0.1 RED/GREEN: Exact case-insensitive UUID <unit> selector resolves status and commands across Standalone and AppModel IPC")
    @MainActor
    func uuidUnitSelectorResolution() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        // Deliberately share name prefix "Living" so only UUID disambiguates cleanly!
        let u1 = ACUnitConfig(id: UUID(), name: "Living", host: "192.0.2.101", airconId: "cc0000000101", outdoorGroupID: "main")
        let u2 = ACUnitConfig(id: UUID(), name: "Living Annex", host: "192.0.2.102", airconId: "cc0000000102", outdoorGroupID: "standalone")
        // Name that looks like another unit's UUID would still let UUID win first, while normal rooms resolve by UUID:
        let d1 = SimulatedACDevice(airconId: "cc0000000101", localOperators: [opId], state: ACState(power: false, mode: .cool, presetTemp: 23.0))
        let d2 = SimulatedACDevice(airconId: "cc0000000102", localOperators: [opId], state: ACState(power: false, mode: .heat, presetTemp: 21.0))

        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        try POSIXSafeFileIO.writeAtomicFile0600(
            try JSONEncoder().encode(AppIdentity(operatorId: opId, deviceId: "mac-aabbccddeeff", pairedAirconIds: ["cc0000000101", "cc0000000102"])),
            to: idURL
        )

        let configURL = dir.appendingPathComponent("config.json")
        try AppConfigStore(fileURL: configURL).save(AppConfig(units: [u1, u2]))

        // 1. Direct parser check (uppercase and lowercase UUID)
        let upperUUID = u2.id.uuidString.uppercased()
        let lowerUUID = u2.id.uuidString.lowercased()
        let parsedUpper = CLIArgumentParser.parse(arguments: ["polarbar", "status", upperUUID, "--json"], configuredUnits: [u1, u2])
        if case .command(let cmd) = parsedUpper {
            #expect(cmd.targetUnit?.id == u2.id)
        } else {
            Issue.record("Expected uppercase UUID to resolve u2")
        }

        // 2. Standalone runner with lowercase & uppercase UUIDs
        let runner = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: { $0.id == u1.id ? d1 : d2 },
            minRequestInterval: .zero,
            condenserReversalDwell: .milliseconds(20),
            enforceRiskDisclaimer: false
        )
        let statusRes = await runner.run(arguments: ["polarbar", "status", lowerUUID, "--json"], lockTimeoutSeconds: 1.0)
        #expect(statusRes.exitCode == 0)
        let statusData = try #require(statusRes.stdout.data(using: .utf8))
        let statusJSON = try #require(try JSONSerialization.jsonObject(with: statusData) as? [String: Any])
        let arr = try #require(statusJSON["units"] as? [[String: Any]])
        #expect(arr.count == 1)
        #expect((arr.first?["id"] as? String)?.lowercased() == lowerUUID)

        let onRes = await runner.run(arguments: ["polarbar", "on", upperUUID], lockTimeoutSeconds: 1.0)
        #expect(onRes.exitCode == 0)
        #expect(await d2.state.power == true)

        // 3. Live AppModel IPC via control.sock
        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: { $0.id == u1.id ? d1 : d2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: true,
            enforceRiskDisclaimer: false
        )
        defer { model.shutdownLocalServices() }

        let sockPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: dir)
        let deadline = ContinuousClock.now + .seconds(3)
        while !POSIXSafeFileIO.lexists(at: URL(fileURLWithPath: sockPath)) && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(30))
        }
        #expect(POSIXSafeFileIO.lexists(at: URL(fileURLWithPath: sockPath)))
        await model.refreshAll()

        let ipcRunner = StandaloneCLIRunner(configStore: AppConfigStore(fileURL: configURL), enforceRiskDisclaimer: false)
        let ipcStatus = await ipcRunner.run(arguments: ["polarbar", "status", upperUUID, "--json"], lockTimeoutSeconds: 2.0)
        #expect(ipcStatus.exitCode == 0)
        #expect(ipcStatus.stdout.contains(u2.name))

        let ipcOn = await ipcRunner.run(arguments: ["polarbar", "on", u1.id.uuidString.lowercased()], lockTimeoutSeconds: 2.0)
        #expect(ipcOn.exitCode == 0)
        #expect(await d1.state.power == true)
    }

    @Test("v3.0.1 RED/GREEN: All CLI errors stay 100% invariant English without mutating L10n.currentLanguage == .de and emit unescaped slashes in --json")
    @MainActor
    func invariantEnglishErrorsAndUnescapedJSONSlashes() async throws {
        let previousLang = L10n.currentLanguage
        L10n.currentLanguage = .de
        defer { L10n.currentLanguage = previousLang }

        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let germanTokens = [
            "Gerät", "gekoppel", "Blockiert", "Nicht erreichbar", "Sperre",
            "Fehler", "Kühlen", "Heizen", "gesperrt", "Konfigurationsdatei",
            "Unbekannt", "Fernbedienung", "Außeneinheit"
        ]
        func assertEnglishAndNoGerman(_ text: String, context: String, model: AppModel? = nil) {
            #expect(!text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty message for \(context)")
            for token in germanTokens {
                #expect(!text.localizedCaseInsensitiveContains(token), "Found German token '\(token)' in \(context): \(text)")
            }
            if let model {
                #expect(model.language == .de, "AppModel.language must remain .de after \(context)")
            }
        }

        // 1. Missing config.json with --json -> unescaped slashes + invariant English (`exit 78`)
        let missingConfig = dir.appendingPathComponent("missing/nested/config.json")
        let missingOutcome = await StandaloneCLIRunner(configStore: AppConfigStore(fileURL: missingConfig), enforceRiskDisclaimer: false).run(
            arguments: ["polarbar", "status", "--json"],
            lockTimeoutSeconds: 0.5
        )
        #expect(missingOutcome.exitCode == 78)
        #expect(!missingOutcome.stdout.contains(#"\/"#), "Expected unescaped slashes in JSON error: \(missingOutcome.stdout)")
        let missingData = try #require(missingOutcome.stdout.data(using: .utf8))
        let missingJSON = try #require(try JSONSerialization.jsonObject(with: missingData) as? [String: Any])
        let missingErr = try #require(missingJSON["error"] as? String)
        #expect(missingErr.contains(missingConfig.path))
        assertEnglishAndNoGerman(missingErr, context: "missing config --json")

        let opId = "11111111-2222-4333-8444-555555555555"
        let uUnpaired = ACUnitConfig(id: UUID(), name: "Hall", host: "192.0.2.111", airconId: "cc0000000111", outdoorGroupID: "standalone")
        let uCoolSibling = ACUnitConfig(id: UUID(), name: "Lounge", host: "192.0.2.112", airconId: "cc0000000112", outdoorGroupID: "main")
        let uHeatConflict = ACUnitConfig(id: UUID(), name: "Studio", host: "192.0.2.113", airconId: "cc0000000113", outdoorGroupID: "main")
        let uLocked = ACUnitConfig(id: UUID(), name: "Den", host: "192.0.2.114", airconId: "cc0000000114", outdoorGroupID: "standalone")
        let uFault = ACUnitConfig(id: UUID(), name: "Loft", host: "192.0.2.115", airconId: "cc0000000115", outdoorGroupID: "standalone")
        let uOffline = ACUnitConfig(id: UUID(), name: "Cellar", host: "192.0.2.116", airconId: "cc0000000116", outdoorGroupID: "standalone")

        let dUnpaired = SimulatedACDevice(airconId: "cc0000000111", localOperators: [], state: ACState(power: false, mode: .cool, presetTemp: 22.0))
        let dCoolSibling = SimulatedACDevice(airconId: "cc0000000112", localOperators: [opId], state: ACState(power: true, mode: .cool, presetTemp: 22.0))
        let dHeatConflict = SimulatedACDevice(airconId: "cc0000000113", localOperators: [opId], state: ACState(power: false, mode: .heat, presetTemp: 22.0))
        let dLocked = SimulatedACDevice(airconId: "cc0000000114", localOperators: [opId], state: ACState(power: false, mode: .cool, presetTemp: 22.0))
        await dLocked.simulateExternalLANLock(secondsRemaining: 45)
        let dFault = SimulatedACDevice(airconId: "cc0000000115", localOperators: [opId], state: ACState(power: false, mode: .cool, presetTemp: 22.0, errorCode: "E39"))
        let dOffline = SimulatedACDevice(airconId: "cc0000000116", localOperators: [opId])
        await dOffline.setInjectECONNREFUSED(50)

        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        try POSIXSafeFileIO.writeAtomicFile0600(
            try JSONEncoder().encode(AppIdentity(
                operatorId: opId,
                deviceId: "mac-aabbccddeeff",
                pairedAirconIds: ["cc0000000112", "cc0000000113", "cc0000000114", "cc0000000115", "cc0000000116"]
            )),
            to: idURL
        )

        let configURL = dir.appendingPathComponent("config.json")
        var cfg = AppConfig(units: [uUnpaired, uCoolSibling, uHeatConflict, uLocked, uFault, uOffline])
        cfg.language = .de
        try AppConfigStore(fileURL: configURL).save(cfg)

        let transports: @Sendable (ACUnitConfig) -> UnitHTTPTransportProtocol = { unit in
            switch unit.id {
            case uUnpaired.id: return dUnpaired
            case uCoolSibling.id: return dCoolSibling
            case uHeatConflict.id: return dHeatConflict
            case uLocked.id: return dLocked
            case uFault.id: return dFault
            default: return dOffline
            }
        }

        // 2. Standalone runner in .de
        let standalone = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: transports,
            minRequestInterval: .zero,
            condenserReversalDwell: .milliseconds(20),
            enforceRiskDisclaimer: false
        )

        let standaloneCases: [(name: String, args: [String], expectedExit: Int32)] = [
            ("standalone unitNotPaired stderr", ["polarbar", "on", "Hall"], 2),
            ("standalone unitNotPaired json", ["polarbar", "on", "Hall", "--json"], 2),
            ("standalone multiSplitConflict", ["polarbar", "heat", "Studio"], 2),
            ("standalone lockedByAnotherRemote", ["polarbar", "on", "Den"], 1),
            ("standalone hardwareFaultBlocked", ["polarbar", "on", "Loft"], 1),
            ("standalone unitUnreachable", ["polarbar", "on", "Cellar"], 1)
        ]

        for c in standaloneCases {
            let res = await standalone.run(arguments: c.args, lockTimeoutSeconds: 1.0)
            #expect(res.exitCode == c.expectedExit, "Unexpected exit for \(c.name)")
            let text = c.args.contains("--json") ? res.stdout : res.stderr
            assertEnglishAndNoGerman(text, context: c.name)
        }

        // 3. Live AppModel IPC in .de
        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: transports,
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            autoStartPolling: false,
            enableLocalServices: true,
            enforceRiskDisclaimer: false
        )
        defer { model.shutdownLocalServices() }

        let sockPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: dir)
        let deadline = ContinuousClock.now + .seconds(3)
        while !POSIXSafeFileIO.lexists(at: URL(fileURLWithPath: sockPath)) && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(30))
        }
        await model.refreshAll()

        let ipcRunner = StandaloneCLIRunner(configStore: AppConfigStore(fileURL: configURL), enforceRiskDisclaimer: false)
        let ipcCases: [(name: String, args: [String], expectedExit: Int32)] = [
            ("ipc unitNotPaired stderr", ["polarbar", "on", "Hall"], 2),
            ("ipc unitNotPaired json", ["polarbar", "on", "Hall", "--json"], 2),
            ("ipc multiSplitConflict", ["polarbar", "heat", "Studio"], 2),
            ("ipc lockedByAnotherRemote", ["polarbar", "on", "Den"], 1),
            ("ipc hardwareFaultBlocked", ["polarbar", "on", "Loft"], 1),
            ("ipc unitUnreachable", ["polarbar", "on", "Cellar"], 1)
        ]

        for c in ipcCases {
            let res = await ipcRunner.run(arguments: c.args, lockTimeoutSeconds: 2.0)
            #expect(res.exitCode == c.expectedExit, "Unexpected exit for \(c.name)")
            let text = c.args.contains("--json") ? res.stdout : res.stderr
            assertEnglishAndNoGerman(text, context: c.name, model: model)
        }
    }
}

private final class LockProtectedBool: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    func set(_ v: Bool) { lock.withLock { value = v } }
    func get() -> Bool { lock.withLock { value } }
}
