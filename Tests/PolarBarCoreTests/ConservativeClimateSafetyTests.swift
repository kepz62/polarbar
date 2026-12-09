// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ConservativeClimateSafetyTests.swift — Suite 20: Conservative HVAC Safety
//
// Strict RED -> GREEN -> REFACTOR TDD tests for Phase V3-1 (specification§2.2`,
// specification ..`):
//   - ConservativeUnitStatus & OutdoorGroupSensorStatus read projections
//   - SharedHVACRuntimeStore 0600 persistence & clock-skew clamping
//   - ConservativeClimatePlanner anti-clobber, .fan atomic reject, 10 °C frost
//     protection scoping, and targetState nil vs non-nil Multi-Split alignment
//   - AppModel Scene OFF -> dwell -> ON sibling flush coordination, post-dwell
//     live getAirconStat re-poll, and Emergency-OFF queue preservation
// ============================================================================

import Darwin
import Foundation
import PolarBarCore
import PolarBarUI
import Testing

/// Transport wrapper allowing per-command scripting and async hooks for dwell tests.
private final class Phase1ScriptedTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
    private let lock = NSLock()
    let device: SimulatedACDevice
    private var hook: (@Sendable (String) async -> Void)?
    private var _commands: [String] = []

    init(device: SimulatedACDevice) {
        self.device = device
    }

    func setHook(_ hook: (@Sendable (String) async -> Void)?) {
        lock.withLock { self.hook = hook }
    }

    var commands: [String] { lock.withLock { _commands } }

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
        let currentHook = lock.withLock { () -> (@Sendable (String) async -> Void)? in
            _commands.append(command)
            return hook
        }
        if let currentHook {
            await currentHook(command)
        }
        return try await device.send(host: host, port: port, scheme: scheme, command: command, body: body, pinKey: pinKey, recordOnFirstUse: recordOnFirstUse)
    }
}

@Suite("Conservative Climate Safety & Cross-Process Dwell Tests")
struct ConservativeClimateSafetyTests {

    private func makeTempDir(prefix: String = "PB-Suite20") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("ConservativeUnitStatus and OutdoorGroupSensorStatus project modes, clamping, and condenser sensors accurately")
    func conservativeReadProjections() {
        let u1 = ACUnitConfig(id: UUID(), name: "Living", host: "192.0.2.10", airconId: "cc0000000001", outdoorGroupID: "main")
        let u2 = ACUnitConfig(id: UUID(), name: "Office", host: "192.0.2.11", airconId: "cc0000000002", outdoorGroupID: "main")
        let u3 = ACUnitConfig(id: UUID(), name: "Guest", host: "192.0.2.12", airconId: "cc0000000003", outdoorGroupID: "standalone")
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)

        let s1 = ACState(power: false, mode: .heat, presetTemp: 10.0, coolHotJudge: true, compressorRunning: false, indoorTemp: 19.5, outdoorTemp: 4.0)
        let s2 = ACState(power: true, mode: .auto, presetTemp: 23.0, coolHotJudge: false, compressorRunning: true, indoorTemp: 25.0, outdoorTemp: 6.5)
        let s3 = ACState(power: true, mode: .fan, presetTemp: 24.0, compressorRunning: false, indoorTemp: 22.0, outdoorTemp: nil)

        let p1 = ConservativeClimateProjection.unitStatus(
            config: u1,
            isPaired: true,
            isReachable: true,
            state: s1,
            operatingSubstate: .off,
            activeHardwareFaultCode: nil,
            externalLockSeconds: 0
        )
        #expect(p1.conservativeTargetMode == .heat)
        #expect(p1.activityState == .inactive)
        #expect(p1.isFrostProtectionActive == true)
        #expect(p1.homeKitClampedSetpointCelsius == 18.0)

        let p2 = ConservativeClimateProjection.unitStatus(
            config: u2,
            isPaired: false,
            isReachable: true,
            state: s2,
            operatingSubstate: .active,
            activeHardwareFaultCode: nil,
            externalLockSeconds: 0
        )
        // .auto with coolHotJudge == false and indoor (25.0) >= preset (23.0) -> .cool
        #expect(p2.conservativeTargetMode == .cool)
        #expect(p2.activityState == .cooling)

        let p3 = ConservativeClimateProjection.unitStatus(
            config: u3,
            isPaired: true,
            isReachable: true,
            state: s3,
            operatingSubstate: .active,
            activeHardwareFaultCode: nil,
            externalLockSeconds: 0
        )
        #expect(p3.conservativeTargetMode == .cool)
        #expect(p3.activityState == .idle) // .fan is never .cooling/.heating
        #expect(p3.presetTempCelsius == nil)
        #expect(p3.homeKitClampedSetpointCelsius == 22.0)

        // Outdoor sensor aggregation prefers powered-ON unit in shared group (even if unpaired!),
        // and uses standalone:<uuid> for standalone units.
        let outdoorSensors = ConservativeClimateProjection.outdoorSensors(from: [
            (config: u1, isReachable: true, state: s1, lastUpdated: t0.addingTimeInterval(100)),
            (config: u2, isReachable: true, state: s2, lastUpdated: t0),
            (config: u3, isReachable: true, state: s3, lastUpdated: t0)
        ])
        #expect(outdoorSensors.count == 2)
        let mainSensor = outdoorSensors.first { $0.groupKey == "group:main" }
        #expect(mainSensor?.outdoorTempCelsius == 6.5) // powered-ON u2 preferred over powered-OFF u1
        #expect(mainSensor?.isReachable == true)
        let standaloneSensor = outdoorSensors.first { $0.groupKey == "standalone:\(u3.id.uuidString.lowercased())" }
        #expect(standaloneSensor?.isReachable == false)
    }

    @Test("SharedHVACRuntimeStore persists 0600 leases, clamps negative clock skew, and prevents cross-process self-lockout")
    func sharedHVACRuntimeStoreAndClockSkew() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let runtimeURL = dir.appendingPathComponent("hvac-runtime.json")
        let now = Date(timeIntervalSince1970: 1_700_000_100)
        let store = SharedHVACRuntimeStore(fileURL: runtimeURL)
        try store.update(now: now) { state in
            state.ownLockUntilByKey["cc0000000001"] = 1_700_000_160
            state.lastCompressorStopAtByGroup["main"] = now.addingTimeInterval(50) // future timestamp (clock rollback)
            state.lastCycleReleaseByGroup["main"] = CycleReleaseRecord(cycleGroup: .heating, releasedAt: now.addingTimeInterval(50))
        }

        // Verify 0600 mode on hvac-runtime.json
        var st = stat()
        #expect(lstat(runtimeURL.path, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o600)

        let reloaded = SharedHVACRuntimeStore(fileURL: runtimeURL)
        let loaded = try reloaded.load()
        #expect(loaded.ownLockUntilByKey["cc0000000001"] == 1_700_000_160)
        // Clock skew clamped: elapsed = 0, so dwell <= 4.0 s and compressor protection <= 180 s
        let remainingDwell = loaded.remainingReversalDwell(forGroup: "main", targetCycle: .cooling, dwellDuration: 4.0, now: now)
        #expect(remainingDwell == .seconds(4))
        let stopDate = loaded.clampedCompressorStopDate(forGroup: "main", now: now)
        #expect(stopDate == now)

        // Cross-process UnitClient lease continuity: Device remembers ownLockUntil=now+60 with updatedBy="local"
        let opId = "11111111-2222-4333-8444-555555555555"
        let device = SimulatedACDevice(
            airconId: "cc0000000001",
            localOperators: [opId],
            state: ACState(power: true, mode: .cool, presetTemp: 23.0),
            activeLockHolder: "mac-aabbccddeeff",
            updatedBy: "local",
            expires: Int(now.timeIntervalSince1970) + 60,
            nowProvider: { now }
        )
        let client2 = UnitClient(
            config: ACUnitConfig(name: "Living", host: "192.0.2.10", airconId: "cc0000000001"),
            operatorId: opId,
            deviceId: "mac-aabbccddeeff",
            initiallyPaired: true,
            initialOwnLockUntil: loaded.ownLockUntilByKey["cc0000000001"],
            transport: device,
            minInterval: .zero,
            nowProvider: { now }
        )
        let snap = try await client2.getAirconStat()
        #expect(snap.lockedForSeconds == 0)
    }

    @Test("ConservativeClimatePlanner enforces anti-clobber rules, .fan atomic reject, 10 C frost scoping, and targetState rules")
    func plannerAntiClobberAndConflictRules() {
        let u1 = ACUnitConfig(id: UUID(), name: "Living", host: "192.0.2.10", airconId: "cc0000000001", outdoorGroupID: "main")
        let u2 = ACUnitConfig(id: UUID(), name: "Office", host: "192.0.2.11", airconId: "cc0000000002", outdoorGroupID: "main")

        // 1. Unpaired & unreachable guards
        let dryState = ACState(power: false, mode: .dry, presetTemp: 24.0, airFlow: .auto, windUD: 3, windLR: 2, entrust: true, selfClean: true)
        #expect(ConservativeClimatePlanner.planWrite(
            intent: .turnOn,
            unit: u1,
            isPaired: false,
            isReachable: true,
            currentState: dryState,
            confirmedState: dryState,
            siblings: []
        ) == .failure(.unitNotPaired))

        // 2. Emergency OFF short-circuits E* fault, conflict, and invalid composite temp
        let faultedHeat = ACState(power: true, mode: .heat, presetTemp: 22.0, airFlow: .quiet, windUD: 2, windLR: 4, entrust: false, errorCode: "E36")
        let offPlan = ConservativeClimatePlanner.planWrite(
            intent: .homeKitComposite(active: false, targetState: .cool, heatingThreshold: 5.0, coolingThreshold: 40.0),
            unit: u1,
            isPaired: true,
            isReachable: true,
            currentState: faultedHeat,
            confirmedState: faultedHeat,
            siblings: [ConservativeSiblingSnapshot(unit: u2, isReachable: true, state: nil, displayedState: nil, lastUpdated: nil)]
        )
        guard case .success(let offSuccess) = offPlan else {
            Issue.record("Expected emergency OFF to succeed")
            return
        }
        var expectedOff = faultedHeat
        expectedOff.applyingUserMutation(offSuccess.mutate)
        #expect(expectedOff.power == false)
        #expect(expectedOff.mode == .heat)
        #expect(expectedOff.presetTemp == 22.0)
        #expect(expectedOff.airFlow == .quiet)
        #expect(expectedOff.windUD == 2)
        #expect(expectedOff.windLR == 4)

        // 3. .fan mode rejects any threshold/temp atomically
        let fanState = ACState(power: true, mode: .fan, presetTemp: 24.0, airFlow: .high)
        let fanReject = ConservativeClimatePlanner.planWrite(
            intent: .homeKitComposite(active: true, targetState: .cool, heatingThreshold: nil, coolingThreshold: 22.0),
            unit: u1,
            isPaired: true,
            isReachable: true,
            currentState: fanState,
            confirmedState: fanState,
            siblings: []
        )
        #expect(fanReject == .failure(.temperatureUnsupportedInFanMode))

        // 4. targetState == nil auto-aligns OFF -> ON to active sibling's cycle, while targetState != nil fails closed
        let activeCoolSibling = ConservativeSiblingSnapshot(
            unit: u2,
            isReachable: true,
            state: ACState(power: true, mode: .cool, presetTemp: 23.0),
            displayedState: ACState(power: true, mode: .cool, presetTemp: 23.0),
            lastUpdated: Date()
        )
        let heatOff = ACState(power: false, mode: .heat, presetTemp: 22.0)
        let nilAlign = ConservativeClimatePlanner.planWrite(
            intent: .homeKitComposite(active: true, targetState: nil, heatingThreshold: nil, coolingThreshold: nil),
            unit: u1,
            isPaired: true,
            isReachable: true,
            currentState: heatOff,
            confirmedState: heatOff,
            siblings: [activeCoolSibling]
        )
        guard case .success(let alignedPlan) = nilAlign else {
            Issue.record("Expected nil targetState to auto-align")
            return
        }
        var alignedResult = heatOff
        alignedResult.applyingUserMutation(alignedPlan.mutate)
        #expect(alignedResult.power == true)
        #expect(alignedResult.mode == .cool)

        let explicitHeatConflict = ConservativeClimatePlanner.planWrite(
            intent: .homeKitComposite(active: true, targetState: .heat, heatingThreshold: 21.0, coolingThreshold: nil),
            unit: u1,
            isPaired: true,
            isReachable: true,
            currentState: heatOff,
            confirmedState: heatOff,
            siblings: [activeCoolSibling]
        )
        guard case .failure(.multiSplitConflict) = explicitHeatConflict else {
            Issue.record("Expected explicit targetState .heat against active .cool sibling to fail closed")
            return
        }

        // 5. Compatible targetState == .cool preserves .dry (and .fan / .auto) without clobbering
        let preserveDry = ConservativeClimatePlanner.planWrite(
            intent: .homeKitComposite(active: true, targetState: .cool, heatingThreshold: nil, coolingThreshold: 23.5),
            unit: u1,
            isPaired: true,
            isReachable: true,
            currentState: dryState,
            confirmedState: dryState,
            siblings: [activeCoolSibling]
        )
        guard case .success(let dryPlan) = preserveDry else {
            Issue.record("Expected compatible .dry to succeed")
            return
        }
        var afterDry = dryState
        afterDry.applyingUserMutation(dryPlan.mutate)
        #expect(afterDry.power == true)
        #expect(afterDry.mode == .dry)
        #expect(afterDry.presetTemp == 23.5)
        #expect(afterDry.windUD == 3)
        #expect(afterDry.windLR == 2)

        // 6. 10.0 C Frost Protection preserved ONLY on OFF -> ON with nil or 18.0 heatingThreshold
        let frostOff = ACState(power: false, mode: .heat, presetTemp: 10.0)
        let frostEchoPlan = ConservativeClimatePlanner.planWrite(
            intent: .homeKitComposite(active: true, targetState: .heat, heatingThreshold: 18.0, coolingThreshold: nil),
            unit: u1,
            isPaired: true,
            isReachable: true,
            currentState: frostOff,
            confirmedState: frostOff,
            siblings: []
        )
        guard case .success(let frostOffSuccess) = frostEchoPlan else {
            Issue.record("Expected frost echo to succeed")
            return
        }
        var afterFrostOff = frostOff
        afterFrostOff.applyingUserMutation(frostOffSuccess.mutate)
        #expect(afterFrostOff.presetTemp == 10.0)

        let frostOn = ACState(power: true, mode: .heat, presetTemp: 10.0)
        let frostAlreadyOnPlan = ConservativeClimatePlanner.planWrite(
            intent: .homeKitComposite(active: true, targetState: .heat, heatingThreshold: 18.0, coolingThreshold: nil),
            unit: u1,
            isPaired: true,
            isReachable: true,
            currentState: frostOn,
            confirmedState: frostOn,
            siblings: []
        )
        guard case .success(let frostOnSuccess) = frostAlreadyOnPlan else {
            Issue.record("Expected frost already-ON explicit 18.0 to succeed")
            return
        }
        var afterFrostOn = frostOn
        afterFrostOn.applyingUserMutation(frostOnSuccess.mutate)
        #expect(afterFrostOn.presetTemp == 18.0)
    }

    @Test("Scene sibling OFF -> dwell -> ON awaits sibling flush, re-polls live state post-dwell, and preserves Emergency OFF")
    @MainActor
    func p5_1_and_p5_3_sceneDwellPostDwellRepollAndOffPreservation() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        let u1 = ACUnitConfig(id: UUID(), name: "Room 1", host: "192.0.2.61", airconId: "cc0000000061", outdoorGroupID: "main")
        let u2 = ACUnitConfig(id: UUID(), name: "Room 2", host: "192.0.2.62", airconId: "cc0000000062", outdoorGroupID: "main")

        let d1 = SimulatedACDevice(airconId: "cc0000000061", localOperators: [opId], state: ACState(power: true, mode: .heat, presetTemp: 21.0))
        let d2 = SimulatedACDevice(airconId: "cc0000000062", localOperators: [opId], state: ACState(power: false, mode: .cool, presetTemp: 23.0))
        let t1 = Phase1ScriptedTransport(device: d1)
        let t2 = Phase1ScriptedTransport(device: d2)

        let idURL = dir.appendingPathComponent("identity.json")
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        let identity = AppIdentity(operatorId: opId, deviceId: "mac-aabbccddeeff", pairedAirconIds: ["cc0000000061", "cc0000000062"])
        try POSIXSafeFileIO.writeAtomicFile0600(try JSONEncoder().encode(identity), to: idURL)

        let configURL = dir.appendingPathComponent("config.json")
        try AppConfigStore(fileURL: configURL).save(AppConfig(units: [u1, u2]))

        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: { cfg in cfg.id == u1.id ? t1 : t2 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .milliseconds(20),
            autoStartPolling: false,
            condenserReversalDwell: .milliseconds(250),
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()

        // 1. Concurrent Scene: Room 1 turns OFF while Room 2 requests ON (cool)
        // Gate Room 1's setAirconStat briefly so Room 2 must await Room 1's in-flight OFF flush.
        let offStarted = AsyncStream.makeStream(of: Void.self)
        let allowOffFinish = AsyncStream.makeStream(of: Void.self)
        t1.setHook { cmd in
            if cmd == "setAirconStat" {
                offStarted.continuation.yield()
                for await _ in allowOffFinish.stream { break }
            }
        }

        let offTask = Task {
            await model.executeConservativeIntent(.turnOff, for: u1.id, source: .homeKit)
        }
        for await _ in offStarted.stream { break }

        let onTask = Task {
            await model.executeConservativeIntent(.homeKitComposite(active: true, targetState: .cool, heatingThreshold: nil, coolingThreshold: 23.0), for: u2.id, source: .homeKit)
        }
        try await Task.sleep(for: .milliseconds(40))
        // Room 2 MUST NOT have sent setAirconStat yet while Room 1 OFF is in flight
        #expect(!t2.commands.contains("setAirconStat"))

        let getCountBeforeRelease = t2.commands.filter { $0 == "getAirconStat" }.count
        allowOffFinish.continuation.yield()
        allowOffFinish.continuation.finish()
        _ = await offTask.value
        let onResult = await onTask.value
        #expect((try? onResult.get().power) == true)
        // Post-dwell live getAirconStat re-poll occurred on Room 2 before setAirconStat(ON)
        #expect(t2.commands.filter { $0 == "getAirconStat" }.count > getCountBeforeRelease)

        // 2. If sibling OFF fails due to IR lock, opposing ON aborts without touching d2's :51443
        t1.setHook(nil)
        _ = await model.executeConservativeIntent(.turnOff, for: u2.id, source: .homeKit)
        try await Task.sleep(for: .milliseconds(280))
        _ = await model.executeConservativeIntent(.homeKitComposite(active: true, targetState: .heat, heatingThreshold: 21.0, coolingThreshold: nil), for: u1.id, source: .homeKit)
        await d1.simulateIRRemotePress(lockDuration: 60) { $0.power = true; $0.mode = .heat }

        let d2SetCountBefore = t2.commands.filter { $0 == "setAirconStat" }.count
        let offFailTask = Task {
            await model.executeConservativeIntent(.turnOff, for: u1.id, source: .homeKit)
        }
        let onAbortTask = Task {
            await model.executeConservativeIntent(.homeKitComposite(active: true, targetState: .cool, heatingThreshold: nil, coolingThreshold: 23.0), for: u2.id, source: .homeKit)
        }
        _ = await offFailTask.value
        let abortedOnResult = await onAbortTask.value
        if case .success = abortedOnResult {
            Issue.record("Expected opposing ON to abort when conflicting sibling OFF failed")
        }
        #expect(t2.commands.filter { $0 == "setAirconStat" }.count == d2SetCountBefore)

        // 3. Emergency OFF queue preservation: failed ON flush must NEVER wipe a newly queued Emergency OFF
        await d1.simulateIRRemotePress(lockDuration: 0) { $0.power = false }
        await model.refresh(unitID: u1.id)
        try await Task.sleep(for: .milliseconds(280))
        let failOnStarted = AsyncStream.makeStream(of: Void.self)
        let allowFailOn = AsyncStream.makeStream(of: Void.self)
        await d2.simulateExternalLANLock(secondsRemaining: 30)
        let setCountNow = t2.commands.filter({ $0 == "setAirconStat" }).count
        t2.setHook { cmd in
            if cmd == "setAirconStat" && t2.commands.filter({ $0 == "setAirconStat" }).count == setCountNow + 1 {
                failOnStarted.continuation.yield()
                for await _ in allowFailOn.stream { break }
            }
        }
        model.mutateUnit(u2.id, immediate: true) { $0.power = true; $0.mode = .cool }
        for await _ in failOnStarted.stream { break }
        // While ON is in-flight (and about to fail with lockedByAnotherRemote), queue Emergency OFF!
        await d2.simulateIRRemotePress(lockDuration: 0) { $0.power = true }
        model.mutateUnit(u2.id, immediate: true) { $0.power = false }
        allowFailOn.continuation.yield()
        allowFailOn.continuation.finish()
        try await Task.sleep(for: .milliseconds(150))
        let d2Final = await d2.state
        #expect(d2Final.power == false)
    }
}
