// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// SimulatedACDevice.swift — High-Fidelity compatible split-AC Firmware 025 Emulator
//
// Models every real hardware quirk observed in live wire captures so UnitClient,
// UnitHTTPTransport, NetworkDiscoveryService, and AppModel tests run against
// realistic protocol behavior rather than idealized mocks:
//   1. Rejects escaped `\/` in JSON bodies with result: 2 (sets 60s lease).
//   2. Splits 4-slot storage into `cloudRemotes` (visible in remoteList) and
//      `localOperators` (hidden from remoteList, counted in numOfAccount).
//   3. Returns result: 1 on getAirconStat whenever operatorId is absent from
//      cloudRemotes — even if registered in localOperators.
//   4. Triggers fatal Issue.record if deleteAccountInfo ever targets a foreign
//      cloudRemotes UUID.
//   5. Enforces 60-second write-lock leases (`expires` + `updatedBy`) and
//      simulates one-way physical IR remote presses (`updatedBy = "aircon"`).
//   6. Supports ECONNREFUSED injection and real NWListener loopback serving.
// ============================================================================

import Foundation
import Network
import Testing
@testable import PolarBarCore

/// Deterministic mutable clock for eliminating live wall-clock races in unit tests (`§10.3.0`).
public final class MutableTestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date

    public init(_ initial: Date = Date(timeIntervalSince1970: 1_765_000_000)) {
        self.current = initial
    }

    public func now() -> Date {
        lock.withLock { current }
    }

    public func advance(by seconds: TimeInterval) {
        lock.withLock {
            current = current.addingTimeInterval(seconds)
        }
    }
}

/// Hardware and firmware safety violations trapped by `SimulatedACDevice` & `SimulatedSCMZSOutdoorCondenser` (`§9.0.2`, `§10.3.0`).
public enum HardwareEmulationViolation: Equatable, Sendable {
    case concurrentUARTContention(airconId: String)
    case powerOnDuringActiveHardwareFault(airconId: String, faultCode: String)
    case illegalSetpointForMode(airconId: String, mode: ACMode, presetTemp: Double)
    case unsupportedSelfCleanBitOnModel64(airconId: String)
    case unsupportedHorizontalVaneBitOnSingleAxis(airconId: String)
    case commandReceiveHeaderMismatch(airconId: String)
    case sharedGroupAutoExclusivityViolation(unitAirconId: String, conflictingAirconId: String)
    case simultaneousOpposingCycleConflict(unitAirconId: String, activeCycle: CycleGroup, requestedCycle: CycleGroup)
    case reversalBeforeBusAndValveDwell(unitAirconId: String, elapsed: TimeInterval, required: TimeInterval)
}

/// Coupled Multi-Split `SCM40-125ZS-W` outdoor condenser PCB, single 4-way reversing valve (`20S`),
/// `Terminal 3` bus propagation dwell, shared `TH2` thermistor, and `180 s` compressor timer (`§9.0.2`).
public actor SimulatedSCMZSOutdoorCondenser {
    public var outdoorTempCelsius: Double
    public let busPropagationDwell: TimeInterval
    public let compressorRestartDelay: TimeInterval
    public let strictSafetyTraps: Bool
    private let nowProvider: @Sendable () -> Date

    public private(set) var activeUnitsByAirconId: [String: ACMode] = [:]
    private var registeredAirconIds: Set<String> = []
    public private(set) var lastCycleRelease: (cycle: CycleGroup, at: Date)?
    public private(set) var lastCompressorStopAt: Date?
    public private(set) var compressorRunning: Bool = false
    public private(set) var modeConflictStandbyActive: Bool = false
    public private(set) var coolHotJudge: Bool = false
    public private(set) var violations: [HardwareEmulationViolation] = []

    public init(
        outdoorTempCelsius: Double = 5.0,
        busPropagationDwell: TimeInterval = 4.0,
        compressorRestartDelay: TimeInterval = 180.0,
        strictSafetyTraps: Bool = true,
        nowProvider: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.outdoorTempCelsius = outdoorTempCelsius
        self.busPropagationDwell = busPropagationDwell
        self.compressorRestartDelay = compressorRestartDelay
        self.strictSafetyTraps = strictSafetyTraps
        self.nowProvider = nowProvider
    }

    private func recordViolation(_ violation: HardwareEmulationViolation) {
        violations.append(violation)
        if strictSafetyTraps {
            Issue.record("HARDWARE EMULATION SAFETY TRAP: \(violation)")
        }
    }

    public func registerInitialStateIfNeeded(airconId: String, state: ACState) {
        guard registeredAirconIds.insert(airconId).inserted else { return }
        if state.power {
            activeUnitsByAirconId[airconId] = state.mode
            if state.compressorRunning {
                compressorRunning = true
            }
            coolHotJudge = (state.mode.cycleGroup == .heating)
        }
    }

    public func setOutdoorTempCelsius(_ temp: Double) {
        outdoorTempCelsius = temp
    }

    public func refreshReadTelemetry(airconId: String, currentState: ACState) -> (outdoorTemp: Double, compressorRunning: Bool, coolHotJudge: Bool) {
        registerInitialStateIfNeeded(airconId: airconId, state: currentState)
        let now = nowProvider()
        if !activeUnitsByAirconId.isEmpty && !modeConflictStandbyActive {
            let anyThermalDemand = activeUnitsByAirconId.values.contains { $0 != .fan }
            if anyThermalDemand {
                if let stopAt = lastCompressorStopAt {
                    if now.timeIntervalSince(stopAt) >= compressorRestartDelay {
                        compressorRunning = true
                    }
                } else if currentState.compressorRunning {
                    compressorRunning = true
                }
            }
        }
        return (outdoorTempCelsius, currentState.power ? compressorRunning : false, coolHotJudge)
    }

    public func evaluateAndApplyTransition(
        airconId: String,
        newState: ACState
    ) -> (outdoorTemp: Double, compressorRunning: Bool, coolHotJudge: Bool, modeConflictStandby: Bool) {
        registeredAirconIds.insert(airconId)
        let now = nowProvider()

        if !newState.power {
            if let oldMode = activeUnitsByAirconId.removeValue(forKey: airconId) {
                if activeUnitsByAirconId.isEmpty {
                    lastCycleRelease = (cycle: oldMode.cycleGroup, at: now)
                    if compressorRunning {
                        compressorRunning = false
                        lastCompressorStopAt = now
                    }
                    modeConflictStandbyActive = false
                }
            }
            return (outdoorTempCelsius, false, newState.coolHotJudge, false)
        }

        // Power ON / active command
        let requestedCycle = newState.mode.cycleGroup
        let otherActive = activeUnitsByAirconId.filter { $0.key != airconId }

        if let conflicting = otherActive.first(where: { !newState.mode.isCompatible(withActiveSiblingModes: [$0.value]) }) {
            let activeCycle = conflicting.value.cycleGroup
            if newState.mode == .auto || conflicting.value == .auto {
                recordViolation(.sharedGroupAutoExclusivityViolation(
                    unitAirconId: airconId,
                    conflictingAirconId: conflicting.key
                ))
            } else {
                recordViolation(.simultaneousOpposingCycleConflict(
                    unitAirconId: airconId,
                    activeCycle: activeCycle,
                    requestedCycle: requestedCycle
                ))
            }
            modeConflictStandbyActive = true
            if compressorRunning {
                compressorRunning = false
                lastCompressorStopAt = now
            }
            coolHotJudge = (activeCycle == .heating)
            return (outdoorTempCelsius, false, coolHotJudge, true)
        }

        // Shared Multi-Split `.auto` exclusivity (``, `§10.3.0`): no two active units on a shared
        // condenser may run simultaneously when either is `.auto`.
        if let autoConflict = otherActive.first(where: { entry in newState.mode == .auto || entry.value == .auto }) {
            recordViolation(.sharedGroupAutoExclusivityViolation(
                unitAirconId: airconId,
                conflictingAirconId: autoConflict.key
            ))
            modeConflictStandbyActive = true
            if compressorRunning {
                compressorRunning = false
                lastCompressorStopAt = now
            }
            coolHotJudge = (autoConflict.value.cycleGroup == .heating)
            return (outdoorTempCelsius, false, coolHotJudge, true)
        }

        if let previousMode = activeUnitsByAirconId[airconId],
           previousMode.cycleGroup != requestedCycle {
            // In-place live cross-cycle reversal (`ON(.cool) -> ON(.heat)` without intermediate OFF + 4.0 s dwell, `§10.3.0`).
            recordViolation(.reversalBeforeBusAndValveDwell(
                unitAirconId: airconId,
                elapsed: 0.0,
                required: busPropagationDwell
            ))
            modeConflictStandbyActive = true
            if compressorRunning {
                compressorRunning = false
                lastCompressorStopAt = now
            }
            coolHotJudge = (previousMode.cycleGroup == .heating)
            activeUnitsByAirconId[airconId] = newState.mode
            return (outdoorTempCelsius, false, coolHotJudge, true)
        }

        let wasAlreadyActive = (activeUnitsByAirconId[airconId] != nil)
        if !wasAlreadyActive && otherActive.isEmpty,
           let rel = lastCycleRelease,
           rel.cycle != requestedCycle {
            let elapsed = now.timeIntervalSince(rel.at)
            if elapsed < busPropagationDwell {
                recordViolation(.reversalBeforeBusAndValveDwell(
                    unitAirconId: airconId,
                    elapsed: elapsed,
                    required: busPropagationDwell
                ))
                modeConflictStandbyActive = true
                if compressorRunning {
                    compressorRunning = false
                    lastCompressorStopAt = now
                }
                coolHotJudge = (rel.cycle == .heating)
                activeUnitsByAirconId[airconId] = newState.mode
                return (outdoorTempCelsius, false, coolHotJudge, true)
            }
        }

        activeUnitsByAirconId[airconId] = newState.mode
        modeConflictStandbyActive = false
        coolHotJudge = (requestedCycle == .heating)

        if newState.activeHardwareFaultCode != nil || newState.mode == .fan {
            if compressorRunning && activeUnitsByAirconId.values.allSatisfy({ $0 == .fan }) {
                compressorRunning = false
                lastCompressorStopAt = now
            }
            return (outdoorTempCelsius, false, coolHotJudge, false)
        }

        // Enforce 180 s outdoor PCB compressor restart delay (`§9.0.2`).
        if let stopAt = lastCompressorStopAt, now.timeIntervalSince(stopAt) < compressorRestartDelay {
            compressorRunning = false
        } else {
            compressorRunning = true
        }
        return (outdoorTempCelsius, compressorRunning, coolHotJudge, false)
    }
}

/// High-fidelity in-memory emulator of a local-LAN split-AC Wi-Fi adapter (firmware `025`).
public actor SimulatedACDevice: UnitHTTPTransportProtocol {
    public let airconId: String
    public var timezone: String
    public var cloudRemotes: [String]
    public var localOperators: Set<String>
    public var state: ACState
    public var activeLockHolder: String?
    public var updatedBy: String?
    public var expires: Int
    public var injectECONNREFUSEDCount: Int
    public var injectConnectTimeoutCount: Int
    public var writeLockResultCode: Int = 2
    public var autoHeatingOverride: Int? = nil
    public var forceSensorlessEchoByteCount: Int? = nil
    public var wirelessFirmVer: String
    public var mcuFirmVer: String
    public var firmType: String
    public var accountManagementV2: Bool
    public var emitNullWhenRemoteListEmpty: Bool = false
    public var injectWriteRejectionsBeforeSuccess: [Int] = []
    /// Simulates `033/222` applying `setAirconStat` on the indoor MCU over UART and then flushing
    /// an empty/4-byte truncated `HTTP 200` response body (`UnitHTTPTransportError.malformedResponse`).
    public var injectTruncatedEchoAfterApplyingWriteCount: Int = 0
    /// Simulates `033/222` applying `setAirconStat` on the indoor MCU (`power=true`, `expires = now + 1`)
    /// and returning `"result": 12` in the JSON acknowledgement.
    public var injectResult12AfterApplyingWriteCount: Int = 0

    public private(set) var receivedCommands: [String] = []
    public private(set) var receivedRawBodies: [String] = []
    public private(set) var violations: [HardwareEmulationViolation] = []

    public let outdoorCondenser: SimulatedSCMZSOutdoorCondenser?
    public let strictSafetyTraps: Bool
    public let enforceSingleFlightUART: Bool
    public let simulatedUARTLatency: Duration
    private var uartInFlight = false

    private let nowProvider: @Sendable () -> Date

    public init(
        airconId: String = "aabbccddeeff",
        timezone: String = "America/New_York",
        cloudRemotes: [String] = ["00000000-1111-2222-3333-444444444444"],
        localOperators: Set<String> = [],
        state: ACState = ACState(
            power: false,
            mode: .heat,
            presetTemp: 24.0,
            airFlow: .auto,
            windUD: 2,
            windLR: 3,
            entrust: false,
            coolHotJudge: false,
            modelNrRaw: 1,
            modelNr: 1,
            compressorRunning: false,
            hasLeftRightVane: true,
            indoorTemp: 21.5,
            outdoorTemp: -0.6,
            runCycleKWh: 0.25
        ),
        activeLockHolder: String? = nil,
        updatedBy: String? = nil,
        expires: Int = 0,
        injectECONNREFUSEDCount: Int = 0,
        injectConnectTimeoutCount: Int = 0,
        outdoorCondenser: SimulatedSCMZSOutdoorCondenser? = nil,
        strictSafetyTraps: Bool = false,
        enforceSingleFlightUART: Bool = false,
        simulatedUARTLatency: Duration = .zero,
        wirelessFirmVer: String = "025",
        mcuFirmVer: String = "200",
        firmType: String = "RAC-HTTPS",
        accountManagementV2: Bool = false,
        nowProvider: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.airconId = airconId
        self.timezone = timezone
        self.cloudRemotes = cloudRemotes
        self.localOperators = Set(localOperators.map { $0.lowercased() })
        self.state = state
        self.activeLockHolder = activeLockHolder
        self.updatedBy = updatedBy
        self.expires = expires
        self.injectECONNREFUSEDCount = injectECONNREFUSEDCount
        self.injectConnectTimeoutCount = injectConnectTimeoutCount
        self.outdoorCondenser = outdoorCondenser
        self.strictSafetyTraps = strictSafetyTraps
        self.enforceSingleFlightUART = enforceSingleFlightUART
        self.simulatedUARTLatency = simulatedUARTLatency
        self.wirelessFirmVer = wirelessFirmVer
        self.mcuFirmVer = mcuFirmVer
        self.firmType = firmType
        self.accountManagementV2 = accountManagementV2
        self.nowProvider = nowProvider
    }

    public func enableNullEmptyRemoteList() {
        self.emitNullWhenRemoteListEmpty = true
    }

    public func configureBootAirconSentinel(transientWriteRejections: [Int] = []) {
        self.updatedBy = "aircon"
        self.expires = 1_577_836_800
        self.injectWriteRejectionsBeforeSuccess = transientWriteRejections
    }

    public func upgradeToAccountManagementV2(wirelessFirmVer: String = "033", mcuFirmVer: String = "222") {
        self.wirelessFirmVer = wirelessFirmVer
        self.mcuFirmVer = mcuFirmVer
        self.accountManagementV2 = true
    }

    public func setInjectConnectTimeoutCount(_ count: Int) {
        self.injectConnectTimeoutCount = count
    }

    public func setInjectWriteRejections(_ rejections: [Int]) {
        self.injectWriteRejectionsBeforeSuccess = rejections
    }

    public func setInjectTruncatedEchoAfterApplyingWriteCount(_ count: Int) {
        self.injectTruncatedEchoAfterApplyingWriteCount = count
    }

    public func setInjectResult12AfterApplyingWriteCount(_ count: Int) {
        self.injectResult12AfterApplyingWriteCount = count
    }

    private func recordViolation(_ violation: HardwareEmulationViolation) {
        violations.append(violation)
        if strictSafetyTraps {
            Issue.record("FIRMWARE EMULATION SAFETY TRAP: \(violation)")
        }
    }

    /// Explicitly registers initial indoor unit state with the attached `SimulatedSCMZSOutdoorCondenser`.
    public func attachToCondenser() async {
        await outdoorCondenser?.registerInitialStateIfNeeded(airconId: airconId, state: state)
    }

    /// Simulates a user pressing a button on the physical wall/handheld IR remote.
    ///
    /// Overwrites live indoor MCU state, stamps `updatedBy = "aircon"`, and
    /// locks Wi-Fi writes for 60 seconds.
    public func simulateIRRemotePress(lockDuration: Int = 60, _ mutate: (inout ACState) -> Void) async {
        await outdoorCondenser?.registerInitialStateIfNeeded(airconId: airconId, state: state)
        mutate(&state)
        if let condenser = outdoorCondenser {
            let outcome = await condenser.evaluateAndApplyTransition(airconId: airconId, newState: state)
            state.outdoorTemp = outcome.outdoorTemp
            state.compressorRunning = outcome.compressorRunning
            state.coolHotJudge = outcome.coolHotJudge
        }
        let nowUnix = Int(nowProvider().timeIntervalSince1970)
        updatedBy = "aircon"
        activeLockHolder = "IR"
        expires = nowUnix + lockDuration
    }

    /// Simulates an external LAN controller acquiring the 60-second write lease.
    public func simulateExternalLANLock(holder: String = "mac-external9999", secondsRemaining: Int = 45) {
        let nowUnix = Int(nowProvider().timeIntervalSince1970)
        updatedBy = "local"
        activeLockHolder = holder
        expires = nowUnix + secondsRemaining
    }

    /// Simulates a factory reset / power-loss clearing local LAN pairings while keeping cloud accounts.
    public func factoryResetLocalAccounts() {
        localOperators.removeAll()
    }

    /// Registers an external local controller directly on the simulated module for slot-exhaustion tests.
    public func handleHTTPRequestForTestingAddLocal(_ operatorId: String) {
        localOperators.insert(operatorId.lowercased())
    }

    /// Injects `count` upcoming ECONNREFUSED transport errors from tests.
    public func setInjectECONNREFUSED(_ count: Int) {
        injectECONNREFUSEDCount = count
    }

    /// Allows tests to override `writeLockResultCode` (e.g. `12` for firmware `029`/`033`, ``).
    public func setWriteLockResultCode(_ code: Int) {
        writeLockResultCode = code
    }

    /// Allows tests to inject `autoHeating` (`0` / `1`) telemetry (``).
    public func setAutoHeatingOverride(_ value: Int?) {
        autoHeatingOverride = value
    }

    /// Allows tests to simulate sensorless `< 58 B` `setAirconStat` echoes (``).
    public func setForceSensorlessEchoByteCount(_ count: Int?) {
        forceSensorlessEchoByteCount = count
    }

    /// Handles a raw Beaver JSON command payload directly via `UnitHTTPTransportProtocol`.
    public func send(
        host: String,
        port: Int,
        scheme: String,
        command: String,
        body: Data
    ) async throws -> (data: Data, usedScheme: String) {
        if injectConnectTimeoutCount > 0 {
            injectConnectTimeoutCount -= 1
            throw UnitHTTPTransportError.connectTimeout
        }
        if injectECONNREFUSEDCount > 0 {
            injectECONNREFUSEDCount -= 1
            throw UnitHTTPTransportError.connectionRefused
        }
        let responseData = try await executeWithSingleFlightUARTGate(command: command, body: body)
        return (responseData, scheme)
    }

    /// Executes `handleHTTPRequest` while holding `uartInFlight = true` across the entire async body (`§10.3.0`).
    public func executeWithSingleFlightUARTGate(command: String, body: Data) async throws -> Data {
        if enforceSingleFlightUART {
            if uartInFlight {
                recordViolation(.concurrentUARTContention(airconId: airconId))
                throw UnitHTTPTransportError.connectionFailed("POSIX 54: ECONNRESET")
            }
            uartInFlight = true
            defer { uartInFlight = false }
            if simulatedUARTLatency > .zero {
                try? await Task.sleep(for: simulatedUARTLatency)
            }
            return try await handleHTTPRequest(command: command, body: body)
        }
        return try await handleHTTPRequest(command: command, body: body)
    }

    /// Processes one Beaver JSON request body and returns JSON response bytes.
    public func handleHTTPRequest(command: String, body: Data) async throws -> Data {
        let rawBody = String(data: body, encoding: .utf8) ?? ""
        receivedCommands.append(command)
        receivedRawBodies.append(rawBody)

        guard let root = try JSONSerialization.jsonObject(with: body) as? [String: Any] else {
            throw UnitHTTPTransportError.malformedResponse
        }

        let apiVer = root["apiVer"] as? String ?? ""
        let rawOperatorId = root["operatorId"] as? String ?? ""
        let operatorId = rawOperatorId.lowercased()
        let deviceId = root["deviceId"] as? String ?? ""
        let opemode = root["opemode"] as? Int
        let reqTimestamp = root["timestamp"] as? Int ?? Int(nowProvider().timeIntervalSince1970)
        let contents = root["contents"] as? [String: Any] ?? [:]
        let nowUnix = Int(nowProvider().timeIntervalSince1970)

        // Firmware 025 parser quirk: escaped `\/` in JSON causes Base64 decode failure (result: 2)
        // AND still stamps a 60-second write lease for the caller!
        if rawBody.contains("\\/") && command == "setAirconStat" {
            updatedBy = "local"
            activeLockHolder = deviceId.isEmpty ? operatorId : deviceId
            expires = reqTimestamp + 60
            return try jsonResponse(command: command, result: 2, contents: statContentsObject())
        }

        switch command {
        case "getDeviceInfo":
            return try jsonResponse(command: command, result: 0, contents: [
                "airconId": airconId,
                "macAddress": airconId,
                "apMode": 0
            ])

        case "getAirconStat":
            if let condenser = outdoorCondenser {
                let telemetry = await condenser.refreshReadTelemetry(airconId: airconId, currentState: state)
                state.outdoorTemp = telemetry.outdoorTemp
                state.compressorRunning = telemetry.compressorRunning
                state.coolHotJudge = telemetry.coolHotJudge
            }
            let inCloud = cloudRemotes.contains { $0.caseInsensitiveCompare(operatorId) == .orderedSame }
            // Firmware 025 returns result: 1 whenever operatorId is not in cloudRemotes,
            // even when registered in localOperators.
            let resultCode = inCloud ? 0 : 1
            return try jsonResponse(command: command, result: resultCode, contents: statContentsObject())

        case "updateAccountInfo":
            let rawAccountId = contents["accountId"] as? String ?? ""
            let accountId = rawAccountId.lowercased()
            if accountManagementV2 {
                // Firmware V2 uses case-sensitive C `strcmp` against the unit's exact `airconId` MAC string.
                guard apiVer == "2.0",
                      rawOperatorId == airconId,
                      rawAccountId == airconId else {
                    return try jsonResponse(command: command, result: 20, contents: nil, apiVer: "2.0")
                }
            }
            let remoteFlag = contents["remote"] as? Int ?? 0
            let nonEmptyCloudCount = cloudRemotes.filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.count
            let totalOccupied = nonEmptyCloudCount + localOperators.count
            let alreadyRegistered = localOperators.contains(accountId)
                || cloudRemotes.contains { $0.caseInsensitiveCompare(accountId) == .orderedSame }
            if !alreadyRegistered {
                guard totalOccupied < 4 else {
                    return try jsonResponse(command: command, result: 2, contents: "")
                }
                if remoteFlag == 1 {
                    cloudRemotes.append(rawAccountId)
                } else {
                    localOperators.insert(accountId)
                }
            }
            if let tz = contents["timezone"] as? String, !tz.isEmpty {
                timezone = tz
            }
            return try jsonResponse(command: command, result: 0, contents: "")

        case "deleteAccountInfo":
            let accountId = (contents["accountId"] as? String ?? "").lowercased()
            if accountManagementV2 {
                if apiVer != "2.0" {
                    return try jsonResponse(command: command, result: 20, contents: nil, apiVer: "2.0")
                }
                Issue.record("SAFETY TRAP: Attempted V2 deleteAccountInfo on shared V2 account \(accountId)")
                return try jsonResponse(command: command, result: 2, contents: "")
            }
            // Hard safety trap: never permit deleting a foreign cloud account.
            if cloudRemotes.contains(where: { $0.caseInsensitiveCompare(accountId) == .orderedSame }) {
                Issue.record("SAFETY TRAP: Attempted deleteAccountInfo on protected cloud remote \(accountId)")
                return try jsonResponse(command: command, result: 2, contents: "")
            }
            let removed = localOperators.remove(accountId) != nil
            return try jsonResponse(command: command, result: removed ? 0 : 1, contents: "")

        case "setAirconStat":
            if !injectWriteRejectionsBeforeSuccess.isEmpty {
                let injected = injectWriteRejectionsBeforeSuccess.removeFirst()
                return try jsonResponse(command: command, result: injected, contents: statContentsObject())
            }
            if accountManagementV2 {
                let v1RefusalCode = (firmType.uppercased() == "WCBN4612L") ? 20 : 2
                guard apiVer == "2.0",
                      opemode == 0,
                      rawOperatorId == airconId else {
                    return try jsonResponse(command: command, result: v1RefusalCode, contents: statContentsObject())
                }
            }
            let isRegistered = accountManagementV2
                ? (localOperators.contains(airconId.lowercased()) || cloudRemotes.contains { $0 == airconId })
                : (localOperators.contains(operatorId) || cloudRemotes.contains { $0.caseInsensitiveCompare(operatorId) == .orderedSame })
            guard isRegistered else {
                let unregCode = (accountManagementV2 && firmType.uppercased().contains("HTTPS")) ? 2 : 1
                return try jsonResponse(command: command, result: unregCode, contents: statContentsObject())
            }

            let callerID = deviceId.isEmpty ? operatorId : deviceId
            if nowUnix < expires, let holder = activeLockHolder, holder != callerID {
                return try jsonResponse(command: command, result: writeLockResultCode, contents: statContentsObject())
            }

            guard let b64 = contents["airconStat"] as? String,
                  var decoded = try? AirconStatCodec.decode(base64: b64) else {
                updatedBy = "local"
                activeLockHolder = callerID
                expires = reqTimestamp + 60
                return try jsonResponse(command: command, result: writeLockResultCode, contents: statContentsObject())
            }

            if let rawBytes = Data(base64Encoded: b64), rawBytes.count >= 45 {
                let d = [UInt8](rawBytes)
                let start = Int(d[18]) * 4 + 21
                if d.count >= start + 18 {
                    let cmdModes: [UInt8] = [0x20, 0x28, 0x30, 0x2C, 0x24]
                    let expectedCmdMode = cmdModes[decoded.mode.rawValue]
                    if (d[2] & 0x01) != (d[start + 2] & 0x01) || (d[2] & 0x3C) != expectedCmdMode {
                        recordViolation(.commandReceiveHeaderMismatch(airconId: airconId))
                    }
                }
            }

            // Tier 1 Firmware Trap: single-axis `(modelNrRaw & 0x40) != 0` or `modelNr == 0` selfClean & horizontal vane register check (`§10.3.0`)
            if ((state.modelNrRaw & 0x40) != 0 || state.modelNr == 0 || !state.hasLeftRightVane),
               let rawBytes = Data(base64Encoded: b64),
               rawBytes.count >= 45 {
                let d = [UInt8](rawBytes)
                let start = Int(d[18]) * 4 + 21
                if d.count >= start + 16 {
                    let hasSelfClean = ((d[12] & 0x90) != 0) || ((d[start + 12] & 0x90) != 0) || ((d[start + 15] & 0x01) != 0)
                    if hasSelfClean {
                        recordViolation(.unsupportedSelfCleanBitOnModel64(airconId: airconId))
                    }
                    let hasHorizontalVaneCmd = ((d[12] & 0x07) != 0)
                        || ((d[11] & 0x10) != 0)
                        || ((d[start + 12] & 0x07) != 0)
                    if hasHorizontalVaneCmd {
                        recordViolation(.unsupportedHorizontalVaneBitOnSingleAxis(airconId: airconId))
                    }
                }
            }

            // Tier 1 Firmware Trap: Vacant Property (`10.0...17.5 °C` .heat, `30.5...33.0 °C` .cool) & normal `18.0...30.0 °C` envelope (`§10.3.0`)
            if decoded.mode != .fan {
                var wireTemp = decoded.presetTemp
                if let rawBytes = Data(base64Encoded: b64), rawBytes.count >= 18 {
                    if (rawBytes[4] & 0x80) != 0 {
                        wireTemp = Double(rawBytes[4] & 0x7F) / 2.0
                    }
                }
                let halfStep = abs((wireTemp * 2.0) - (wireTemp * 2.0).rounded()) < 1e-6
                let isVacantHeat = (decoded.mode == .heat && (10.0...17.5).contains(wireTemp) && halfStep)
                let isVacantCool = (decoded.mode == .cool && (30.5...33.0).contains(wireTemp) && halfStep)
                let inNormalRange = (18.0...30.0).contains(wireTemp) && halfStep
                if !isVacantHeat && !isVacantCool && !inNormalRange {
                    recordViolation(.illegalSetpointForMode(airconId: airconId, mode: decoded.mode, presetTemp: wireTemp))
                }
            }

            // Tier 1 Firmware Trap: active E* hardware fault power == true guard (`§9.0.2`)
            var forcedFaultCompressorOff = false
            if let activeFault = state.activeHardwareFaultCode, decoded.power {
                recordViolation(.powerOnDuringActiveHardwareFault(airconId: airconId, faultCode: activeFault))
                forcedFaultCompressorOff = true
            }

            // Preserve immutable hardware model capabilities & physical thermistor/energy/compressor/error readouts.
            decoded.modelNrRaw = state.modelNrRaw
            decoded.modelNr = state.modelNr
            decoded.hasLeftRightVane = state.hasLeftRightVane
            decoded.indoorTemp = state.indoorTemp
            decoded.outdoorTemp = state.outdoorTemp
            decoded.runCycleKWh = state.runCycleKWh
            decoded.errorCode = state.errorCode

            if let condenser = outdoorCondenser {
                await condenser.registerInitialStateIfNeeded(airconId: airconId, state: state)
                let outcome = await condenser.evaluateAndApplyTransition(airconId: airconId, newState: decoded)
                decoded.outdoorTemp = outcome.outdoorTemp
                decoded.compressorRunning = forcedFaultCompressorOff ? false : outcome.compressorRunning
                decoded.coolHotJudge = outcome.coolHotJudge
            } else {
                let preservesCompressor = decoded.power
                    && !forcedFaultCompressorOff
                    && decoded.mode != .fan
                    && decoded.mode.cycleGroup == state.mode.cycleGroup
                decoded.compressorRunning = preservesCompressor ? state.compressorRunning : false
            }
            let preservesHeatingFlags = decoded.power
                && !forcedFaultCompressorOff
                && (decoded.mode == .heat || decoded.mode == .auto)
                && decoded.mode.cycleGroup == state.mode.cycleGroup
            decoded.preheatActive = preservesHeatingFlags ? state.preheatActive : false
            decoded.defrostActive = preservesHeatingFlags ? state.defrostActive : false

            state = decoded
            let writerIsCloudSlot = cloudRemotes.contains { $0.caseInsensitiveCompare(rawOperatorId) == .orderedSame }
            updatedBy = (writerIsCloudSlot && !deviceId.isEmpty) ? deviceId : "local"
            activeLockHolder = callerID
            // Real WF-RAC modules stamp write-lease expiry using the module's own wall clock
            // upon receiving the request (`nowUnix + 60` on V1, `nowUnix + 1` on V2).
            expires = nowUnix + (accountManagementV2 ? 1 : 60)
            if injectTruncatedEchoAfterApplyingWriteCount > 0 {
                injectTruncatedEchoAfterApplyingWriteCount -= 1
                throw UnitHTTPTransportError.malformedResponse
            }
            if injectResult12AfterApplyingWriteCount > 0 {
                injectResult12AfterApplyingWriteCount -= 1
                return try jsonResponse(
                    command: command,
                    result: 12,
                    contents: statContentsObject(sensorlessCount: forceSensorlessEchoByteCount),
                    apiVer: accountManagementV2 ? "2.0" : "1.0"
                )
            }
            return try jsonResponse(command: command, result: 0, contents: statContentsObject(sensorlessCount: forceSensorlessEchoByteCount))

        default:
            return try jsonResponse(command: command, result: 2, contents: "")
        }
    }

    private func statContentsObject(sensorlessCount: Int? = nil) -> [String: Any] {
        var paddedRemotes = Array(cloudRemotes.prefix(4))
        while paddedRemotes.count < 4 {
            paddedRemotes.append("")
        }
        let encodedStat = sensorlessCount.map { encodeSensorlessEcho(state, byteCount: $0) } ?? encode58ByteFrame(state)
        let nonEmptyCloudCount = cloudRemotes.filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.count
        let remoteListPayload: [Any] = (nonEmptyCloudCount == 0 && emitNullWhenRemoteListEmpty)
            ? [NSNull()]
            : paddedRemotes
        var dict: [String: Any] = [
            "airconId": airconId,
            "airconStat": encodedStat,
            "logStat": 0,
            "expires": expires,
            "ledStat": 1,
            "autoHeating": autoHeatingOverride ?? 0,
            "wireless": ["firmVer": wirelessFirmVer],
            "mcu": ["firmVer": mcuFirmVer],
            "timezone": timezone,
            "remoteList": remoteListPayload,
            "numOfAccount": nonEmptyCloudCount + localOperators.count,
            "firmType": firmType
        ]
        if let updatedBy {
            dict["updatedBy"] = updatedBy
        }
        return dict
    }

    private func jsonResponse(command: String, result: Int, contents: Any?, apiVer: String = "1.0") throws -> Data {
        var payload: [String: Any] = [
            "command": command,
            "apiVer": apiVer,
            "result": result
        ]
        if let contents {
            payload["contents"] = contents
        }
        return try JSONSerialization.data(withJSONObject: payload, options: [.withoutEscapingSlashes])
    }

    /// Encodes a 58-byte `getAirconStat` frame including indoor/outdoor thermistors and kWh TLV segments.
    private func encode58ByteFrame(_ s: ACState) -> String {
        let noSegments: [UInt8] = [1, 255, 255, 255, 255]
        let cmdPart = CRC16.appendingCRC(AirconStatCodec.commandBlock(s) + noSegments)

        let indoorByte = nearestTableIndex(for: s.indoorTemp ?? 22.0, table: TempTables.indoor)
        let outdoorByte = nearestTableIndex(for: s.outdoorTemp ?? 5.0, table: TempTables.outdoor)
        let rawKWh = UInt16(max(0, Int(((s.runCycleKWh ?? 0.0) / 0.25).rounded())))

        let tlvSegments: [UInt8] = [
            0x03, // count byte at d[start + 18]
            0x80, 0x20, indoorByte, 0x00,
            0x80, 0x10, outdoorByte, 0x00,
            0x94, 0x10, UInt8(rawKWh & 0xFF), UInt8((rawKWh >> 8) & 0xFF)
        ]
        var rcvBlock = AirconStatCodec.receiveBlock(s)
        if s.compressorRunning {
            rcvBlock[9] |= 0x02
        }
        if s.power && (s.mode == .heat || s.mode == .auto) {
            if s.preheatActive {
                rcvBlock[8] |= 0x01
            }
            if s.defrostActive {
                rcvBlock[9] |= 0x01
            }
        }
        if let err = s.errorCode, !err.isEmpty {
            if err.uppercased().hasPrefix("M"), let code = UInt8(err.dropFirst()) {
                rcvBlock[6] = 0x80 | (code & 0x7F)
            } else if err.uppercased().hasPrefix("E"), let code = UInt8(err.dropFirst()) {
                rcvBlock[6] = code & 0x7F
            }
        }
        let rcvPart = CRC16.appendingCRC(rcvBlock + tlvSegments)
        return Data(cmdPart + rcvPart).base64EncodedString()
    }

    private func encodeSensorlessEcho(_ s: ACState, byteCount: Int) -> String {
        var rcvBlock = AirconStatCodec.receiveBlock(s)
        if s.compressorRunning {
            rcvBlock[9] |= 0x02
        }
        if s.power && (s.mode == .heat || s.mode == .auto) {
            if s.preheatActive {
                rcvBlock[8] |= 0x01
            }
            if s.defrostActive {
                rcvBlock[9] |= 0x01
            }
        }
        if byteCount <= 42 {
            let cmdPart = CRC16.appendingCRC(AirconStatCodec.commandBlock(s) + [0x00])
            let rcvPart = CRC16.appendingCRC(rcvBlock + [0x00])
            return Data(cmdPart + rcvPart).base64EncodedString()
        }
        let noSegments: [UInt8] = [1, 255, 255, 255, 255]
        let cmdPart = CRC16.appendingCRC(AirconStatCodec.commandBlock(s) + noSegments)
        if byteCount == 54 {
            let twoNeutralSegs: [UInt8] = [0x02, 0, 0, 0, 0, 0, 0, 0, 0]
            let rcvPart = CRC16.appendingCRC(rcvBlock + twoNeutralSegs)
            return Data(cmdPart + rcvPart).base64EncodedString()
        }
        let rcvPart = CRC16.appendingCRC(rcvBlock + noSegments)
        return Data(cmdPart + rcvPart).base64EncodedString()
    }

    private func nearestTableIndex(for temp: Double, table: [Double]) -> UInt8 {
        var bestIndex = 0
        var bestDiff = Double.greatestFiniteMagnitude
        for (idx, val) in table.enumerated() {
            let diff = abs(val - temp)
            if diff < bestDiff {
                bestDiff = diff
                bestIndex = idx
            }
        }
        return UInt8(bestIndex)
    }
}

/// Real TCP `NWListener` loopback adapter forwarding HTTP/1.1 POST requests to a `SimulatedACDevice`.
public final class LoopbackACServer: @unchecked Sendable {
    public let device: SimulatedACDevice
    public private(set) var port: UInt16 = 0

    private let queue = DispatchQueue(label: "io.github.kepz62.polarbar.loopback-sim")
    private var listener: NWListener?
    private var refuseRemaining: Int = 0

    public init(device: SimulatedACDevice, refuseFirstConnections: Int = 0) {
        self.device = device
        self.refuseRemaining = refuseFirstConnections
    }

    /// Starts listening on `127.0.0.1` on an ephemeral OS-assigned port.
    public func start() async throws -> UInt16 {
        let listener = try NWListener(using: .tcp, on: .any)
        self.listener = listener

        let boundPort: UInt16 = try await withCheckedThrowingContinuation { continuation in
            final class ResumeBox: @unchecked Sendable {
                var continuation: CheckedContinuation<UInt16, Error>?
            }
            let box = ResumeBox()
            box.continuation = continuation

            listener.newConnectionHandler = { [weak self] conn in
                self?.handleIncoming(conn)
            }

            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if let port = listener.port?.rawValue, let cont = box.continuation {
                        box.continuation = nil
                        cont.resume(returning: port)
                    }
                case .failed(let error):
                    if let cont = box.continuation {
                        box.continuation = nil
                        cont.resume(throwing: error)
                    }
                default:
                    break
                }
            }

            listener.start(queue: queue)
        }
        self.port = boundPort
        return boundPort
    }

    public func stop() {
        listener?.cancel()
        listener = nil
    }

    private func handleIncoming(_ conn: NWConnection) {
        if refuseRemaining > 0 {
            refuseRemaining -= 1
            conn.cancel()
            return
        }

        conn.start(queue: queue)
        var buffer = Data()

        func readLoop() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, isComplete, _ in
                guard let self else {
                    conn.cancel()
                    return
                }
                if let data {
                    buffer.append(data)
                }

                // If peer sent a TLS ClientHello (0x16) to this plain-TCP loopback server, abort immediately
                // so the client's TLS handshake fails cleanly with .tlsError and falls back to HTTP.
                if buffer.first == 0x16 {
                    conn.cancel()
                    return
                }

                if UnitHTTPTransport.hasCompleteHTTPBody(buffer) || isComplete {
                    let separator = Data([0x0D, 0x0A, 0x0D, 0x0A])
                    guard let sepRange = buffer.range(of: separator) else {
                        conn.cancel()
                        return
                    }
                    let headerText = String(data: buffer[..<sepRange.lowerBound], encoding: .utf8) ?? ""
                    let firstLine = headerText.components(separatedBy: "\r\n").first ?? ""
                    let path = firstLine.split(separator: " ").dropFirst().first.map(String.init) ?? ""
                    let command = path.replacingOccurrences(of: "/beaver/command/", with: "")
                    let bodyData = Data(buffer[sepRange.upperBound...])

                    Task {
                        do {
                            let responseJSON = try await self.device.executeWithSingleFlightUARTGate(command: command, body: bodyData)
                            let responseHeader = [
                                "HTTP/1.1 200 OK",
                                "Content-Type: application/json",
                                "Content-Length: \(responseJSON.count)",
                                "Connection: close",
                                "",
                                ""
                            ].joined(separator: "\r\n")
                            var payload = Data(responseHeader.utf8)
                            payload.append(responseJSON)
                            conn.send(content: payload, completion: .contentProcessed { _ in
                                conn.cancel()
                            })
                        } catch {
                            conn.cancel()
                        }
                    }
                } else {
                    readLoop()
                }
            }
        }
        readLoop()
    }
}
