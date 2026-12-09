// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// StandaloneCLIRunner.swift — IPC Client & Flock-Coordinated Standalone Runner
//
// Executes `polarbar` commands following specification:
//   1. Parses `--help` / `--version` and syntax/temp regex (`exit 64`) upfront.
//   2. Loops up to `lockTimeoutSeconds` (`12.0 s` default, `100 ms` steps):
//      - First tries `ControlIPCClient.send(...)` when `control.sock` is live.
//      - On `ENOENT` / `ECONNREFUSED`, attempts `AppInstanceLock.acquireBlockingOrTry`
//        on `<stateDir>/app.lock`.
//   3. When holding `app.lock`: loads `configStore.loadExisting` (`exit 78` if
//      missing/malformed, NEVER creating `config.json`), resolves `<unit>`
//      (`exit 64`), polls only relevant units (target + shared group siblings for
//      single writes so unrelated offline groups NEVER block writes, ``; `off`
//      proceeds unconditionally, ``), applies `4.0 s` post-release condenser
//      dwell + live post-dwell `getAirconStat` re-poll (``), persists updated
//      `SharedHVACRuntimeStore` (`ownLockUntilByKey`, `lastCycleReleaseByGroup`),
//      and executes `all-off` best-effort.
// ============================================================================

import Darwin
import Foundation

/// Result of running a complete `polarbar` invocation.
public struct CLIRunOutcome: Equatable, Sendable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String
}

/// Orchestrates `ControlIPCClient` vs flock-locked standalone execution of `polarbar`.
public final class StandaloneCLIRunner: @unchecked Sendable {
    public static let cliVersionString = "polarbar 0.9.0"
    public static let disclaimerNotAcceptedMessage = "Risk disclaimer has not been accepted yet. Launch PolarBar.app and accept the hardware risk & non-affiliation disclaimer first."

    /// Extracts an invariant English CLI error string ignoring `L10n.currentLanguage` (``).
    private static func englishErrorMessage(_ error: Error) -> String {
        if let cw = error as? ConservativeWriteError { return cw.cliMessage }
        if let cfg = error as? AppConfigError { return cfg.cliMessage }
        if let uc = error as? UnitClientError { return uc.cliMessage }
        if let bt = error as? UnitHTTPTransportError { return bt.cliMessage }
        return error.localizedDescription
    }

    private let configStore: AppConfigStore
    private let explicitIdentityStore: IdentityStore?
    private let explicitTransportFactory: (@Sendable (ACUnitConfig) -> UnitHTTPTransportProtocol)?
    private let logger: DiagnosticLogger
    private let nowProvider: @Sendable () -> Date
    private let minRequestInterval: Duration
    private let condenserReversalDwell: Duration
    private let enforceRiskDisclaimer: Bool

    public init(
        configStore: AppConfigStore = AppConfigStore(),
        identityStore: IdentityStore? = nil,
        transportFactory: (@Sendable (ACUnitConfig) -> UnitHTTPTransportProtocol)? = nil,
        logger: DiagnosticLogger = DiagnosticLogger(enableFileLogging: false),
        nowProvider: @escaping @Sendable () -> Date = { Date() },
        minRequestInterval: Duration = .milliseconds(1100),
        condenserReversalDwell: Duration = .seconds(4),
        enforceRiskDisclaimer: Bool = true
    ) {
        self.configStore = configStore
        self.explicitIdentityStore = identityStore
        self.explicitTransportFactory = transportFactory
        self.logger = logger
        self.nowProvider = nowProvider
        self.minRequestInterval = minRequestInterval
        self.condenserReversalDwell = condenserReversalDwell
        self.enforceRiskDisclaimer = enforceRiskDisclaimer
    }

    public func run(
        arguments: [String],
        lockTimeoutSeconds: TimeInterval = 12.0
    ) async -> CLIRunOutcome {
        let wantsJSONFlag: Bool = {
            for token in arguments.dropFirst() {
                if token == "--" { return false }
                if token == "--json" { return true }
            }
            return false
        }()
        let syntaxResult = CLIArgumentParser.validateSyntax(arguments: arguments)
        switch syntaxResult {
        case .help:
            return CLIRunOutcome(exitCode: 0, stdout: CLIArgumentParser.usageText + "\n", stderr: "")
        case .version:
            return CLIRunOutcome(exitCode: 0, stdout: Self.cliVersionString + "\n", stderr: "")
        case .usageError(let code, let message):
            return formatFailure(exitCode: code, errorMessage: message, command: .status, jsonOutput: wantsJSONFlag)
        case .command:
            break
        }

        // Verify config.json exists & is valid BEFORE spinning on locks or IPC (`exit 78`).
        let preloadedConfig: AppConfig
        do {
            preloadedConfig = try configStore.loadExisting()
        } catch {
            return formatFailure(exitCode: 78, errorMessage: Self.englishErrorMessage(error), command: .status, jsonOutput: wantsJSONFlag)
        }

        let resolvedParse = CLIArgumentParser.parse(arguments: arguments, configuredUnits: preloadedConfig.units)
        guard case .command(let parsedCmd) = resolvedParse else {
            if case .usageError(let code, let message) = resolvedParse {
                return formatFailure(exitCode: code, errorMessage: message, command: .status, jsonOutput: wantsJSONFlag)
            }
            return formatFailure(exitCode: 64, errorMessage: CLIArgumentParser.usageText, command: .status, jsonOutput: wantsJSONFlag)
        }

        if enforceRiskDisclaimer && !preloadedConfig.riskDisclaimerAccepted {
            return formatFailure(
                exitCode: 77,
                errorMessage: Self.disclaimerNotAcceptedMessage,
                command: parsedCmd.action.ipcCommand,
                jsonOutput: parsedCmd.jsonOutput
            )
        }

        let stateDirURL = configStore.fileURL.deletingLastPathComponent()
        let deadline = ContinuousClock.now + .milliseconds(Int(max(100, lockTimeoutSeconds * 1000)))
        var transientEACCESRetries = 0
        var disconnectRetries = 0

        while true {
            let sockPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: stateDirURL)
            // 1. Try talking to running PolarBar.app via control.sock if present.
            if POSIXSafeFileIO.lexists(at: URL(fileURLWithPath: sockPath)) {
                do {
                    let ipcReq = ControlIPCRequest(
                        command: parsedCmd.action.ipcCommand,
                        unitQuery: parsedCmd.targetUnit?.id.uuidString ?? parsedCmd.unitQuery,
                        rawUnitQuery: parsedCmd.unitQuery,
                        tempCelsius: parsedCmd.action.tempCelsius,
                        jsonOutput: parsedCmd.jsonOutput
                    )
                    let ipcResp = try ControlIPCClient.send(
                        request: ipcReq,
                        stateDirectoryURL: stateDirURL
                    )
                    let formatted = CLIOutputFormatter.formatResponse(
                        ipcResp,
                        command: parsedCmd.action.ipcCommand,
                        jsonOutput: parsedCmd.jsonOutput
                    )
                    return CLIRunOutcome(exitCode: ipcResp.exitCode, stdout: formatted.stdout, stderr: formatted.stderr)
                } catch let nsErr as NSError {
                    let isPOSIX = (nsErr.domain == NSPOSIXErrorDomain)
                    let posixCode = Int32(nsErr.code)
                    let isTransientBindWindow: Bool = {
                        guard isPOSIX, posixCode == EACCES, transientEACCESRetries < 3 else { return false }
                        let sockURL = URL(fileURLWithPath: sockPath, isDirectory: false)
                        let dirURL = sockURL.deletingLastPathComponent()
                        var dStat = stat()
                        var sStat = stat()
                        guard lstat(dirURL.path, &dStat) == 0,
                              (dStat.st_mode & S_IFMT) == S_IFDIR,
                              dStat.st_uid == geteuid(),
                              (dStat.st_mode & 0o777) == 0o700,
                              lstat(sockURL.path, &sStat) == 0,
                              (sStat.st_mode & S_IFMT) == S_IFSOCK,
                              sStat.st_uid == geteuid() else {
                            return false
                        }
                        // Only treat as transient bind window when socket perms are NOT yet settled to 0600,
                        // OR within <= 3 bounded retries (``).
                        return (sStat.st_mode & 0o777) != 0o600
                    }()
                    if isTransientBindWindow {
                        transientEACCESRetries += 1
                    }
                    let isIdempotentCommand: Bool = {
                        switch parsedCmd.action {
                        case .status, .off, .allOff: return true
                        case .on, .heat, .cool, .temp: return false
                        }
                    }()
                    let isPreRequestDisconnect = (nsErr.userInfo[ControlIPCClient.preRequestDisconnectUserInfoKey] as? Bool) == true
                    let isRetryableDisconnect = isPOSIX && (posixCode == ECONNRESET || posixCode == EPIPE)
                        && (isIdempotentCommand || isPreRequestDisconnect)
                        && disconnectRetries < 3
                    if isRetryableDisconnect {
                        disconnectRetries += 1
                    }
                    let isTransientSocketError = isPOSIX && (posixCode == ENOENT || posixCode == ECONNREFUSED || posixCode == EAGAIN || posixCode == EWOULDBLOCK)
                    if !isTransientSocketError && !isTransientBindWindow && !isRetryableDisconnect {
                        return formatFailure(
                            exitCode: 1,
                            errorMessage: "IPC communication error: \(nsErr.localizedDescription)",
                            command: parsedCmd.action.ipcCommand,
                            jsonOutput: parsedCmd.jsonOutput
                        )
                    }
                }
            }

            // 2. Otherwise acquire permanent 0600 `app.lock` (`flock`) for standalone execution.
            do {
                if let instanceLock = try AppInstanceLock.acquireBlockingOrTry(stateDirectoryURL: stateDirURL) {
                    defer { instanceLock.release() }
                    return await executeStandalone(parsedCmd)
                }
            } catch {
                return formatFailure(
                    exitCode: 78,
                    errorMessage: "Lock acquisition failed: \(error.localizedDescription)",
                    command: parsedCmd.action.ipcCommand,
                    jsonOutput: parsedCmd.jsonOutput
                )
            }

            guard ContinuousClock.now < deadline else {
                return formatFailure(
                    exitCode: 1,
                    errorMessage: "Timed out waiting for active PolarBar lock or IPC.",
                    command: parsedCmd.action.ipcCommand,
                    jsonOutput: parsedCmd.jsonOutput
                )
            }
            try? await Task.sleep(for: .milliseconds(100))
        }
    }

    // MARK: - Standalone Execution (`app.lock` Held)

    private func executeStandalone(_ cmd: CLIParsedCommand) async -> CLIRunOutcome {
        let config: AppConfig
        do {
            config = try configStore.loadExisting()
        } catch {
            return formatFailure(exitCode: 78, errorMessage: Self.englishErrorMessage(error), command: cmd.action.ipcCommand, jsonOutput: cmd.jsonOutput)
        }

        if enforceRiskDisclaimer && !config.riskDisclaimerAccepted {
            return formatFailure(
                exitCode: 77,
                errorMessage: Self.disclaimerNotAcceptedMessage,
                command: cmd.action.ipcCommand,
                jsonOutput: cmd.jsonOutput
            )
        }

        let stateDirURL = configStore.fileURL.deletingLastPathComponent()
        let identityStore = explicitIdentityStore ?? IdentityStore(
            fileURL: stateDirURL.appendingPathComponent("identity.json", isDirectory: false),
            legacyDefaults: nil
        )
        let identity = identityStore.loadOrCreate()
        logger.registerSensitiveLiteral(identity.operatorId)
        logger.registerSensitiveLiteral(identity.deviceId)
        for u in config.units where !u.airconId.isEmpty {
            logger.registerSensitiveLiteral(u.airconId)
        }
        let runtimeStore = SharedHVACRuntimeStore(stateDirectoryURL: stateDirURL)
        let loadedRuntime = (try? runtimeStore.load()) ?? SharedHVACRuntimeState()

        let pairedSet = Set(identity.pairedAirconIds.map { $0.lowercased() })
        let transportBuilder: @Sendable (ACUnitConfig) -> UnitHTTPTransportProtocol = explicitTransportFactory ?? { _ in
            UnitHTTPTransport(pinStore: identityStore, logger: self.logger)
        }

        func makeUnitClient(for unit: ACUnitConfig) -> any ACUnitSessionProtocol {
            let initiallyPaired = !unit.airconId.isEmpty && pairedSet.contains(unit.airconId.lowercased())
            let ownLock = loadedRuntime.ownLockUntil(for: unit, now: nowProvider())
            let connector = ACConnectorRegistry.shared.connector(for: unit.connectorID)
            return connector.makeSession(
                config: unit,
                operatorId: identity.operatorId,
                deviceId: identity.deviceId,
                initiallyPaired: initiallyPaired,
                initialOwnLockUntil: ownLock,
                transport: transportBuilder(unit),
                pinStore: identityStore,
                knownPairedAirconIDsProvider: { identityStore.pairedAirconIds() },
                minInterval: minRequestInterval,
                nowProvider: nowProvider,
                onOwnLockUpdated: { expires, airconId, host, port in
                    let key = SharedHVACRuntimeState.leaseKey(airconId: airconId, host: host, port: port)
                    _ = try? runtimeStore.update(now: self.nowProvider()) { st in
                        st.ownLockUntilByKey[key] = expires
                    }
                },
                logger: logger
            )
        }

        switch cmd.action {
        case .status:
            let targets: [ACUnitConfig]
            if let t = cmd.targetUnit {
                targets = [t]
            } else {
                targets = config.units
            }
            let polled = await pollUnits(targets, makeClient: makeUnitClient)
            recordPolledTelemetry(polled, units: targets, runtimeStore: runtimeStore)
            let statuses = buildConservativeStatuses(
                units: targets,
                polled: polled,
                pairedSet: pairedSet,
                now: nowProvider()
            )
            let outdoor = ConservativeClimateProjection.outdoorSensors(
                from: polledEntriesForOutdoor(units: targets, polled: polled)
            )
            let resp = ControlIPCResponse(
                exitCode: 0,
                unitStatuses: statuses,
                outdoorSensors: outdoor
            )
            let fmt = CLIOutputFormatter.formatResponse(resp, command: .status, jsonOutput: cmd.jsonOutput)
            return CLIRunOutcome(exitCode: 0, stdout: fmt.stdout, stderr: fmt.stderr)

        case .allOff:
            var polled = await pollUnits(config.units, makeClient: makeUnitClient)
            recordPolledTelemetry(polled, units: config.units, runtimeStore: runtimeStore)

            var pendingShutoffs: [(index: Int, unit: ACUnitConfig, client: any ACUnitSessionProtocol, oldState: ACState)] = []
            var resultsByIndex = [Int: ConservativeAllOffUnitResult]()

            for (idx, unit) in config.units.enumerated() {
                let p = polled[unit.id]
                guard let snap = p?.snapshot, p?.isReachable == true else {
                    // Best-effort `all-off`:
                    // Fail closed (`failed: true` -> exit 1) ONLY if paired and last known ON (live or persisted);
                    // keep `exit 0` when unpaired or never known ON (`Suite 23` parity).
                    let isPairedByIdentity = !unit.airconId.isEmpty && pairedSet.contains(unit.airconId.lowercased())
                    let isPaired = p?.snapshot?.isPaired ?? isPairedByIdentity
                    let wasKnownOn = (p?.snapshot?.state.power == true) || (loadedRuntime.lastKnownPower(for: unit) == true)
                    let shouldFailClosed = isPaired && wasKnownOn
                    resultsByIndex[idx] = ConservativeAllOffUnitResult(
                        unitID: unit.id,
                        name: unit.name,
                        status: "offline",
                        changed: false,
                        skippedReadOnly: false,
                        failed: shouldFailClosed,
                        errorMessage: shouldFailClosed ? "unreachable while last known ON; cannot confirm shutoff" : nil
                    )
                    continue
                }
                guard snap.isPaired else {
                    resultsByIndex[idx] = ConservativeAllOffUnitResult(
                        unitID: unit.id,
                        name: unit.name,
                        status: "skipped (read-only)",
                        changed: false,
                        skippedReadOnly: true,
                        failed: false
                    )
                    continue
                }
                if !snap.state.power && !snap.state.selfClean {
                    resultsByIndex[idx] = ConservativeAllOffUnitResult(
                        unitID: unit.id,
                        name: unit.name,
                        status: "already off",
                        changed: false,
                        skippedReadOnly: false,
                        failed: false
                    )
                    continue
                }
                pendingShutoffs.append((idx, unit, p!.client, snap.state))
            }

            if !pendingShutoffs.isEmpty {
                let writeOutcomes: [(index: Int, unit: ACUnitConfig, client: any ACUnitSessionProtocol, oldState: ACState, confirmed: UnitSnapshot?, error: Error?)] = await withTaskGroup(
                    of: (Int, ACUnitConfig, any ACUnitSessionProtocol, ACState, UnitSnapshot?, Error?).self
                ) { group in
                    for item in pendingShutoffs {
                        group.addTask {
                            do {
                                let confirmed = try await item.client.applyChange { s in
                                    let wasSelfCleanDrying = !s.power && s.selfClean
                                    s.power = false
                                    if wasSelfCleanDrying {
                                        s.selfClean = false
                                    }
                                }
                                return (item.index, item.unit, item.client, item.oldState, confirmed, nil)
                            } catch {
                                return (item.index, item.unit, item.client, item.oldState, nil, error)
                            }
                        }
                    }
                    var collected: [(Int, ACUnitConfig, any ACUnitSessionProtocol, ACState, UnitSnapshot?, Error?)] = []
                    for await outcome in group {
                        collected.append(outcome)
                    }
                    return collected
                }

                for outcome in writeOutcomes.sorted(by: { $0.index < $1.index }) {
                    if let confirmed = outcome.confirmed {
                        polled[outcome.unit.id] = PolledUnit(client: outcome.client, snapshot: confirmed, isReachable: true)
                        recordConfirmedWrite(
                            oldState: outcome.oldState,
                            newState: confirmed.state,
                            unit: outcome.unit,
                            allUnits: config.units,
                            polled: polled,
                            runtimeStore: runtimeStore
                        )
                        resultsByIndex[outcome.index] = ConservativeAllOffUnitResult(
                            unitID: outcome.unit.id,
                            name: outcome.unit.name,
                            status: "off",
                            changed: true,
                            skippedReadOnly: false,
                            failed: false
                        )
                    } else if let error = outcome.error {
                        if case UnitClientError.unitNotPaired = error, !outcome.unit.airconId.isEmpty {
                            identityStore.removePairedAirconId(outcome.unit.airconId)
                        }
                        resultsByIndex[outcome.index] = ConservativeAllOffUnitResult(
                            unitID: outcome.unit.id,
                            name: outcome.unit.name,
                            status: "failed",
                            changed: false,
                            skippedReadOnly: false,
                            failed: true,
                            errorMessage: Self.englishErrorMessage(error)
                        )
                    }
                }
            }

            let results = config.units.indices.compactMap { resultsByIndex[$0] }
            let anyFailed = results.contains { $0.failed }
            let exitCode: Int32 = anyFailed ? 1 : 0
            let resp = ControlIPCResponse(
                exitCode: exitCode,
                allOffResults: results,
                errorMessage: anyFailed ? "One or more units failed to turn off." : nil
            )
            let fmt = CLIOutputFormatter.formatResponse(resp, command: .allOff, jsonOutput: cmd.jsonOutput)
            return CLIRunOutcome(exitCode: exitCode, stdout: fmt.stdout, stderr: fmt.stderr)

        case .on, .off, .heat, .cool, .temp:
            guard let target = cmd.targetUnit, let intent = cmd.action.intent else {
                return formatFailure(exitCode: 64, errorMessage: "Missing target unit.", command: cmd.action.ipcCommand, jsonOutput: cmd.jsonOutput)
            }

            // Group-scoped polling ONLY (``, specification):
            // Unreachable units in OTHER groups NEVER block target writes!
            let unitsToPoll: [ACUnitConfig]
            if case .turnOff = intent {
                unitsToPoll = [target]
            } else if target.isStandaloneGroup {
                unitsToPoll = [target]
            } else {
                unitsToPoll = config.units.filter {
                    !$0.isStandaloneGroup && $0.normalizedOutdoorGroupID == target.normalizedOutdoorGroupID
                }
            }

            var polled = await pollUnits(unitsToPoll, makeClient: makeUnitClient)
            recordPolledTelemetry(polled, units: unitsToPoll, runtimeStore: runtimeStore)
            guard var targetPoll = polled[target.id], let initialSnap = targetPoll.snapshot, targetPoll.isReachable else {
                return formatFailure(exitCode: 1, errorMessage: "Unit '\(target.name)' is unreachable.", command: cmd.action.ipcCommand, jsonOutput: cmd.jsonOutput)
            }

            let initialSiblings = makeSiblingSnapshots(for: target, allUnits: unitsToPoll, polled: polled)
            let firstPlanRes = ConservativeClimatePlanner.planWrite(
                intent: intent,
                unit: target,
                isPaired: initialSnap.isPaired,
                isReachable: true,
                currentState: initialSnap.state,
                confirmedState: initialSnap.state,
                siblings: initialSiblings,
                now: nowProvider(),
                language: .en
            )
            var activePlan: ConservativeWritePlan
            switch firstPlanRes {
            case .success(let p):
                activePlan = p
            case .failure(let err):
                return formatFailure(exitCode: err.cliExitCode, errorMessage: err.cliMessage, command: cmd.action.ipcCommand, jsonOutput: cmd.jsonOutput)
            }

            // Two-phase hardware safety (``): never send an in-place ON(.heat)->ON(.cool) frame;
            // execute Phase-1 OFF + condenser reversal dwell + live post-dwell re-poll before Phase-2 ON.
            var currentSnap = initialSnap
            let isInPlaceCrossCycleReversal = !activePlan.isEmergencyOff
                && activePlan.power
                && initialSnap.state.power
                && initialSnap.state.mode.cycleGroup != activePlan.targetCycleGroup
            if isInPlaceCrossCycleReversal {
                do {
                    let offSnap = try await targetPoll.client.applyChange { s in
                        let wasSelfCleanDrying = !s.power && s.selfClean
                        s.power = false
                        if wasSelfCleanDrying {
                            s.selfClean = false
                        }
                    }
                    polled[target.id] = PolledUnit(client: targetPoll.client, snapshot: offSnap, isReachable: true)
                    recordConfirmedWrite(
                        oldState: currentSnap.state,
                        newState: offSnap.state,
                        unit: target,
                        allUnits: config.units,
                        polled: polled,
                        runtimeStore: runtimeStore
                    )
                    currentSnap = offSnap
                } catch {
                    let exitCode: Int32
                    if case UnitClientError.unitNotPaired = error {
                        exitCode = 2
                        if !target.airconId.isEmpty {
                            identityStore.removePairedAirconId(target.airconId)
                        }
                    } else { exitCode = 1 }
                    return formatFailure(exitCode: exitCode, errorMessage: Self.englishErrorMessage(error), command: cmd.action.ipcCommand, jsonOutput: cmd.jsonOutput)
                }
            }

            // Enforce 4.0 s post-release condenser reversal dwell using SharedHVACRuntimeState.remainingReversalDwell (``, ``, ``, ``, ``)!
            let gKey = SharedHVACRuntimeState.canonicalRuntimeGroupKey(for: target)
            if !activePlan.isEmergencyOff,
               !currentSnap.state.power,
               activePlan.power {
                let runtimeNow = (try? runtimeStore.load()) ?? loadedRuntime
                let dwellSecs = Double(condenserReversalDwell.components.seconds)
                    + Double(condenserReversalDwell.components.attoseconds) / 1e18
                var remaining = runtimeNow.remainingReversalDwell(
                    forGroup: gKey,
                    targetCycle: activePlan.targetCycleGroup,
                    dwellDuration: dwellSecs,
                    now: nowProvider()
                )
                if isInPlaceCrossCycleReversal && remaining < condenserReversalDwell {
                    remaining = condenserReversalDwell
                }

                if remaining > .zero {
                    try? await Task.sleep(for: remaining, tolerance: .zero)
                    guard !Task.isCancelled else {
                        return formatFailure(exitCode: 1, errorMessage: "Cancelled during condenser reversal dwell.", command: cmd.action.ipcCommand, jsonOutput: cmd.jsonOutput)
                    }
                    // Post-dwell live getAirconStat re-poll & re-verification (``, ``, ``).
                    polled = await pollUnits(unitsToPoll, makeClient: makeUnitClient, reusingClients: polled)
                    recordPolledTelemetry(polled, units: unitsToPoll, runtimeStore: runtimeStore)
                    guard let refreshedTarget = polled[target.id], let freshSnap = refreshedTarget.snapshot, refreshedTarget.isReachable else {
                        return formatFailure(exitCode: 1, errorMessage: "Unit '\(target.name)' became unreachable after dwell.", command: cmd.action.ipcCommand, jsonOutput: cmd.jsonOutput)
                    }
                    targetPoll = refreshedTarget
                    currentSnap = freshSnap
                    let freshSiblings = makeSiblingSnapshots(for: target, allUnits: unitsToPoll, polled: polled)
                    let refreshedPlanRes = ConservativeClimatePlanner.planWrite(
                        intent: intent,
                        unit: target,
                        isPaired: freshSnap.isPaired,
                        isReachable: true,
                        currentState: freshSnap.state,
                        confirmedState: freshSnap.state,
                        siblings: freshSiblings,
                        now: nowProvider(),
                        language: .en
                    )
                    switch refreshedPlanRes {
                    case .success(let refreshedPlan):
                        activePlan = refreshedPlan
                    case .failure(let postErr):
                        return formatFailure(exitCode: postErr.cliExitCode, errorMessage: postErr.cliMessage, command: cmd.action.ipcCommand, jsonOutput: cmd.jsonOutput)
                    }
                }
            }

            do {
                let confirmed = try await targetPoll.client.applyChange(activePlan.mutate)
                polled[target.id] = PolledUnit(client: targetPoll.client, snapshot: confirmed, isReachable: true)
                recordConfirmedWrite(
                    oldState: currentSnap.state,
                    newState: confirmed.state,
                    unit: target,
                    allUnits: config.units,
                    polled: polled,
                    runtimeStore: runtimeStore
                )
                let updatedStatus = ConservativeClimateProjection.unitStatus(
                    config: target,
                    isPaired: confirmed.isPaired,
                    isReachable: true,
                    state: confirmed.state,
                    activeHardwareFaultCode: confirmed.state.activeHardwareFaultCode,
                    externalLockSeconds: 0
                )
                let resp = ControlIPCResponse(exitCode: 0, updatedUnit: updatedStatus)
                let fmt = CLIOutputFormatter.formatResponse(resp, command: cmd.action.ipcCommand, jsonOutput: cmd.jsonOutput)
                return CLIRunOutcome(exitCode: 0, stdout: fmt.stdout, stderr: fmt.stderr)
            } catch {
                let exitCode: Int32
                if case UnitClientError.unitNotPaired = error {
                    exitCode = 2
                    if !target.airconId.isEmpty {
                        identityStore.removePairedAirconId(target.airconId)
                    }
                } else { exitCode = 1 }
                return formatFailure(exitCode: exitCode, errorMessage: Self.englishErrorMessage(error), command: cmd.action.ipcCommand, jsonOutput: cmd.jsonOutput)
            }
        }
    }

    private struct PolledUnit {
        let client: any ACUnitSessionProtocol
        let snapshot: UnitSnapshot?
        let isReachable: Bool
    }

    private func pollUnits(
        _ units: [ACUnitConfig],
        makeClient: (ACUnitConfig) -> any ACUnitSessionProtocol,
        reusingClients: [UUID: PolledUnit] = [:]
    ) async -> [UUID: PolledUnit] {
        var result: [UUID: PolledUnit] = [:]
        await withTaskGroup(of: (UUID, PolledUnit).self) { group in
            for unit in units {
                let client = reusingClients[unit.id]?.client ?? makeClient(unit)
                group.addTask {
                    do {
                        let snap = try await client.fetchStatus()
                        return (unit.id, PolledUnit(client: client, snapshot: snap, isReachable: true))
                    } catch {
                        let cached = await client.cachedSnapshot()
                        return (unit.id, PolledUnit(client: client, snapshot: cached, isReachable: false))
                    }
                }
            }
            for await (id, polled) in group {
                result[id] = polled
            }
        }
        return result
    }

    private func makeSiblingSnapshots(
        for target: ACUnitConfig,
        allUnits: [ACUnitConfig],
        polled: [UUID: PolledUnit]
    ) -> [ConservativeSiblingSnapshot] {
        allUnits
            .filter { $0.id != target.id && !$0.isStandaloneGroup && $0.normalizedOutdoorGroupID == target.normalizedOutdoorGroupID }
            .map { sib in
                let p = polled[sib.id]
                return ConservativeSiblingSnapshot(
                    unit: sib,
                    isReachable: p?.isReachable == true,
                    state: p?.snapshot?.state,
                    displayedState: p?.snapshot?.state,
                    lastUpdated: p?.snapshot?.fetchedAt,
                    hasInFlightOff: false
                )
            }
    }

    private func recordPolledTelemetry(
        _ polled: [UUID: PolledUnit],
        units: [ACUnitConfig],
        runtimeStore: SharedHVACRuntimeStore
    ) {
        let now = nowProvider()
        _ = try? runtimeStore.update(now: now) { st in
            let grouped = Dictionary(grouping: units) { SharedHVACRuntimeState.canonicalRuntimeGroupKey(for: $0) }
            for (gKey, members) in grouped {
                let reachable = members.compactMap { unit -> (ACUnitConfig, UnitSnapshot)? in
                    guard let p = polled[unit.id], p.isReachable, let snap = p.snapshot else { return nil }
                    return (unit, snap)
                }
                guard !reachable.isEmpty else { continue }
                let wasAnyRunning = members.contains { st.lastKnownCompressorRunning(for: $0) == true }
                let isAnyRunning = reachable.contains { $0.1.state.compressorRunning }
                if isAnyRunning {
                    st.lastCompressorStopAtByGroup.removeValue(forKey: gKey)
                } else if wasAnyRunning {
                    st.lastCompressorStopAtByGroup[gKey] = now
                }
                for (unit, snap) in reachable {
                    st.recordConfirmedState(snap.state, for: unit, airconIdOverride: snap.airconId)
                }
            }
        }
    }

    private func recordConfirmedWrite(
        oldState: ACState,
        newState: ACState,
        unit: ACUnitConfig,
        allUnits: [ACUnitConfig],
        polled: [UUID: PolledUnit],
        runtimeStore: SharedHVACRuntimeStore
    ) {
        let gKey = SharedHVACRuntimeState.canonicalRuntimeGroupKey(for: unit)
        let now = nowProvider()

        _ = try? runtimeStore.update(now: now) { st in
            st.recordConfirmedState(newState, for: unit, airconIdOverride: polled[unit.id]?.snapshot?.airconId)

            if newState.compressorRunning {
                st.lastCompressorStopAtByGroup.removeValue(forKey: gKey)
            } else if oldState.compressorRunning {
                let anyOtherCompRunning = allUnits.contains { other in
                    guard other.id != unit.id,
                          SharedHVACRuntimeState.canonicalRuntimeGroupKey(for: other) == gKey else {
                        return false
                    }
                    if let p = polled[other.id], p.isReachable, let snap = p.snapshot {
                        return snap.state.compressorRunning
                    }
                    // Unpolled or unreachable sibling (``): consult persisted runtime state instead of assuming off.
                    return st.lastKnownCompressorRunning(for: other) != false
                }
                if !anyOtherCompRunning {
                    st.lastCompressorStopAtByGroup[gKey] = now
                }
            }

            if !oldState.power && newState.power {
                st.lastCycleReleaseByGroup.removeValue(forKey: gKey)
            } else if oldState.power && !newState.power {
                let anyOtherOn: Bool
                if unit.isStandaloneGroup {
                    anyOtherOn = false
                } else {
                    anyOtherOn = allUnits.contains { other in
                        guard other.id != unit.id,
                              !other.isStandaloneGroup,
                              other.normalizedOutdoorGroupID == unit.normalizedOutdoorGroupID else {
                            return false
                        }
                        if let p = polled[other.id], p.isReachable, let snap = p.snapshot {
                            return snap.state.power
                        }
                        // Unpolled or unreachable sibling (``): only count as off when persisted power == false.
                        return st.lastKnownPower(for: other) != false
                    }
                }
                if !anyOtherOn {
                    st.lastCycleReleaseByGroup[gKey] = CycleReleaseRecord(
                        cycleGroup: oldState.mode.cycleGroup,
                        releasedAt: now
                    )
                }
            }
        }
    }

    private func buildConservativeStatuses(
        units: [ACUnitConfig],
        polled: [UUID: PolledUnit],
        pairedSet: Set<String>,
        now: Date
    ) -> [ConservativeUnitStatus] {
        units.map { unit in
            let p = polled[unit.id]
            let isPaired = p?.snapshot?.isPaired ?? (!unit.airconId.isEmpty && pairedSet.contains(unit.airconId.lowercased()))
            let lockSecs = p?.snapshot?.lockedForSeconds ?? 0
            return ConservativeClimateProjection.unitStatus(
                config: unit,
                isPaired: isPaired,
                isReachable: p?.isReachable == true,
                state: p?.snapshot?.state,
                activeHardwareFaultCode: p?.snapshot?.state.activeHardwareFaultCode,
                externalLockSeconds: lockSecs
            )
        }
    }

    private func polledEntriesForOutdoor(
        units: [ACUnitConfig],
        polled: [UUID: PolledUnit]
    ) -> [(config: ACUnitConfig, isReachable: Bool, state: ACState?, lastUpdated: Date?)] {
        units.map { u in
            let p = polled[u.id]
            return (config: u, isReachable: p?.isReachable == true, state: p?.snapshot?.state, lastUpdated: p?.snapshot?.fetchedAt)
        }
    }

    private func formatFailure(
        exitCode: Int32,
        errorMessage: String,
        command: ControlIPCCommand,
        jsonOutput: Bool
    ) -> CLIRunOutcome {
        let resp = ControlIPCResponse(exitCode: exitCode, errorMessage: errorMessage)
        let fmt = CLIOutputFormatter.formatResponse(resp, command: command, jsonOutput: jsonOutput)
        return CLIRunOutcome(exitCode: exitCode, stdout: fmt.stdout, stderr: fmt.stderr)
    }
}
