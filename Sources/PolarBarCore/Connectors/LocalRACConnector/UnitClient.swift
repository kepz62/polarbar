// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// UnitClient.swift — Per-Unit Serialized WF-RAC Protocol Actor
//
// Each configured AC unit owns one dedicated UnitClient actor enforcing:
//   - Strict operation serialization (never concurrent calls to one IP).
//   - >= 1100 ms spacing between the completion of one HTTP request and the
//     start of the next request to that same unit.
//   - Firmware 025 quirks:
//     * `getAirconStat` returns result: 1 when locally paired (`remote: 0`)
//       because `remoteList` only reveals Cloud (`remote: 1`) accounts.
//     * JSONEncoder uses `.withoutEscapingSlashes` so Base64 `/` stays intact.
//     * `ownLockUntil` is updated ONLY after `setAirconStat` returns result: 0,
//       never poisoned by external lock rejections (result: 2).
//     * `applyMutations` reuses snapshots < 8.0 s old (1-call fast path) and
//       applies each UI step via `ACState.applyingUserMutation`.
//
// Clean-Room Interoperability References (see ACKNOWLEDGMENTS.md):
//   - Port-51443 JSON command envelopes, V1/V2 pairing semantics, and `CNS`
//     serial pacing grounded in `Mitsubishi-WF-RAC-Integration` (`jeatheak`,
//     `blues-sechseck`), `MHI-AC-Ctrl` (`absalom-muc`), and SRK-T / RKW manuals.
// ============================================================================

import Foundation

/// Errors thrown by `UnitClient` during pairing, polling, or state writes.
public enum UnitClientError: Error, LocalizedError, Equatable {
    case noAccountSlotAvailable(occupied: Int)
    case lockedByAnotherRemote(seconds: Int)
    case externalOverrideDetected
    case commandFailed(command: String, result: Int)
    case unitNotPaired
    case missingAirconStat
    case missingAirconId
    case airconIdMismatch(expected: String, actual: String)
    case hardwareFaultBlocked(code: String)

    public var errorDescription: String? {
        switch self {
        case .noAccountSlotAvailable(let occupied):
            return L10n.errorNoSlotAvailable(occupied: occupied)
        case .lockedByAnotherRemote(let seconds):
            return L10n.errorLockedOtherRemote(seconds: seconds)
        case .externalOverrideDetected:
            return L10n.string("error.external_override")
        case .commandFailed(let command, let result):
            return L10n.errorCommandFailed(command: command, result: result)
        case .unitNotPaired:
            return L10n.errorUnitNotPaired
        case .missingAirconStat:
            return L10n.string("error.missing_aircon_stat")
        case .missingAirconId:
            return L10n.string("error.missing_aircon_id")
        case .airconIdMismatch(let expected, let actual):
            return L10n.format("error.aircon_id_mismatch", expected, actual)
        case .hardwareFaultBlocked(let code):
            return L10n.format("safety.hardware_fault_blocked", code)
        }
    }

    /// Invariant English CLI error message ignoring process-global `L10n.currentLanguage` (``).
    public var cliMessage: String {
        switch self {
        case .noAccountSlotAvailable(let occupied):
            return L10n.format("error.no_slot_available", language: .en, occupied)
        case .lockedByAnotherRemote(let seconds):
            return L10n.format("error.locked_other_remote", language: .en, seconds)
        case .externalOverrideDetected:
            return L10n.string("error.external_override", language: .en)
        case .commandFailed(let command, let result):
            return L10n.format("error.command_failed", language: .en, command, result)
        case .unitNotPaired:
            return L10n.string("error.unit_not_paired", language: .en)
        case .missingAirconStat:
            return L10n.string("error.missing_aircon_stat", language: .en)
        case .missingAirconId:
            return L10n.string("error.missing_aircon_id", language: .en)
        case .airconIdMismatch(let expected, let actual):
            return L10n.format("error.aircon_id_mismatch", language: .en, expected, actual)
        case .hardwareFaultBlocked(let code):
            return L10n.format("safety.hardware_fault_blocked", language: .en, code)
        }
    }
}

/// Serialized actor managing all HTTP/JSON communication with one compatible split-AC module.
public actor UnitClient: ACUnitSessionProtocol {
    private var config: ACUnitConfig
    private let operatorId: String
    private let deviceId: String
    private let transport: UnitHTTPTransportProtocol
    private let pinStore: TLSPinStore?
    private let knownPairedAirconIDsProvider: (@Sendable () -> Set<String>)?
    private let minInterval: Duration
    private let nowProvider: @Sendable () -> Date
    private let onOwnLockUpdated: (@Sendable (Int, String, String, Int) -> Void)?
    private let logger: DiagnosticLogger

    private var operationBusy = false
    private var operationWaiters: [(id: UUID, continuation: CheckedContinuation<Void, Error>)] = []
    private var lastRequestEnd: ContinuousClock.Instant?

    private var isPairedLocally: Bool
    private var ownLockUntil: Int?
    private var lastSnapshot: UnitSnapshot?
    private var verifiedUnpinnedIdentityInSession = false
    private var suppressedAutoRestoreInSession = false
    private var usesAccountManagementV2 = false
    private var protocolFormatOverride: Bool?
    private var lastSeenFirmwareSignature: String?
    private var needsForcedV2AccountRegistration = false

    /// Evaluates whether a Wi-Fi module uses Account Management V2 (introduced in late-2026
    /// firmware branches `WF-RAC-HTTPS 033/222`, `WF-RAC 010/142`, and `WCBN4612L 054/999`),
    /// where write commands (`updateAccountInfo`, `deleteAccountInfo`, `setAirconStat`) require
    /// `"apiVer": "2.0"` and the unit's own `airconId` MAC as `operatorId`/`accountId`
    /// (plus top-level `"opemode": 0` on `setAirconStat`), while read commands stay on `"1.0"`.
    public static func requiresAccountManagementV2(
        firmType: String?,
        wirelessFirmVer: String?,
        mcuFirmVer: String?,
        modelNrRaw: UInt8,
        airconId: String = "",
        remoteList: [String] = []
    ) -> Bool {
        let trimmedAirconId = airconId.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedAirconId.isEmpty,
           remoteList.contains(where: {
               $0.trimmingCharacters(in: .whitespacesAndNewlines)
                   .caseInsensitiveCompare(trimmedAirconId) == .orderedSame
           }) {
            return true
        }
        let wirelessVer = wirelessFirmVer
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .flatMap(Int.init)
        let mcuVer = mcuFirmVer
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .flatMap(Int.init)
        let normalizedFirmType = firmType?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()

        if ((modelNrRaw & 0x7F) == 3 || normalizedFirmType == "WCBN4612L"),
           (wirelessVer ?? 0) >= 40 {
            return true
        }
        if let mcuVer {
            return (140...199).contains(mcuVer) || (220...299).contains(mcuVer)
        }
        return false
    }

    public init(
        config: ACUnitConfig,
        operatorId: String,
        deviceId: String,
        initiallyPaired: Bool = false,
        initialOwnLockUntil: Int? = nil,
        transport: UnitHTTPTransportProtocol = UnitHTTPTransport(),
        pinStore: TLSPinStore? = nil,
        knownPairedAirconIDsProvider: (@Sendable () -> Set<String>)? = nil,
        minInterval: Duration = .milliseconds(1100),
        nowProvider: @escaping @Sendable () -> Date = { Date() },
        onOwnLockUpdated: (@Sendable (Int, String, String, Int) -> Void)? = nil,
        logger: DiagnosticLogger = .shared
    ) {
        self.config = config
        self.operatorId = operatorId
        self.deviceId = deviceId
        self.isPairedLocally = initiallyPaired
        self.ownLockUntil = initialOwnLockUntil
        self.transport = transport
        self.pinStore = pinStore
        self.knownPairedAirconIDsProvider = knownPairedAirconIDsProvider
        self.minInterval = minInterval
        self.nowProvider = nowProvider
        self.onOwnLockUpdated = onOwnLockUpdated
        self.logger = logger
        if !config.airconId.isEmpty {
            logger.registerSensitiveLiteral(config.airconId)
            if pinStore?.isSharedSlotUnit(config.airconId) == true {
                self.usesAccountManagementV2 = true
            }
        }
    }

    public func currentConfig() -> ACUnitConfig {
        config
    }

    public func cachedSnapshot() -> UnitSnapshot? {
        lastSnapshot
    }

    public func updateConfig(_ newConfig: ACUnitConfig) async {
        // Serialize config updates behind the unit operation lock (`allowCancellation: false`) so
        // host/scheme/airconId updates apply atomically even if an outer UI task cancels (`§7.1 #4`).
        _ = try? await withOperationLock(label: "updateConfig", allowCancellation: false) {
            if self.config.host.caseInsensitiveCompare(newConfig.host) != .orderedSame
                || self.config.port != newConfig.port
                || self.config.scheme.caseInsensitiveCompare(newConfig.scheme) != .orderedSame
                || self.config.airconId.caseInsensitiveCompare(newConfig.airconId) != .orderedSame {
                self.verifiedUnpinnedIdentityInSession = false
                self.suppressedAutoRestoreInSession = false
                self.usesAccountManagementV2 = !newConfig.airconId.isEmpty && (self.pinStore?.isSharedSlotUnit(newConfig.airconId) == true)
                self.protocolFormatOverride = nil
                self.lastSeenFirmwareSignature = nil
                self.needsForcedV2AccountRegistration = false
            }
            if !newConfig.airconId.isEmpty {
                self.logger.registerSensitiveLiteral(newConfig.airconId)
            }
            self.config = newConfig
        }
    }

    public func getDeviceInfo() async throws -> DeviceInfoContents {
        try await withOperationLock(label: "getDeviceInfo") {
            try await self.performGetDeviceInfo()
        }
    }

    public func getAirconStat() async throws -> UnitSnapshot {
        try await withOperationLock(label: "getAirconStat") {
            try await self.performGetAirconStat()
        }
    }

    @discardableResult
    public func updateAccountInfo(timezone: String? = nil) async throws -> UnitSnapshot {
        try await withOperationLock(label: "updateAccountInfo") {
            try await self.performUpdateAccountInfo(timezone: timezone)
        }
    }

    public func deleteAccountInfo() async throws {
        try await withOperationLock(label: "deleteAccountInfo") {
            try await self.performDeleteAccountInfo()
        }
    }

    // MARK: - ACUnitSessionProtocol Conformance

    public func fetchStatus() async throws -> UnitSnapshot {
        try await getAirconStat()
    }

    @discardableResult
    public func pair(timezone: String? = nil) async throws -> UnitSnapshot {
        try await updateAccountInfo(timezone: timezone)
    }

    public func unpair() async throws {
        try await deleteAccountInfo()
    }

    internal func setAirconStat(_ state: ACState) async throws -> ACState {
        try await withOperationLock(label: "setAirconStat") {
            try await self.performSetAirconStat(state).state
        }
    }

    /// Convenience single-mutation wrapper around `applyMutations(_:)`.
    public func applyChange(_ mutate: @escaping @Sendable (inout ACState) -> Void) async throws -> UnitSnapshot {
        try await applyMutations([mutate])
    }

    /// Executes an ordered batch of UI mutations as one read-modify-write cycle.
    ///
    /// - Note: Pairing is strictly explicit; throws `UnitClientError.unitNotPaired`
    ///   without calling `updateAccountInfo` if the unit is not yet paired.
    public func applyMutations(_ mutations: [@Sendable (inout ACState) -> Void]) async throws -> UnitSnapshot {
        try await withOperationLock(label: "applyChange") {
            let now = self.nowProvider()
            let needsRefresh: Bool
            if let snap = self.lastSnapshot {
                let age = now.timeIntervalSince(snap.fetchedAt)
                // Tighten unlocked reuse window to 4.0 s (``) and reject negative clock skew (``).
                needsRefresh = !(0.0..<4.0).contains(age) || snap.lockedForSeconds > 0
            } else {
                needsRefresh = true
            }

            let baseSnapshot: UnitSnapshot
            if needsRefresh {
                baseSnapshot = try await self.performGetAirconStat()
            } else if let snap = self.lastSnapshot {
                baseSnapshot = snap
            } else {
                baseSnapshot = try await self.performGetAirconStat()
            }

            guard baseSnapshot.isPaired else {
                self.logger.warning(
                    category: "pairing",
                    unitHost: self.config.host,
                    message: "Blocked applyChange: unit is not paired with this Mac"
                )
                throw UnitClientError.unitNotPaired
            }

            var updatedState = baseSnapshot.state
            for mutation in mutations {
                updatedState.applyingUserMutation(mutation)
            }

            // Defense-in-depth in-actor E* hardware fault guard (``): block power-ON writes
            // while still permitting emergency power-OFF (`!updatedState.power`).
            if updatedState.power, let faultCode = baseSnapshot.state.activeHardwareFaultCode {
                throw UnitClientError.hardwareFaultBlocked(code: faultCode)
            }

            let isExplicitPowerOff: Bool = {
                guard !updatedState.power else { return false }
                var probe = ACState(power: true)
                for mutation in mutations {
                    mutation(&probe)
                }
                return !probe.power
            }()

            do {
                let (confirmedState, updatedBy) = try await self.performSetAirconStat(updatedState, baseState: baseSnapshot.state)
                let built = self.buildSnapshotFromState(confirmedState, base: baseSnapshot, updatedBy: updatedBy)
                self.lastSnapshot = built
                return built
            } catch let echoErr where Self.isTruncatedWriteEchoError(echoErr) {
                return try await self.recoverOrRetryAfterTruncatedWriteEcho(
                    triggerError: echoErr,
                    baseSnapshot: baseSnapshot,
                    updatedState: updatedState,
                    isExplicitPowerOff: isExplicitPowerOff,
                    mutations: mutations
                )
            } catch UnitClientError.commandFailed(_, let result) where result != 0 {
                // Eliminate result == 1 multi-controller pairing deadlock and preserve explicit-only pairing (``).
                // On Account Management V1, result == 1 unambiguously signals an unpaired operatorId;
                // on Account Management V2, write-lock contention across deviceIds can also return result == 1.
                if result == 1 && !self.usesAccountManagementV2 {
                    self.markUnpairedInSession(forceV2Registration: false)
                    self.logger.warning(
                        category: "pairing",
                        unitHost: self.config.host,
                        message: "setAirconStat returned result=1 (slot not active); marking unpaired and throwing unitNotPaired"
                    )
                    throw UnitClientError.unitNotPaired
                }

                let latest = try await self.performGetAirconStat()
                if result == 1 && self.usesAccountManagementV2 && latest.numOfAccount == 0 {
                    self.markUnpairedInSession(forceV2Registration: true)
                    throw UnitClientError.unitNotPaired
                }

                // Emergency-OFF resilience (``): never let concurrent comfort-setting drift
                // inside the < 4.0 s cached-snapshot window or boot-sentinel `updatedBy == "aircon"`
                // (`expires == 1577836800`) abort an explicit power-OFF command before trying `retryEmergencyOff`.
                if isExplicitPowerOff {
                    if !latest.state.power {
                        self.lastSnapshot = latest
                        return latest
                    }
                    if latest.lockedForSeconds == 0 {
                        return try await self.retryEmergencyOff(onto: latest, firstResult: result, mutations: mutations)
                    }
                    if latest.lockedForSeconds <= 10 {
                        self.logger.info(
                            category: "client",
                            unitHost: self.config.host,
                            message: "Waiting \(latest.lockedForSeconds + 1)s for short write lock before Emergency OFF retry"
                        )
                        try await Task.sleep(for: .seconds(latest.lockedForSeconds + 1))
                        let postSleep = try await self.performGetAirconStat()
                        if !postSleep.state.power {
                            self.lastSnapshot = postSleep
                            return postSleep
                        }
                        guard postSleep.lockedForSeconds == 0 else {
                            self.lastSnapshot = postSleep
                            throw UnitClientError.lockedByAnotherRemote(seconds: max(1, postSleep.lockedForSeconds))
                        }
                        return try await self.retryEmergencyOff(onto: postSleep, firstResult: result, mutations: mutations)
                    }
                    throw UnitClientError.lockedByAnotherRemote(seconds: latest.lockedForSeconds)
                }

                // Firmware 033/222 frequently returns `result: 12` after the indoor MCU has ALREADY
                // applied `setAirconStat` over UART (`expires = reqTimestamp + 1`). If live `getAirconStat`
                // confirms our requested control settings are now active (and were not set by an IR press),
                // complete as a verified write instead of falsely reporting `externalOverrideDetected`.
                if self.isRetryableWriteRejection(result),
                   latest.state.hasSameControlSettings(as: updatedState),
                   latest.updatedBy?.lowercased() != "aircon" {
                    self.recordVerifiedSelfLease(from: latest)
                    self.lastSnapshot = latest
                    self.logger.info(
                        category: "client",
                        unitHost: self.config.host,
                        message: "Post-rejection getAirconStat confirmed indoor MCU applied setAirconStat despite result=\(result)"
                    )
                    return latest
                }

                // Human/IR safety invariant (``, `§11.1 #6`): compare only mutable control
                // settings so benign 0.3 °C thermistor or kWh drift does not trigger a false
                // external-override error. Unchanged IR locks surface `lockedByAnotherRemote`.
                let controlsChanged = !latest.state.hasSameControlSettings(as: baseSnapshot.state)
                if controlsChanged {
                    self.lastSnapshot = latest
                    self.logger.info(
                        category: "sync",
                        unitHost: self.config.host,
                        message: "Aborted retry because external/IR override changed control settings (by=\(Self.redactedUpdatedByLogToken(latest.updatedBy)))"
                    )
                    throw UnitClientError.externalOverrideDetected
                }

                if self.isRetryableWriteRejection(result) && latest.lockedForSeconds == 0 {
                    var reappliedState = latest.state
                    for mutation in mutations {
                        reappliedState.applyingUserMutation(mutation)
                    }
                    if reappliedState.power, let faultCode = latest.state.activeHardwareFaultCode {
                        throw UnitClientError.hardwareFaultBlocked(code: faultCode)
                    }
                    do {
                        let (confirmedState, updatedBy) = try await self.performSetAirconStat(reappliedState, baseState: latest.state)
                        let built = self.buildSnapshotFromState(confirmedState, base: latest, updatedBy: updatedBy)
                        self.lastSnapshot = built
                        return built
                    } catch UnitClientError.commandFailed(_, let retryResult) {
                        if retryResult == 1 && !self.usesAccountManagementV2 {
                            self.markUnpairedInSession(forceV2Registration: false)
                            throw UnitClientError.unitNotPaired
                        }
                        if self.isRetryableWriteRejection(retryResult) {
                            let retryLatest = try await self.performGetAirconStat()
                            self.lastSnapshot = retryLatest
                            if retryLatest.state.hasSameControlSettings(as: reappliedState),
                               retryLatest.updatedBy?.lowercased() != "aircon" {
                                self.recordVerifiedSelfLease(from: retryLatest)
                                return retryLatest
                            }
                            // V1 -> V2 OTA upgrade recovery: if V2 rejects twice with result 1 or 2 while
                            // `remoteList` does NOT contain `airconId` and no external write lease exists,
                            // the flash table only holds legacy V1 slots—re-expose Pair Now!
                            if self.usesAccountManagementV2,
                               !Self.hasSharedV2CloudSlot(retryLatest, airconId: self.config.airconId),
                               (result == 1 || result == 2),
                               (retryResult == 1 || retryResult == 2),
                               retryLatest.lockedForSeconds == 0,
                               retryLatest.expires == latest.expires {
                                self.markUnpairedInSession(forceV2Registration: true)
                                throw UnitClientError.unitNotPaired
                            }
                            if !retryLatest.state.hasSameControlSettings(as: latest.state) {
                                throw UnitClientError.externalOverrideDetected
                            }
                            throw UnitClientError.lockedByAnotherRemote(
                                seconds: max(1, retryLatest.lockedForSeconds > 0 ? retryLatest.lockedForSeconds : 60)
                            )
                        }
                        throw UnitClientError.commandFailed(command: "setAirconStat", result: retryResult)
                    }
                }

                if latest.lockedForSeconds > 0 {
                    if latest.updatedBy?.lowercased() == "aircon" {
                        self.lastSnapshot = latest
                        self.logger.info(
                            category: "sync",
                            unitHost: self.config.host,
                            message: "Aborted retry because IR remote holds active write lease (\(latest.lockedForSeconds)s)"
                        )
                        throw UnitClientError.lockedByAnotherRemote(seconds: latest.lockedForSeconds)
                    }
                    if latest.lockedForSeconds <= 10 {
                        self.logger.info(
                            category: "client",
                            unitHost: self.config.host,
                            message: "Waiting \(latest.lockedForSeconds + 1)s for unchanged short write lock to expire before retry"
                        )
                        try await Task.sleep(for: .seconds(latest.lockedForSeconds + 1))
                        // Post-sleep re-verification (``): an IR press or external write during the
                        // lock sleep must abort immediately rather than being silently overwritten.
                        let postSleep = try await self.performGetAirconStat()
                        guard postSleep.state.hasSameControlSettings(as: latest.state) else {
                            self.lastSnapshot = postSleep
                            self.logger.info(
                                category: "sync",
                                unitHost: self.config.host,
                                message: "Aborted post-lock retry because external/IR override modified control settings (by=\(Self.redactedUpdatedByLogToken(postSleep.updatedBy)))"
                            )
                            throw UnitClientError.externalOverrideDetected
                        }
                        guard postSleep.lockedForSeconds == 0 else {
                            self.lastSnapshot = postSleep
                            throw UnitClientError.lockedByAnotherRemote(seconds: max(1, postSleep.lockedForSeconds))
                        }
                        var reappliedState = postSleep.state
                        for mutation in mutations {
                            reappliedState.applyingUserMutation(mutation)
                        }
                        if reappliedState.power, let faultCode = postSleep.state.activeHardwareFaultCode {
                            throw UnitClientError.hardwareFaultBlocked(code: faultCode)
                        }
                        do {
                            let (confirmedState, updatedBy) = try await self.performSetAirconStat(reappliedState, baseState: postSleep.state)
                            let built = self.buildSnapshotFromState(confirmedState, base: postSleep, updatedBy: updatedBy)
                            self.lastSnapshot = built
                            return built
                        } catch UnitClientError.commandFailed(_, let retryResult) {
                            if retryResult == 1 && !self.usesAccountManagementV2 {
                                self.markUnpairedInSession(forceV2Registration: false)
                                throw UnitClientError.unitNotPaired
                            }
                            if self.isRetryableWriteRejection(retryResult) {
                                let retryLatest = try await self.performGetAirconStat()
                                self.lastSnapshot = retryLatest
                                if retryLatest.state.hasSameControlSettings(as: reappliedState),
                                   retryLatest.updatedBy?.lowercased() != "aircon" {
                                    self.recordVerifiedSelfLease(from: retryLatest)
                                    return retryLatest
                                }
                                if self.usesAccountManagementV2,
                                   !Self.hasSharedV2CloudSlot(retryLatest, airconId: self.config.airconId),
                                   (result == 1 || result == 2),
                                   (retryResult == 1 || retryResult == 2),
                                   retryLatest.lockedForSeconds == 0,
                                   retryLatest.expires == postSleep.expires {
                                    self.markUnpairedInSession(forceV2Registration: true)
                                    throw UnitClientError.unitNotPaired
                                }
                                if !retryLatest.state.hasSameControlSettings(as: postSleep.state) {
                                    throw UnitClientError.externalOverrideDetected
                                }
                                throw UnitClientError.lockedByAnotherRemote(
                                    seconds: max(1, retryLatest.lockedForSeconds > 0 ? retryLatest.lockedForSeconds : 60)
                                )
                            }
                            throw UnitClientError.commandFailed(command: "setAirconStat", result: retryResult)
                        }
                    }
                    throw UnitClientError.lockedByAnotherRemote(seconds: latest.lockedForSeconds)
                }

                throw UnitClientError.commandFailed(command: "setAirconStat", result: result)
            }
        }
    }

    private func retryEmergencyOff(
        onto base: UnitSnapshot,
        firstResult: Int,
        mutations: [@Sendable (inout ACState) -> Void]
    ) async throws -> UnitSnapshot {
        var reapplied = base.state
        for mutation in mutations {
            reapplied.applyingUserMutation(mutation)
        }
        reapplied.power = false
        do {
            let (confirmedState, updatedBy) = try await self.performSetAirconStat(reapplied, baseState: base.state)
            let built = self.buildSnapshotFromState(confirmedState, base: base, updatedBy: updatedBy)
            self.lastSnapshot = built
            return built
        } catch let echoErr where Self.isTruncatedWriteEchoError(echoErr) {
            let verifyOff = try await self.performGetAirconStat()
            self.lastSnapshot = verifyOff
            if !verifyOff.state.power {
                self.recordVerifiedSelfLease(from: verifyOff)
                return verifyOff
            }
            throw echoErr
        } catch UnitClientError.commandFailed(_, let retryResult) {
            if retryResult == 1 && !self.usesAccountManagementV2 {
                self.markUnpairedInSession(forceV2Registration: false)
                throw UnitClientError.unitNotPaired
            }
            if self.isRetryableWriteRejection(retryResult) {
                let retryLatest = try await self.performGetAirconStat()
                self.lastSnapshot = retryLatest
                if !retryLatest.state.power {
                    return retryLatest
                }
                if self.usesAccountManagementV2,
                   !Self.hasSharedV2CloudSlot(retryLatest, airconId: self.config.airconId),
                   (firstResult == 1 || firstResult == 2),
                   (retryResult == 1 || retryResult == 2),
                   retryLatest.lockedForSeconds == 0,
                   retryLatest.expires == base.expires {
                    self.markUnpairedInSession(forceV2Registration: true)
                    throw UnitClientError.unitNotPaired
                }
                throw UnitClientError.lockedByAnotherRemote(
                    seconds: max(1, retryLatest.lockedForSeconds > 0 ? retryLatest.lockedForSeconds : 60)
                )
            }
            throw UnitClientError.commandFailed(command: "setAirconStat", result: retryResult)
        }
    }

    // MARK: - Internal Serialized Operations

    private func cancelQueuedWaiter(id: UUID) {
        guard let idx = operationWaiters.firstIndex(where: { $0.id == id }) else { return }
        let removed = operationWaiters.remove(at: idx)
        removed.continuation.resume(throwing: CancellationError())
    }

    private func withOperationLock<T>(
        label: String,
        allowCancellation: Bool = true,
        _ body: () async throws -> T
    ) async throws -> T {
        if allowCancellation {
            try Task.checkCancellation()
        }
        let waitStart = ContinuousClock.now
        if operationBusy {
            let waiterID = UUID()
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    operationWaiters.append((id: waiterID, continuation: continuation))
                }
            } onCancel: {
                guard allowCancellation else { return }
                Task { await self.cancelQueuedWaiter(id: waiterID) }
            }
            let waitedMs = elapsedMilliseconds(since: waitStart)
            logger.debug(
                category: "client",
                unitHost: config.host,
                message: "Operation \(label) waited \(waitedMs)ms for unit lock"
            )
        }
        operationBusy = true
        defer {
            if operationWaiters.isEmpty {
                operationBusy = false
            } else {
                let next = operationWaiters.removeFirst()
                next.continuation.resume()
            }
        }
        if allowCancellation {
            try Task.checkCancellation()
        }
        return try await body()
    }

    private static func isTruncatedWriteEchoError(_ error: Error) -> Bool {
        if case UnitHTTPTransportError.malformedResponse = error {
            return true
        }
        return error is DecodingError
    }

    private func recordVerifiedSelfLease(from snapshot: UnitSnapshot) {
        let confirmedLockUntil = snapshot.expires > 0
            ? snapshot.expires
            : (Int(nowProvider().timeIntervalSince1970) + (usesAccountManagementV2 ? 1 : 60))
        ownLockUntil = confirmedLockUntil
        onOwnLockUpdated?(confirmedLockUntil, config.airconId, config.host, config.port)
    }

    /// Recovers cleanly when `033/222` applies `setAirconStat` on the indoor MCU over UART (~3.5 s)
    /// and then flushes a truncated `0 B` or `4 B` `HTTP 200` body before the UART response echo arrives.
    private func recoverOrRetryAfterTruncatedWriteEcho(
        triggerError: Error,
        baseSnapshot: UnitSnapshot,
        updatedState: ACState,
        isExplicitPowerOff: Bool,
        mutations: [@Sendable (inout ACState) -> Void]
    ) async throws -> UnitSnapshot {
        logger.warning(
            category: "client",
            unitHost: config.host,
            message: "setAirconStat returned truncated HTTP 200 echo; polling getAirconStat to verify hardware state"
        )
        let postVerify = try await performGetAirconStat()
        lastSnapshot = postVerify

        if (isExplicitPowerOff && !postVerify.state.power) || postVerify.state.hasSameControlSettings(as: updatedState) {
            recordVerifiedSelfLease(from: postVerify)
            logger.info(
                category: "client",
                unitHost: config.host,
                message: "Post-write getAirconStat confirmed indoor MCU applied setAirconStat despite truncated HTTP 200 echo"
            )
            return postVerify
        }

        if !isExplicitPowerOff && !postVerify.state.hasSameControlSettings(as: baseSnapshot.state) {
            throw UnitClientError.externalOverrideDetected
        }
        if postVerify.lockedForSeconds > 0 {
            throw UnitClientError.lockedByAnotherRemote(seconds: postVerify.lockedForSeconds)
        }

        var reapplied = postVerify.state
        for mutation in mutations {
            reapplied.applyingUserMutation(mutation)
        }
        if isExplicitPowerOff {
            reapplied.power = false
        }
        if reapplied.power, let faultCode = postVerify.state.activeHardwareFaultCode {
            throw UnitClientError.hardwareFaultBlocked(code: faultCode)
        }

        do {
            let (confirmedState, updatedBy) = try await performSetAirconStat(reapplied, baseState: postVerify.state)
            let built = buildSnapshotFromState(confirmedState, base: postVerify, updatedBy: updatedBy)
            lastSnapshot = built
            return built
        } catch let retryErr where Self.isTruncatedWriteEchoError(retryErr) {
            let finalVerify = try await performGetAirconStat()
            lastSnapshot = finalVerify
            if (isExplicitPowerOff && !finalVerify.state.power) || finalVerify.state.hasSameControlSettings(as: reapplied) {
                recordVerifiedSelfLease(from: finalVerify)
                return finalVerify
            }
            throw triggerError
        } catch UnitClientError.commandFailed(_, let retryResult) where isRetryableWriteRejection(retryResult) {
            let finalVerify = try await performGetAirconStat()
            lastSnapshot = finalVerify
            if (isExplicitPowerOff && !finalVerify.state.power) || finalVerify.state.hasSameControlSettings(as: reapplied) {
                recordVerifiedSelfLease(from: finalVerify)
                return finalVerify
            }
            throw UnitClientError.commandFailed(command: "setAirconStat", result: retryResult)
        }
    }

    private static func redactedUpdatedByLogToken(_ updatedBy: String?) -> String {
        guard let trimmed = updatedBy?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return "nil"
        }
        let lower = trimmed.lowercased()
        if lower == "local" || lower == "aircon" {
            return lower
        }
        return "[REDACTED]"
    }

    private static func hasSharedV2CloudSlot(_ snapshot: UnitSnapshot, airconId: String) -> Bool {
        guard !airconId.isEmpty else { return false }
        return snapshot.remoteList.contains {
            $0.trimmingCharacters(in: .whitespacesAndNewlines) == airconId
        }
    }

    private func markUnpairedInSession(forceV2Registration: Bool) {
        self.isPairedLocally = false
        self.suppressedAutoRestoreInSession = true
        if forceV2Registration {
            self.needsForcedV2AccountRegistration = true
        }
        if var cached = self.lastSnapshot {
            cached.isPaired = false
            self.lastSnapshot = cached
        }
    }

    private func adoptOrValidateAirconId(_ rawId: String) throws {
        let trimmed = rawId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        // Enforce [A-Za-z0-9_-] (no `:`) so airconId can never collide with `host:port` TLS pin keys (``).
        let returnedId = try EndpointSecurityValidator.validateAirconId(trimmed)
        logger.registerSensitiveLiteral(returnedId)

        if config.airconId.isEmpty {
            config.airconId = returnedId
            pinStore?.migratePin(
                fromHostPortKey: "\(config.host.lowercased()):\(config.port)",
                toAirconId: returnedId
            )
        } else if config.airconId.caseInsensitiveCompare(returnedId) != .orderedSame {
            logger.error(
                category: "client",
                unitHost: config.host,
                message: "Hardware identity mismatch: expected airconId=\(config.airconId), got \(returnedId)"
            )
            throw UnitClientError.airconIdMismatch(expected: config.airconId, actual: returnedId)
        } else if config.airconId != returnedId {
            // Preserve exact hardware MAC/airconId casing for V2 case-sensitive `strcmp` matching.
            config.airconId = returnedId
        }
    }

    private func hasVerifiedPinForCurrentEndpoint() -> Bool {
        guard let pinStore else { return true }
        let pinKey = config.airconId.isEmpty
            ? "\(config.host.lowercased()):\(config.port)"
            : config.airconId.lowercased()
        if let expected = pinStore.expectedFingerprint(forKey: pinKey), !expected.isEmpty {
            return true
        }
        return false
    }

    private func needsPreVerificationUnpinnedHandshake() -> Bool {
        guard config.scheme.lowercased() == "https",
              pinStore != nil else {
            return false
        }
        if hasVerifiedPinForCurrentEndpoint() {
            return false
        }
        return !verifiedUnpinnedIdentityInSession
    }

    private func performGetDeviceInfo() async throws -> DeviceInfoContents {
        // Use ephemeral per-call identifiers when airconId is unknown OR HTTPS peer is unpinned (``, ``)
        // so an unverified/rogue endpoint cannot harvest our persisted pairing operatorId/deviceId or poison TOFU pins.
        let deferPinCommit = needsPreVerificationUnpinnedHandshake()
        let useEphemeral = config.airconId.isEmpty || deferPinCommit
        let (rawResp, tlsFingerprint) = try await performTransportSendWithMetadata(
            command: "getDeviceInfo",
            contents: EmptyContents(),
            useEphemeralIdentity: useEphemeral,
            recordOnFirstUse: !deferPinCommit
        )
        let response = try JSONDecoder().decode(UnitCommandResponse<DeviceInfoContents>.self, from: rawResp)
        guard response.result == 0, let contents = response.contents else {
            throw UnitClientError.commandFailed(command: "getDeviceInfo", result: response.result)
        }
        let trimmedId = contents.airconId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedId.isEmpty else {
            throw UnitClientError.missingAirconId
        }
        let validatedId = try EndpointSecurityValidator.validateAirconId(trimmedId)
        if !config.airconId.isEmpty && config.airconId.caseInsensitiveCompare(validatedId) != .orderedSame {
            logger.error(
                category: "client",
                unitHost: config.host,
                message: "Hardware identity mismatch: expected airconId=\(config.airconId), got \(validatedId)"
            )
            throw UnitClientError.airconIdMismatch(expected: config.airconId, actual: validatedId)
        }
        // Evaluate deferred TOFU pin BEFORE mutating `self.config.airconId` so an impersonating peer
        // with a mismatched TLS certificate can never poison this actor's `airconId` or pin key.
        if deferPinCommit {
            if let pinStore,
               let fp = tlsFingerprint,
               !fp.isEmpty {
                let decision = pinStore.evaluateAndRecordPin(
                    fp,
                    forKey: validatedId.lowercased(),
                    recordOnFirstUse: true
                )
                if case .rejectMismatch(let expectedPrefix, let actualPrefix) = decision {
                    throw UnitHTTPTransportError.tlsCertificateMismatch(
                        expectedPrefix: expectedPrefix,
                        actualPrefix: actualPrefix
                    )
                }
                // Real TLS pin is now stored in `pinStore`; keep `verifiedUnpinnedIdentityInSession = false`
                // so deleting the pin via `trustNewCertificate` immediately forces a fresh ephemeral probe.
                verifiedUnpinnedIdentityInSession = false
            } else {
                // In-memory mock transport (`tlsFingerprint == nil`): avoid redundant probe on every call.
                verifiedUnpinnedIdentityInSession = true
            }
        }
        try adoptOrValidateAirconId(validatedId)
        logger.info(
            category: "client",
            unitHost: config.host,
            message: "getDeviceInfo result=\(response.result) airconId=\(contents.airconId)"
        )
        return contents
    }

    private func ensureAirconId() async throws -> String {
        if !config.airconId.isEmpty && !needsPreVerificationUnpinnedHandshake() {
            return config.airconId
        }
        let info = try await performGetDeviceInfo()
        guard !info.airconId.isEmpty else {
            throw UnitClientError.missingAirconId
        }
        return info.airconId
    }

    private func performGetAirconStat() async throws -> UnitSnapshot {
        let airconId = try await ensureAirconId()
        let response: UnitCommandResponse<AirconStatContents> = try await sendCommand(
            command: "getAirconStat",
            contents: GetAirconStatContents(airconId: airconId)
        )

        // Firmware 025 quirk: getAirconStat returns result == 1 when operatorId is not in cloud remoteList,
        // while still returning valid contents.airconStat. Reject result == 2+ unconditionally (``).
        guard response.result == 0 || response.result == 1 else {
            throw UnitClientError.commandFailed(command: "getAirconStat", result: response.result)
        }
        guard let contents = response.contents,
              let airconStat = contents.airconStat,
              !airconStat.isEmpty else {
            throw UnitClientError.missingAirconStat
        }

        if let returnedId = contents.airconId {
            try adoptOrValidateAirconId(returnedId)
        }
        if let tz = contents.timezone,
           let validTZ = try? EndpointSecurityValidator.validateTimezone(tz) {
            config.timezone = validTZ
        }

        var decodedState = try AirconStatCodec.decode(base64: airconStat)
        // Top-level `"autoHeating"` is an inert UART header byte that is always `0` on hardware;
        // only record `true` when explicitly non-zero so `.auto` projection uses room vs setpoint temp.
        decodedState.autoHeating = ((contents.autoHeating ?? 0) != 0) ? true : nil
        let remoteList = contents.remoteList ?? []
        let nonEmptyCloudRemotes = remoteList.filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
        let totalAccounts = max(contents.numOfAccount ?? 0, nonEmptyCloudRemotes.count)
        let localAccountCount = max(0, totalAccounts - nonEmptyCloudRemotes.count)

        let firmwareSig = "\(contents.firmType ?? ""):\(contents.wireless?.firmVer ?? ""):\(contents.mcu?.firmVer ?? "")"
        if let prevSig = lastSeenFirmwareSignature, prevSig != firmwareSig {
            protocolFormatOverride = nil
        }
        lastSeenFirmwareSignature = firmwareSig

        let detectedV2 = Self.requiresAccountManagementV2(
            firmType: contents.firmType,
            wirelessFirmVer: contents.wireless?.firmVer,
            mcuFirmVer: contents.mcu?.firmVer,
            modelNrRaw: decodedState.modelNrRaw,
            airconId: config.airconId,
            remoteList: nonEmptyCloudRemotes
        )
        if let overrideV2 = protocolFormatOverride {
            usesAccountManagementV2 = overrideV2
        } else if contents.wireless?.firmVer != nil || contents.mcu?.firmVer != nil || !nonEmptyCloudRemotes.isEmpty {
            usesAccountManagementV2 = detectedV2
        }
        if !config.airconId.isEmpty {
            pinStore?.recordSharedSlotUnit(config.airconId, isShared: usesAccountManagementV2)
        }

        let isPaired: Bool
        if usesAccountManagementV2 {
            // Account Management V2 shares a single `airconId` slot across all cloud + local controllers
            // (so `remoteList` holds `[airconId]` when cloud is active and `localAccountCount` can be 0).
            // Never auto-pair before explicit user opt-in (`isPairedLocally`); once paired on this Mac,
            // stay paired while `totalAccounts > 0` on hardware.
            if !isPairedLocally && !suppressedAutoRestoreInSession && totalAccounts > 0 && !config.airconId.isEmpty,
               let knownPaired = knownPairedAirconIDsProvider?(),
               knownPaired.contains(config.airconId.lowercased()) {
                isPairedLocally = true
            }
            if isPairedLocally && totalAccounts == 0 {
                logger.warning(
                    category: "pairing",
                    unitHost: config.host,
                    message: "Reconciled stale V2 pairing state: numOfAccount=0"
                )
                isPairedLocally = false
            }
            isPaired = isPairedLocally && totalAccounts > 0
        } else {
            // §11.1 #2: Restore local pairing automatically when a previously-paired `airconId`
            // is verified again (e.g. after reverting a temporary typo in the unit's host IP),
            // preventing 4/4 slot lockout while foreign units stay unpaired.
            if !isPairedLocally && !suppressedAutoRestoreInSession && localAccountCount > 0 && !config.airconId.isEmpty,
               let knownPaired = knownPairedAirconIDsProvider?(),
               knownPaired.contains(config.airconId.lowercased()) {
                isPairedLocally = true
            }

            if isPairedLocally && localAccountCount == 0 {
                logger.warning(
                    category: "pairing",
                    unitHost: config.host,
                    message: "Reconciled stale local pairing state: localAccountCount=0 (cloudRemotes=\(nonEmptyCloudRemotes.count), numOfAccount=\(totalAccounts))"
                )
                isPairedLocally = false
            }

            let inCloudList = nonEmptyCloudRemotes.contains {
                $0.caseInsensitiveCompare(operatorId) == .orderedSame
            }
            isPaired = inCloudList || (isPairedLocally && localAccountCount > 0)
        }

        let now = nowProvider()
        let nowUnix = Int(now.timeIntervalSince1970)
        let expires = contents.expires ?? 0
        let lockedForSeconds: Int
        let boundedExpires: Int
        let isOwnDeviceIdUpdater = !deviceId.isEmpty && (contents.updatedBy == deviceId)
        let isOwnLocalUpdater = (contents.updatedBy?.lowercased() == "local") || isOwnDeviceIdUpdater
        let selfLeaseWindow: ClosedRange<Int64> = usesAccountManagementV2 ? (-1...1) : (-5...5)
        // Strictly verify own updater (`"local"` or our `deviceId` on V2 shared `remote: 1` slots) with
        // overflow-safe Int64 arithmetic so an IR remote press (`"aircon"`) or foreign lease never masks.
        if let ownLockUntil,
           isOwnLocalUpdater,
           case (let diff, false) = Int64(expires).subtractingReportingOverflow(Int64(ownLockUntil)),
           selfLeaseWindow.contains(diff) {
            lockedForSeconds = 0
            boundedExpires = expires
        } else {
            let remaining64 = Int64(expires).subtractingReportingOverflow(Int64(nowUnix)).partialValue
            let rawRemaining = max(0, Int(clamping: remaining64))
            lockedForSeconds = min(65, rawRemaining)
            boundedExpires = (rawRemaining > 65) ? (nowUnix + lockedForSeconds) : expires
        }

        let normalizedUpdatedBy = isOwnDeviceIdUpdater ? "local" : contents.updatedBy

        let validatedTimezone: String = {
            if let tz = contents.timezone, (try? EndpointSecurityValidator.validateTimezone(tz)) != nil {
                return tz
            }
            if (try? EndpointSecurityValidator.validateTimezone(config.timezone)) != nil {
                return config.timezone
            }
            return "UTC"
        }()

        let snapshot = UnitSnapshot(
            state: decodedState,
            airconId: config.airconId,
            wirelessFirmVer: contents.wireless?.firmVer,
            mcuFirmVer: contents.mcu?.firmVer,
            firmType: contents.firmType,
            timezone: validatedTimezone,
            remoteList: remoteList,
            numOfAccount: totalAccounts,
            isPaired: isPaired,
            usesSharedAccountSlot: usesAccountManagementV2,
            expires: boundedExpires,
            lockedForSeconds: lockedForSeconds,
            updatedBy: normalizedUpdatedBy,
            usedScheme: config.scheme,
            fetchedAt: now
        )
        lastSnapshot = snapshot

        let indoorStr = decodedState.indoorTemp.map { String(format: "%.1f", $0) } ?? "nil"
        let outdoorStr = decodedState.outdoorTemp.map { String(format: "%.1f", $0) } ?? "nil"
        let redactedCloudRemotes = nonEmptyCloudRemotes.map { entry -> String in
            let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.count >= 12 ? "\(trimmed.prefix(4))…[REDACTED]" : "[REDACTED]"
        }
        let remotesDesc = redactedCloudRemotes.isEmpty ? "[]" : "[\(redactedCloudRemotes.joined(separator: ", "))]"
        logger.info(
            category: "client",
            unitHost: config.host,
            message: "getAirconStat result=\(response.result) paired=\(isPaired) (local=\(localAccountCount), cloud=\(nonEmptyCloudRemotes.count)) slots=\(totalAccounts)/4 remotes=\(remotesDesc) lock=\(lockedForSeconds)s power=\(decodedState.power) mode=\(decodedState.mode.logName) set=\(decodedState.presetTemp) in=\(indoorStr) out=\(outdoorStr) comp=\(decodedState.compressorRunning) fan=\(decodedState.airFlow.logName) ud=\(decodedState.windUD) lr=\(decodedState.windLR) 3d=\(decodedState.entrust) err=\(decodedState.errorCode ?? "none") by=\(Self.redactedUpdatedByLogToken(normalizedUpdatedBy))"
        )

        return snapshot
    }

    @discardableResult
    private func performUpdateAccountInfo(timezone: String? = nil) async throws -> UnitSnapshot {
        // Always fetch fresh device state before checking 4-slot capacity (``).
        let snapshot = try await performGetAirconStat()

        if snapshot.isPaired {
            logger.info(
                category: "pairing",
                unitHost: config.host,
                message: "Skipping updateAccountInfo; operatorId \(operatorId) is already paired"
            )
            return snapshot
        }

        let cloudCount = snapshot.remoteList.filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.count
        let occupied = max(snapshot.numOfAccount, cloudCount)
        let airconId = try await ensureAirconId()
        let sharedV2CloudSlotPresent = Self.hasSharedV2CloudSlot(snapshot, airconId: airconId)

        if !usesAccountManagementV2 && occupied >= 4 {
            logger.error(
                category: "pairing",
                unitHost: config.host,
                message: "Cannot pair \(operatorId): all \(occupied)/4 remote slots are full"
            )
            throw UnitClientError.noAccountSlotAvailable(occupied: occupied)
        }

        let candidateTimezone = timezone ?? snapshot.timezone ?? config.timezone
        let resolvedTimezone: String = {
            if (try? EndpointSecurityValidator.validateTimezone(candidateTimezone)) != nil {
                return candidateTimezone
            }
            if (try? EndpointSecurityValidator.validateTimezone(config.timezone)) != nil {
                return config.timezone
            }
            return "UTC"
        }()

        if usesAccountManagementV2 {
            if sharedV2CloudSlotPresent && !needsForcedV2AccountRegistration {
                // Smart M-Air cloud already registered the shared V2 `airconId` entry (`remote: 1`).
                // Adopt it locally without sending `remote: 0` over the top of the cloud entry!
                logger.info(
                    category: "pairing",
                    unitHost: config.host,
                    message: "Adopting existing Account Management V2 shared slot for airconId=\(airconId) (preserving cloud remote=1)"
                )
            } else {
                let v2RemoteFlag = sharedV2CloudSlotPresent ? 1 : 0
                logger.info(
                    category: "pairing",
                    unitHost: config.host,
                    message: "Sending Account Management V2 updateAccountInfo (apiVer=2.0, remote=\(v2RemoteFlag)) for airconId=\(airconId) tz=\(resolvedTimezone)"
                )
                var ack = try await sendStatusOnlyCommand(
                    command: "updateAccountInfo",
                    contents: UpdateAccountInfoContents(
                        accountId: airconId,
                        airconId: airconId,
                        remote: v2RemoteFlag,
                        timezone: resolvedTimezone
                    ),
                    apiVer: "2.0",
                    operatorIdOverride: airconId
                )
                if ack.result == 20 {
                    // Fallback if an unlisted firmware branch rejected V2 envelope with format-error 20:
                    usesAccountManagementV2 = false
                    protocolFormatOverride = false
                    pinStore?.recordSharedSlotUnit(airconId, isShared: false)
                    if occupied >= 4 {
                        throw UnitClientError.noAccountSlotAvailable(occupied: occupied)
                    }
                    ack = try await sendStatusOnlyCommand(
                        command: "updateAccountInfo",
                        contents: UpdateAccountInfoContents(
                            accountId: operatorId,
                            airconId: airconId,
                            remote: 0,
                            timezone: resolvedTimezone
                        )
                    )
                }
                guard ack.result == 0 else {
                    if ack.result == 2 && occupied >= 4 {
                        throw UnitClientError.noAccountSlotAvailable(occupied: occupied)
                    }
                    logger.error(
                        category: "pairing",
                        unitHost: config.host,
                        message: "updateAccountInfo (V2) rejected with result=\(ack.result)"
                    )
                    throw UnitClientError.commandFailed(command: "updateAccountInfo", result: ack.result)
                }
            }
        } else {
            logger.info(
                category: "pairing",
                unitHost: config.host,
                message: "Sending updateAccountInfo (remote=0) for operatorId=\(operatorId) airconId=\(airconId) slots=\(occupied)/4 tz=\(resolvedTimezone)"
            )

            var ack = try await sendStatusOnlyCommand(
                command: "updateAccountInfo",
                contents: UpdateAccountInfoContents(
                    accountId: operatorId,
                    airconId: airconId,
                    remote: 0,
                    timezone: resolvedTimezone
                )
            )
            if ack.result == 20 || ack.apiVer == "2.0" {
                // Firmware rejected V1 envelope with format-mismatch `result: 20` / `apiVer: "2.0"` -> sticky upgrade to V2!
                usesAccountManagementV2 = true
                protocolFormatOverride = true
                pinStore?.recordSharedSlotUnit(airconId, isShared: true)
                if sharedV2CloudSlotPresent && !needsForcedV2AccountRegistration {
                    logger.info(
                        category: "pairing",
                        unitHost: config.host,
                        message: "Upgraded to Account Management V2 after result=20 and adopted shared slot for airconId=\(airconId)"
                    )
                    ack = UnitCommandAckResponse(command: "updateAccountInfo", apiVer: "2.0", result: 0)
                } else {
                    let v2RemoteFlag = sharedV2CloudSlotPresent ? 1 : 0
                    logger.info(
                        category: "pairing",
                        unitHost: config.host,
                        message: "Retrying updateAccountInfo with Account Management V2 (apiVer=2.0, remote=\(v2RemoteFlag)) for airconId=\(airconId)"
                    )
                    ack = try await sendStatusOnlyCommand(
                        command: "updateAccountInfo",
                        contents: UpdateAccountInfoContents(
                            accountId: airconId,
                            airconId: airconId,
                            remote: v2RemoteFlag,
                            timezone: resolvedTimezone
                        ),
                        apiVer: "2.0",
                        operatorIdOverride: airconId
                    )
                }
            }
            guard ack.result == 0 else {
                logger.error(
                    category: "pairing",
                    unitHost: config.host,
                    message: "updateAccountInfo rejected with result=\(ack.result)"
                )
                throw UnitClientError.commandFailed(command: "updateAccountInfo", result: ack.result)
            }
        }

        needsForcedV2AccountRegistration = false
        isPairedLocally = true
        suppressedAutoRestoreInSession = false
        if !airconId.isEmpty {
            pinStore?.recordSharedSlotUnit(airconId, isShared: usesAccountManagementV2)
        }
        let verifiedSnapshot = try await performGetAirconStat()
        let verifiedCloudCount = verifiedSnapshot.remoteList.filter {
            !$0.trimmingCharacters(in: .whitespaces).isEmpty
        }.count

        if usesAccountManagementV2 || verifiedSnapshot.numOfAccount > verifiedCloudCount {
            logger.info(
                category: "pairing",
                unitHost: config.host,
                message: "Local LAN pairing confirmed (V\(usesAccountManagementV2 ? "2" : "1")): slots=\(verifiedSnapshot.numOfAccount)/4"
            )
        } else {
            logger.warning(
                category: "pairing",
                unitHost: config.host,
                message: "updateAccountInfo returned result=0, but numOfAccount (\(verifiedSnapshot.numOfAccount)) did not exceed cloud remotes (\(verifiedCloudCount))"
            )
        }

        return verifiedSnapshot
    }

    private func performDeleteAccountInfo() async throws {
        if !config.airconId.isEmpty && pinStore?.isSharedSlotUnit(config.airconId) == true {
            usesAccountManagementV2 = true
        }
        // If already known to be Account Management V2, unpairing is strictly local and never touches
        // hardware flash (works immediately even when the V2 unit is powered off / offline).
        if usesAccountManagementV2 {
            isPairedLocally = false
            suppressedAutoRestoreInSession = true
            needsForcedV2AccountRegistration = false
            if var cached = lastSnapshot {
                cached.isPaired = false
                lastSnapshot = cached
            }
            logger.info(
                category: "pairing",
                unitHost: config.host,
                message: "Local Account Management V2 unpair completed for airconId=\(config.airconId) (preserved shared hardware slot)"
            )
            return
        }
        if lastSnapshot == nil {
            // Propagate reachability errors rather than swallowing them and firing a blind V1 deleteAccountInfo.
            _ = try await performGetAirconStat()
            if usesAccountManagementV2 {
                isPairedLocally = false
                suppressedAutoRestoreInSession = true
                needsForcedV2AccountRegistration = false
                if var cached = lastSnapshot {
                    cached.isPaired = false
                    lastSnapshot = cached
                }
                logger.info(
                    category: "pairing",
                    unitHost: config.host,
                    message: "Local Account Management V2 unpair completed for airconId=\(config.airconId) (preserved shared hardware slot)"
                )
                return
            }
        }
        let airconId = try await ensureAirconId()
        logger.info(
            category: "pairing",
            unitHost: config.host,
            message: "Sending deleteAccountInfo for own operatorId=\(operatorId) airconId=\(airconId)"
        )
        // Account slot safety: never pass any accountId other than this app's own operatorId.
        let ack = try await sendStatusOnlyCommand(
            command: "deleteAccountInfo",
            contents: DeleteAccountInfoContents(
                accountId: operatorId,
                airconId: airconId
            )
        )
        if ack.result == 20 || ack.apiVer == "2.0" {
            // Unit upgraded to V2 before unpair: persist V2 flag and complete local unpair without deleting shared slot!
            usesAccountManagementV2 = true
            protocolFormatOverride = true
            pinStore?.recordSharedSlotUnit(airconId, isShared: true)
            isPairedLocally = false
            suppressedAutoRestoreInSession = true
            needsForcedV2AccountRegistration = false
            if var cached = lastSnapshot {
                cached.isPaired = false
                cached.usesSharedAccountSlot = true
                lastSnapshot = cached
            }
            return
        }
        guard ack.result == 0 || ack.result == 1 else {
            logger.error(
                category: "pairing",
                unitHost: config.host,
                message: "deleteAccountInfo failed with result=\(ack.result)"
            )
            throw UnitClientError.commandFailed(command: "deleteAccountInfo", result: ack.result)
        }

        isPairedLocally = false
        suppressedAutoRestoreInSession = true
        logger.info(
            category: "pairing",
            unitHost: config.host,
            message: "deleteAccountInfo succeeded with result=\(ack.result)"
        )

        if var cached = lastSnapshot {
            cached.isPaired = false
            let hadInCloud = cached.remoteList.contains {
                $0.caseInsensitiveCompare(operatorId) == .orderedSame
            }
            if hadInCloud {
                cached.remoteList = cached.remoteList.map {
                    $0.caseInsensitiveCompare(operatorId) == .orderedSame ? "" : $0
                }
            }
            let cloudCount = cached.remoteList.filter {
                !$0.trimmingCharacters(in: .whitespaces).isEmpty
            }.count
            cached.numOfAccount = max(cloudCount, cached.numOfAccount - 1)
            lastSnapshot = cached
        }
    }

    private func performSetAirconStat(_ state: ACState, baseState: ACState? = nil) async throws -> (state: ACState, updatedBy: String?) {
        let airconId = try await ensureAirconId()
        let encoded = AirconStatCodec.encode(state, previousState: baseState)
        let statContents = SetAirconStatContents(
            airconId: airconId,
            airconStat: encoded
        )
        var response: UnitCommandResponse<AirconStatContents> = try await sendCommand(
            command: "setAirconStat",
            contents: statContents,
            apiVer: usesAccountManagementV2 ? "2.0" : "1.0",
            operatorIdOverride: usesAccountManagementV2 ? airconId : nil,
            opemode: usesAccountManagementV2 ? 0 : nil
        )
        if !usesAccountManagementV2 && (response.result == 20 || response.apiVer == "2.0") {
            // OTA upgrade while running: sticky upgrade to Account Management V2 envelope.
            usesAccountManagementV2 = true
            protocolFormatOverride = true
            pinStore?.recordSharedSlotUnit(airconId, isShared: true)
            response = try await sendCommand(
                command: "setAirconStat",
                contents: statContents,
                apiVer: "2.0",
                operatorIdOverride: airconId,
                opemode: 0
            )
        }

        // Strict v2 rule: only treat response as our own write lease when result == 0.
        // Recording `ownLockUntil` before `result == 0` would poison self-lock state
        // when a foreign client rejects us with result == 2 + updatedBy == "local".
        guard response.result == 0 else {
            // Clear any earlier self-lease so superseded writes never mask foreign/IR locks (``).
            ownLockUntil = nil
            logger.warning(
                category: "client",
                unitHost: config.host,
                message: "setAirconStat rejected with result=\(response.result)"
            )
            throw UnitClientError.commandFailed(command: "setAirconStat", result: response.result)
        }

        // Compute fallback lease AFTER sendCommand returns so rate-limit sleeps or connect-timeout
        // retries do not skew ownLockUntil past the +-5s self-lease window (``).
        // Normalize expires <= 0 to nowUnix + 60 (``).
        let rawExpires = response.contents?.expires ?? 0
        let defaultLeaseSeconds = usesAccountManagementV2 ? 1 : 60
        let confirmedLockUntil = rawExpires > 0 ? rawExpires : (Int(nowProvider().timeIntervalSince1970) + defaultLeaseSeconds)
        ownLockUntil = confirmedLockUntil
        onOwnLockUpdated?(confirmedLockUntil, config.airconId, config.host, config.port)
        let rawUpdatedBy = response.contents?.updatedBy
        let updatedBy = (!deviceId.isEmpty && rawUpdatedBy == deviceId) ? "local" : (rawUpdatedBy ?? "local")
        let previousState = lastSnapshot?.state ?? state

        var finalState = state
        if let echoedStat = response.contents?.airconStat,
           !echoedStat.isEmpty,
           var decoded = try? AirconStatCodec.decode(base64: echoedStat) {
            let decodedHadSensors = (decoded.indoorTemp != nil || decoded.outdoorTemp != nil)
            if decoded.indoorTemp == nil { decoded.indoorTemp = state.indoorTemp }
            if decoded.outdoorTemp == nil { decoded.outdoorTemp = state.outdoorTemp }
            if decoded.runCycleKWh == nil { decoded.runCycleKWh = state.runCycleKWh }
            if decoded.autoHeating == nil { decoded.autoHeating = state.autoHeating }
            let rawByteCount = Data(base64Encoded: echoedStat)?.count ?? 0
            // Turning OFF, switching into Fan-only (.fan), or changing CycleGroup physically stops
            // the compressor (``); preserve compressorRunning, preheatActive, and defrostActive across sensorless `< 58 B` echoes (``).
            if !decoded.power || decoded.mode == .fan || decoded.mode.cycleGroup != previousState.mode.cycleGroup {
                decoded.compressorRunning = false
                decoded.preheatActive = false
                decoded.defrostActive = false
            } else if rawByteCount < 58 && !decodedHadSensors {
                decoded.compressorRunning = state.compressorRunning
                let keepsHeatingFlags = (decoded.mode == .heat || decoded.mode == .auto)
                decoded.preheatActive = keepsHeatingFlags ? state.preheatActive : false
                decoded.defrostActive = keepsHeatingFlags ? state.defrostActive : false
                if decoded.errorCode == nil { decoded.errorCode = state.errorCode }
            } else if decoded.mode != .heat && decoded.mode != .auto {
                decoded.preheatActive = false
                decoded.defrostActive = false
            }
            finalState = decoded
        } else if !finalState.power || finalState.mode == .fan || finalState.mode.cycleGroup != previousState.mode.cycleGroup {
            finalState.compressorRunning = false
            finalState.preheatActive = false
            finalState.defrostActive = false
        } else if finalState.mode != .heat && finalState.mode != .auto {
            finalState.preheatActive = false
            finalState.defrostActive = false
        }

        logger.info(
            category: "client",
            unitHost: config.host,
            message: "setAirconStat result=0 (power=\(finalState.power), mode=\(finalState.mode.logName), temp=\(finalState.presetTemp), comp=\(finalState.compressorRunning), fan=\(finalState.airFlow.logName), ud=\(finalState.windUD), lr=\(finalState.windLR), 3d=\(finalState.entrust), err=\(finalState.errorCode ?? "none"), by=\(updatedBy))"
        )

        if let cached = lastSnapshot {
            lastSnapshot = buildSnapshotFromState(finalState, base: cached, updatedBy: updatedBy)
        }
        return (finalState, updatedBy)
    }

    private static func isWriteLockRejection(_ code: Int) -> Bool {
        code == 2 || code == 11 || code == 12
    }

    private func isRetryableWriteRejection(_ code: Int) -> Bool {
        Self.isWriteLockRejection(code) || (code == 1 && usesAccountManagementV2)
    }

    private func buildSnapshotFromState(
        _ state: ACState,
        base: UnitSnapshot,
        updatedBy: String? = "local"
    ) -> UnitSnapshot {
        let now = nowProvider()
        var mergedState = state
        if !mergedState.power || mergedState.mode == .fan || mergedState.mode.cycleGroup != base.state.mode.cycleGroup {
            mergedState.compressorRunning = false
            mergedState.preheatActive = false
            mergedState.defrostActive = false
        } else if mergedState.mode != .heat && mergedState.mode != .auto {
            mergedState.preheatActive = false
            mergedState.defrostActive = false
        }
        if mergedState.indoorTemp == nil { mergedState.indoorTemp = base.state.indoorTemp }
        if mergedState.outdoorTemp == nil { mergedState.outdoorTemp = base.state.outdoorTemp }
        if mergedState.runCycleKWh == nil { mergedState.runCycleKWh = base.state.runCycleKWh }

        return UnitSnapshot(
            state: mergedState,
            airconId: base.airconId,
            wirelessFirmVer: base.wirelessFirmVer,
            mcuFirmVer: base.mcuFirmVer,
            firmType: base.firmType,
            timezone: base.timezone,
            remoteList: base.remoteList,
            numOfAccount: base.numOfAccount,
            isPaired: base.isPaired,
            usesSharedAccountSlot: base.usesSharedAccountSlot,
            expires: ownLockUntil ?? base.expires,
            lockedForSeconds: 0,
            updatedBy: updatedBy,
            usedScheme: config.scheme,
            fetchedAt: now
        )
    }

    private func sendCommand<Req: Encodable & Sendable, Resp: Decodable & Sendable>(
        command: String,
        contents: Req,
        useEphemeralIdentity: Bool = false,
        apiVer: String = "1.0",
        operatorIdOverride: String? = nil,
        opemode: Int? = nil
    ) async throws -> UnitCommandResponse<Resp> {
        let responseData = try await performTransportSend(
            command: command,
            contents: contents,
            useEphemeralIdentity: useEphemeralIdentity,
            apiVer: apiVer,
            operatorIdOverride: operatorIdOverride,
            opemode: opemode
        )
        return try JSONDecoder().decode(UnitCommandResponse<Resp>.self, from: responseData)
    }

    private func sendStatusOnlyCommand<Req: Encodable & Sendable>(
        command: String,
        contents: Req,
        apiVer: String = "1.0",
        operatorIdOverride: String? = nil
    ) async throws -> UnitCommandAckResponse {
        let responseData = try await performTransportSend(
            command: command,
            contents: contents,
            useEphemeralIdentity: false,
            apiVer: apiVer,
            operatorIdOverride: operatorIdOverride
        )
        return try JSONDecoder().decode(UnitCommandAckResponse.self, from: responseData)
    }

    private func performTransportSend<Req: Encodable & Sendable>(
        command: String,
        contents: Req,
        useEphemeralIdentity: Bool = false,
        apiVer: String = "1.0",
        operatorIdOverride: String? = nil,
        opemode: Int? = nil
    ) async throws -> Data {
        let (data, _) = try await performTransportSendWithMetadata(
            command: command,
            contents: contents,
            useEphemeralIdentity: useEphemeralIdentity,
            recordOnFirstUse: true,
            apiVer: apiVer,
            operatorIdOverride: operatorIdOverride,
            opemode: opemode
        )
        return data
    }

    private func performTransportSendWithMetadata<Req: Encodable & Sendable>(
        command: String,
        contents: Req,
        useEphemeralIdentity: Bool = false,
        recordOnFirstUse: Bool = true,
        apiVer: String = "1.0",
        operatorIdOverride: String? = nil,
        opemode: Int? = nil
    ) async throws -> (data: Data, tlsFingerprint: String?) {
        try Task.checkCancellation()
        if let lastRequestEnd {
            let elapsed = ContinuousClock.now - lastRequestEnd
            if elapsed < minInterval {
                let remaining = minInterval - elapsed
                let waitMs = durationMilliseconds(remaining)
                logger.debug(
                    category: "client",
                    unitHost: config.host,
                    message: "Rate-limit spacing sleep \(waitMs)ms before \(command)"
                )
                try await Task.sleep(for: remaining)
            }
        }
        try Task.checkCancellation()

        // Only update lastRequestEnd once a wire send is actually initiated (``).
        defer {
            lastRequestEnd = ContinuousClock.now
        }

        let rawOperatorId = useEphemeralIdentity
            ? UUID().uuidString.lowercased()
            : (operatorIdOverride ?? operatorId)
        let rawDeviceId = useEphemeralIdentity
            ? "probe-\(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(8).lowercased())"
            : deviceId
        // Enforce bridge MCU's hard 37-byte NUL-terminated identifier limit (`<= 36` ASCII bytes).
        let effectiveOperatorId = String(rawOperatorId.prefix(36))
        let effectiveDeviceId = String(rawDeviceId.prefix(36))

        let payload = UnitCommandRequest(
            apiVer: apiVer,
            command: command,
            deviceId: effectiveDeviceId,
            operatorId: effectiveOperatorId,
            opemode: opemode,
            timestamp: Int(nowProvider().timeIntervalSince1970),
            contents: contents
        )
        let encoder = JSONEncoder()
        // Firmware 025's C JSON parser does not unescape `\/` before Base64-decoding airconStat.
        encoder.outputFormatting = [.withoutEscapingSlashes]
        let bodyData = try encoder.encode(payload)

        let pinKey = config.airconId.isEmpty
            ? "\(config.host.lowercased()):\(config.port)"
            : config.airconId.lowercased()

        // Security invariant (``): never silently downgrade HTTPS -> HTTP on TLS errors.
        let (responseData, _, tlsFingerprint) = try await transport.sendWithMetadata(
            host: config.host,
            port: config.port,
            scheme: config.scheme,
            command: command,
            body: bodyData,
            pinKey: pinKey,
            recordOnFirstUse: recordOnFirstUse
        )

        return (responseData, tlsFingerprint)
    }

    private func elapsedMilliseconds(since start: ContinuousClock.Instant) -> Int {
        durationMilliseconds(ContinuousClock.now - start)
    }

    private func durationMilliseconds(_ duration: Duration) -> Int {
        let c = duration.components
        return Int(c.seconds * 1000 + c.attoseconds / 1_000_000_000_000_000)
    }
}
