// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HAPAccessoryDatabase.swift — HAP-IP R2 Attribute Database & Handlers
//
// Builds and serves the ultra-conservative HomeKit Bridge attribute database:
//   - Minimal uppercase short UUIDs with zero leading zeros (`"D"`, `"11"`,
//     `"12"`, `"14"`, `"20"`, `"21"`, `"23"`, `"30"`, `"36"`, `"37"`, `"52"`,
//     `"75"`, `"77"`, `"B0"`, `"B1"`, `"B2"`, `"3E"`, `"A2"`, `"8A"`, `"BC"`).
//   - Disjoint `iid` ranges so unpaired <-> paired transitions upgrade in-place
//     on the same stable `aid`:
//       * `1..9`: AccessoryInformation (`"3E"`) & HAPProtocolInformation (`"A2"`)
//       * `20..24`: Read-only `TemperatureSensor` (`"8A"`, unpaired indoor + outdoor)
//       * `100..109`: Paired `HeaterCooler` (`"BC"`, `TargetHeaterCoolerState [1, 2]`)
//   - Strict `CFBooleanGetTypeID` JSON discrimination (``).
//   - Keyed-HMAC 12-hex `SerialNumber`s leaking zero hardware MACs (``).
//   - `GET /accessories`, `GET /characteristics`, `PUT /prepare`, and
//     `PUT /characteristics` (`"r"`, `"ev"`, `"pid"`, multi-`aid` `Active == 0`
//     first partitioning, `-70402`/`-70404`/`-70405`/`-70406`/`-70409`/`-70410`).
// ============================================================================

import CoreFoundation
import CryptoKit
import Foundation

/// Standard HAP-IP error status codes (`HAP R2 Table 6-11`).
public enum HAPStatusCode: Int, Sendable {
    case success = 0
    case insufficientPrivileges = -70401
    case serviceCommunicationFailure = -70402
    case resourceBusy = -70403
    case readOnlyWrite = -70404
    case writeOnlyRead = -70405
    case notificationNotSupported = -70406
    case outOfResources = -70407
    case operationTimedOut = -70408
    case resourceDoesNotExist = -70409
    case invalidValueInWrite = -70410
}

/// Snapshot of live conservative unit + outdoor sensor state projected into HAP.
public struct HAPDatabaseSnapshot: Sendable {
    public let units: [ConservativeUnitStatus]
    public let outdoorSensors: [OutdoorGroupSensorStatus]
    public let bridgeDeviceID: String
    public let bridgeSerial: String

    public init(
        units: [ConservativeUnitStatus],
        outdoorSensors: [OutdoorGroupSensorStatus],
        bridgeDeviceID: String,
        bridgeSerial: String
    ) {
        self.units = units
        self.outdoorSensors = outdoorSensors
        self.bridgeDeviceID = bridgeDeviceID
        self.bridgeSerial = bridgeSerial
    }
}

/// Per-session timed write token created by `PUT /prepare`.
public struct HAPPreparedWrite: Equatable, Sendable {
    public let pid: UInt64
    public let expiresAt: ContinuousClock.Instant
}

/// Sendable JSON scalar wrapper ensuring zero `Sendable`/`Any` warnings and strict `CFBooleanGetTypeID` distinction.
public enum HAPJSONValue: Equatable, Sendable {
    case bool(Bool)
    case int(Int)
    case double(Double)
    case string(String)

    public var jsonObject: Any {
        switch self {
        case .bool(let b): return b ? (kCFBooleanTrue as Any) : (kCFBooleanFalse as Any)
        case .int(let n): return NSNumber(value: n)
        case .double(let d): return NSNumber(value: d)
        case .string(let s): return s
        }
    }
}

/// Result of handling `PUT /characteristics`.
public struct HAPCharacteristicsWriteOutput: Sendable {
    public let statusCode: Int
    public let responseJSON: Data?
    public let pendingCommands: [HAPUnitWriteCommand]
    public let eventNotifications: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)]
    public let rollbackAIDs: [UInt64]
    public let acceptedValues: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)]

    public init(
        statusCode: Int,
        responseJSON: Data?,
        pendingCommands: [HAPUnitWriteCommand],
        eventNotifications: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)],
        rollbackAIDs: [UInt64] = [],
        acceptedValues: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)] = []
    ) {
        self.statusCode = statusCode
        self.responseJSON = responseJSON
        self.pendingCommands = pendingCommands
        self.eventNotifications = eventNotifications
        self.rollbackAIDs = rollbackAIDs
        self.acceptedValues = acceptedValues
    }
}

/// Validated conservative write command extracted from a `PUT /characteristics` batch.
public struct HAPUnitWriteCommand: Sendable {
    public let unitID: UUID
    public let aid: UInt64
    public let isEmergencyOff: Bool
    public let intent: ConservativeClimateIntent
    public let requestedIIDs: [UInt64]
}

/// Builds HAP JSON payloads and processes `/accessories`, `/characteristics`, and `/prepare`.
public final class HAPAccessoryDatabase: @unchecked Sendable {
    public static let bridgeManufacturer = "PolarBar"
    public static let bridgeModel = "PolarBar Bridge"
    public static let bridgeFirmware = "0.9.0"
    public static let hapProtocolVersion = "1.1.0"
    public static let maxCharacteristicsPerRequest = 128

    private let pairingStore: HAPPairingStore
    private let lock = NSLock()
    private var snapshot: HAPDatabaseSnapshot
    private var unitAIDByID: [UUID: UInt64] = [:]
    private var outdoorAIDByGroupKey: [String: UInt64] = [:]
    private var unitIDByAID: [UInt64: UUID] = [:]
    private var outdoorKeyByAID: [UInt64: String] = [:]

    public init(
        pairingStore: HAPPairingStore,
        initialSnapshot: HAPDatabaseSnapshot
    ) {
        self.pairingStore = pairingStore
        self.snapshot = initialSnapshot
        _ = syncTopologyLocked(snapshot: initialSnapshot)
    }

    /// Formats a short Apple HAP UUID code without leading zeros (e.g. `0x0D -> "D"`).
    public static func shortUUID(_ code: UInt32) -> String {
        String(code, radix: 16, uppercase: true)
    }

    /// Strict `CFBooleanGetTypeID` JSON boolean check (``).
    public static func isJSONBoolean(_ value: Any) -> Bool {
        CFGetTypeID(value as AnyObject) == CFBooleanGetTypeID()
    }

    /// Extracts an integer value ONLY when the JSON value is a non-boolean, non-float integer (``).
    public static func strictJSONInt(_ value: Any) -> Int? {
        guard !isJSONBoolean(value),
              let num = value as? NSNumber,
              !CFNumberIsFloatType(num) else {
            return nil
        }
        let str = num.stringValue
        guard !str.isEmpty, str.count <= 20 else { return nil }
        let digits = str.hasPrefix("-") ? str.dropFirst() : Substring(str)
        guard !digits.isEmpty,
              digits.unicodeScalars.allSatisfy({ (0x30...0x39).contains($0.value) }) else {
            return nil
        }
        return Int(str)
    }

    /// Extracts an exact unsigned 64-bit integer ONLY when the JSON value is a non-boolean, non-float integer (``).
    public static func strictJSONUInt64(_ value: Any) -> UInt64? {
        guard !isJSONBoolean(value),
              let num = value as? NSNumber,
              !CFNumberIsFloatType(num) else {
            return nil
        }
        let str = num.stringValue
        guard !str.isEmpty,
              str.count <= 20,
              str.unicodeScalars.allSatisfy({ (0x30...0x39).contains($0.value) }) else {
            return nil
        }
        return UInt64(str)
    }

    /// Extracts a finite Double ONLY when the JSON value is a number (not a JSON boolean).
    public static func strictJSONDouble(_ value: Any) -> Double? {
        guard !isJSONBoolean(value), let num = value as? NSNumber else { return nil }
        let d = num.doubleValue
        return d.isFinite ? d : nil
    }

    /// Updates the live snapshot and bumps `c#` automatically if the exported topology changed.
    @discardableResult
    public func updateSnapshot(_ newSnapshot: HAPDatabaseSnapshot) -> (topologyChanged: Bool, newConfigurationNumber: UInt16) {
        lock.withLock {
            self.snapshot = newSnapshot
            return syncTopologyLocked(snapshot: newSnapshot)
        }
    }

    public func currentSnapshot() -> HAPDatabaseSnapshot {
        lock.withLock { snapshot }
    }

    public func aid(forUnitID id: UUID) -> UInt64? {
        lock.withLock { unitAIDByID[id] }
    }

    public func unitID(forAID aid: UInt64) -> UUID? {
        lock.withLock { unitIDByAID[aid] }
    }

    /// Returns all currently subscribed `(aid, iid, value)` pairs for a snapshot diff check.
    public func currentEventValues() -> [(aid: UInt64, iid: UInt64, isReachable: Bool, value: HAPJSONValue)] {
        lock.withLock {
            var entries: [(aid: UInt64, iid: UInt64, isReachable: Bool, value: HAPJSONValue)] = []
            for unit in snapshot.units {
                guard let aid = unitAIDByID[unit.id] else { continue }
                if unit.isPaired {
                    let activeVal: Int = (unit.power == true) ? 1 : 0
                    let currentStateVal: Int = unit.activityState.rawValue
                    let targetStateVal: Int = (unit.conservativeTargetMode ?? .cool).rawValue
                    let currentTempVal: Double = unit.indoorTempCelsius ?? 20.0
                    let thresholdVal: Double = unit.homeKitClampedSetpointCelsius
                    let faultVal: Int = (!unit.isReachable || unit.activeHardwareFaultCode != nil || unit.faultCode != nil) ? 1 : 0
                    entries.append((aid, 102, unit.isReachable, .int(activeVal)))
                    entries.append((aid, 103, unit.isReachable, .int(currentStateVal)))
                    entries.append((aid, 104, unit.isReachable, .int(targetStateVal)))
                    entries.append((aid, 105, unit.isReachable, .double(currentTempVal)))
                    entries.append((aid, 106, unit.isReachable, .double(thresholdVal)))
                    entries.append((aid, 107, unit.isReachable, .double(thresholdVal)))
                    entries.append((aid, 109, unit.isReachable, .int(faultVal)))
                } else {
                    let tempVal: Double = unit.indoorTempCelsius ?? 20.0
                    let faultVal: Int = (!unit.isReachable || unit.activeHardwareFaultCode != nil || unit.faultCode != nil) ? 1 : 0
                    entries.append((aid, 22, unit.isReachable, .double(tempVal)))
                    entries.append((aid, 23, unit.isReachable, .bool(unit.isReachable)))
                    entries.append((aid, 24, unit.isReachable, .int(faultVal)))
                }
            }
            for sensor in snapshot.outdoorSensors {
                guard let aid = outdoorAIDByGroupKey[sensor.groupKey] else { continue }
                let tempVal: Double = sensor.outdoorTempCelsius ?? 15.0
                let faultVal: Int = (!sensor.isReachable || sensor.hasFault) ? 1 : 0
                entries.append((aid, 22, sensor.isReachable, .double(tempVal)))
                entries.append((aid, 23, sensor.isReachable, .bool(sensor.isReachable)))
                entries.append((aid, 24, sensor.isReachable, .int(faultVal)))
            }
            return entries
        }
    }

    // MARK: - `GET /accessories`

    public func buildAccessoriesJSON() throws -> Data {
        let payload: [String: Any] = lock.withLock {
            let bridgeState = try? pairingStore.loadOrCreate()
            let displayUnitsByAID = bridgeState?.temperatureDisplayUnitsByAID ?? [:]

            var accessories: [[String: Any]] = []
            // 1. Bridge Accessory (`aid = 1`)
            accessories.append(buildBridgeAccessoryJSON())

            // 2. Indoor Unit Accessories (`aid >= 2`)
            for unit in snapshot.units {
                guard let aid = unitAIDByID[unit.id] else { continue }
                let serial = pairingStore.serialNumber(
                    forKey: "unit:\(unit.id.uuidString.lowercased())",
                    rawMacToAvoid: unit.airconId
                )
                let infoService = buildAccessoryInfoService(
                    name: unit.name,
                    model: "Indoor Split Unit",
                    serial: serial
                )
                let primaryService: [String: Any]
                if unit.isPaired {
                    let unitsPref = displayUnitsByAID["\(aid)"] ?? 0
                    primaryService = buildHeaterCoolerService(unit: unit, displayUnits: unitsPref)
                } else {
                    primaryService = buildTemperatureSensorService(
                        name: unit.name,
                        tempCelsius: unit.indoorTempCelsius ?? 20.0,
                        isReachable: unit.isReachable,
                        hasFault: unit.activeHardwareFaultCode != nil || unit.faultCode != nil
                    )
                }
                accessories.append([
                    "aid": aid,
                    "services": [infoService, primaryService]
                ])
            }

            // 3. Per-Condenser Outdoor Temperature Sensors (`aid >= 2`)
            for sensor in snapshot.outdoorSensors {
                guard let aid = outdoorAIDByGroupKey[sensor.groupKey] else { continue }
                let stabilizedName = bridgeState?.outdoorDisplayNamesByKey[sensor.groupKey] ?? sensor.defaultDisplayName
                let serial = pairingStore.serialNumber(forKey: "outdoor:\(sensor.groupKey)")
                let infoService = buildAccessoryInfoService(
                    name: stabilizedName,
                    model: "Outdoor Temperature Sensor",
                    serial: serial
                )
                let tempService = buildTemperatureSensorService(
                    name: stabilizedName,
                    tempCelsius: sensor.outdoorTempCelsius ?? 15.0,
                    isReachable: sensor.isReachable,
                    hasFault: sensor.hasFault
                )
                accessories.append([
                    "aid": aid,
                    "services": [infoService, tempService]
                ])
            }

            return ["accessories": accessories]
        }

        return try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    // MARK: - `GET /characteristics`

    public func handleGetCharacteristics(
        queryItems: [String: String],
        subscribedEVKeys: Set<String> = []
    ) throws -> (statusCode: Int, body: Data) {
        guard let idParam = queryItems["id"], !idParam.isEmpty else {
            return (400, Data())
        }
        let includeMeta = (queryItems["meta"] == "1")
        let includePerms = (queryItems["perms"] == "1")
        let includeType = (queryItems["type"] == "1")
        let includeEv = (queryItems["ev"] == "1")

        let pairs = idParam.split(separator: ",", omittingEmptySubsequences: false)
        guard (1...Self.maxCharacteristicsPerRequest).contains(pairs.count) else {
            return (400, Data())
        }

        var parsedTargets: [(aid: UInt64, iid: UInt64)] = []
        for pair in pairs {
            let parts = pair.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 2,
                  let aid = UInt64(parts[0]),
                  let iid = UInt64(parts[1]) else {
                return (400, Data())
            }
            parsedTargets.append((aid, iid))
        }

        var hasAnyFailure = false
        var responseItems: [[String: Any]] = []

        lock.withLock {
            for (aid, iid) in parsedTargets {
                let outcome = readCharacteristicLocked(
                    aid: aid,
                    iid: iid,
                    includeMeta: includeMeta,
                    includePerms: includePerms,
                    includeType: includeType,
                    includeEv: includeEv,
                    subscribedEVKeys: subscribedEVKeys
                )
                if outcome.status != 0 {
                    hasAnyFailure = true
                }
                responseItems.append(outcome.dict)
            }
        }

        if !hasAnyFailure {
            // Omit `"status"` when all items succeed (`200 OK`, specification).
            responseItems = responseItems.map { item in
                var copy = item
                copy.removeValue(forKey: "status")
                return copy
            }
            let body = try JSONSerialization.data(withJSONObject: ["characteristics": responseItems], options: [.sortedKeys, .withoutEscapingSlashes])
            return (200, body)
        } else {
            // `207 Multi-Status` includes `"status"` on every item and omits `"value"` on failed items.
            let body = try JSONSerialization.data(withJSONObject: ["characteristics": responseItems], options: [.sortedKeys, .withoutEscapingSlashes])
            return (207, body)
        }
    }

    // MARK: - `PUT /prepare`

    public func handlePutPrepare(body: Data) -> (statusCode: Int, body: Data, preparedWrite: HAPPreparedWrite?) {
        guard let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let ttlVal = obj["ttl"].flatMap({ Self.strictJSONInt($0) }),
              let pidVal = obj["pid"].flatMap({ Self.strictJSONUInt64($0) }),
              (1...600_000).contains(ttlVal), pidVal >= 1 else {
            let errBody = (try? JSONSerialization.data(withJSONObject: ["status": HAPStatusCode.invalidValueInWrite.rawValue])) ?? Data()
            return (200, errBody, nil)
        }
        let prepared = HAPPreparedWrite(
            pid: pidVal,
            expiresAt: ContinuousClock.now + .milliseconds(ttlVal)
        )
        let okBody = (try? JSONSerialization.data(withJSONObject: ["status": HAPStatusCode.success.rawValue])) ?? Data()
        return (200, okBody, prepared)
    }

    // MARK: - `PUT /characteristics`

    public func handlePutCharacteristics(
        body: Data,
        preparedWrite: inout HAPPreparedWrite?,
        subscribedEVKeys: inout Set<String>,
        onIdentify: @Sendable (UInt64) -> Void
    ) throws -> HAPCharacteristicsWriteOutput {
        guard let root = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let rawItems = root["characteristics"] as? [[String: Any]],
              (1...Self.maxCharacteristicsPerRequest).contains(rawItems.count) else {
            return HAPCharacteristicsWriteOutput(statusCode: 400, responseJSON: Data(), pendingCommands: [], eventNotifications: [])
        }

        // Strict integer aid/iid check upfront across every item.
        var parsedItems: [(raw: [String: Any], aid: UInt64, iid: UInt64)] = []
        parsedItems.reserveCapacity(rawItems.count)
        for item in rawItems {
            guard let aid = item["aid"].flatMap({ Self.strictJSONUInt64($0) }),
                  let iid = item["iid"].flatMap({ Self.strictJSONUInt64($0) }) else {
                return HAPCharacteristicsWriteOutput(statusCode: 400, responseJSON: Data(), pendingCommands: [], eventNotifications: [])
            }
            parsedItems.append((item, aid, iid))
        }

        // Timed write check (`PUT /prepare`, specification, ``)
        if let rawPID = root["pid"] {
            guard let pidVal = Self.strictJSONUInt64(rawPID),
                  pidVal >= 1,
                  let activePrepared = preparedWrite,
                  activePrepared.pid == pidVal,
                  ContinuousClock.now <= activePrepared.expiresAt else {
                preparedWrite = nil
                let failedAll: [[String: Any]] = parsedItems.map { entry in
                    ["aid": entry.aid, "iid": entry.iid, "status": HAPStatusCode.invalidValueInWrite.rawValue]
                }
                let json = try JSONSerialization.data(withJSONObject: ["characteristics": failedAll], options: [.sortedKeys])
                return HAPCharacteristicsWriteOutput(statusCode: 207, responseJSON: json, pendingCommands: [], eventNotifications: [])
            }
            preparedWrite = nil
        }

        var responseItems: [[String: Any]] = []
        var anyNonZeroStatus = false
        var anyReadRequested = false
        var pendingDisplayUnits: [UInt64: Int] = [:]
        var stagedDisplayEvents: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)] = []
        var stagedAcceptedValues: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)] = []
        var existingDisplayUnits = (try? pairingStore.loadOrCreate())?.temperatureDisplayUnitsByAID ?? [:]

        struct UnitAccumulator {
            var active: Bool?
            var targetState: ConservativeTargetMode?
            var heatingThreshold: Double?
            var coolingThreshold: Double?
            var iids: [UInt64] = []
        }
        var unitAccumulators: [UInt64: UnitAccumulator] = [:]
        var failedValueAIDs = Set<UInt64>()
        var roundedRollbackAIDs = Set<UInt64>()
        var hcValueIndicesByAID: [UInt64: [Int]] = [:]

        lock.withLock {
            for (raw, aid, iid) in parsedItems {
                let wantsRead = (raw["r"].map { Self.isJSONBoolean($0) && (($0 as? Bool) == true) } ?? false)
                if wantsRead { anyReadRequested = true }

                guard aid >= 1 else {
                    anyNonZeroStatus = true
                    responseItems.append(["aid": aid, "iid": iid, "status": HAPStatusCode.resourceDoesNotExist.rawValue])
                    continue
                }

                guard let descriptor = characteristicDescriptorLocked(aid: aid, iid: iid) else {
                    anyNonZeroStatus = true
                    if raw["value"] != nil { failedValueAIDs.insert(aid) }
                    responseItems.append(["aid": aid, "iid": iid, "status": HAPStatusCode.resourceDoesNotExist.rawValue])
                    continue
                }

                let hasEV = (raw["ev"] != nil)
                let hasValue = (raw["value"] != nil)
                guard hasEV || hasValue else {
                    anyNonZeroStatus = true
                    responseItems.append(["aid": aid, "iid": iid, "status": HAPStatusCode.invalidValueInWrite.rawValue])
                    continue
                }

                // 1. Validate `"ev"` first WITHOUT mutating subscribedEVKeys until `"value"` passes (``).
                var pendingEVChange: (key: String, enable: Bool)?
                if let rawEV = raw["ev"] {
                    guard Self.isJSONBoolean(rawEV), let evBool = rawEV as? Bool else {
                        anyNonZeroStatus = true
                        if hasValue { failedValueAIDs.insert(aid) }
                        responseItems.append(["aid": aid, "iid": iid, "status": HAPStatusCode.invalidValueInWrite.rawValue])
                        continue
                    }
                    guard descriptor.supportsEV else {
                        anyNonZeroStatus = true
                        if hasValue { failedValueAIDs.insert(aid) }
                        responseItems.append(["aid": aid, "iid": iid, "status": HAPStatusCode.notificationNotSupported.rawValue])
                        continue
                    }
                    pendingEVChange = ("\(aid).\(iid)", evBool)
                }

                // 2. If `"value"` is absent (`"ev"` only), apply subscription and succeed now!
                guard let rawValue = raw["value"] else {
                    if let pendingEVChange {
                        if pendingEVChange.enable {
                            subscribedEVKeys.insert(pendingEVChange.key)
                        } else {
                            subscribedEVKeys.remove(pendingEVChange.key)
                        }
                    }
                    var itemResp: [String: Any] = ["aid": aid, "iid": iid, "status": 0]
                    if wantsRead {
                        let readOutcome = readCharacteristicLocked(aid: aid, iid: iid, includeMeta: false, includePerms: false, includeType: false, includeEv: false)
                        if readOutcome.status == 0, let val = readOutcome.dict["value"] {
                            itemResp["value"] = val
                        } else {
                            itemResp["status"] = readOutcome.status
                            anyNonZeroStatus = true
                        }
                    }
                    responseItems.append(itemResp)
                    continue
                }

                // 3. `"value"` present: verify write permission (`-70404`)
                guard descriptor.supportsPW else {
                    anyNonZeroStatus = true
                    failedValueAIDs.insert(aid)
                    responseItems.append(["aid": aid, "iid": iid, "status": HAPStatusCode.readOnlyWrite.rawValue])
                    continue
                }

                // 4. Validate strict JSON type & bounds (``, `-70410`)
                if iid == 2 { // Identify (`"14"`, bool or 0/1)
                    let validIdentify: Bool
                    let triggerIdentify: Bool
                    if Self.isJSONBoolean(rawValue) {
                        validIdentify = true
                        triggerIdentify = (rawValue as? Bool) == true
                    } else if let n = Self.strictJSONInt(rawValue), n == 0 || n == 1 {
                        validIdentify = true
                        triggerIdentify = (n == 1)
                    } else {
                        validIdentify = false
                        triggerIdentify = false
                    }
                    guard validIdentify else {
                        anyNonZeroStatus = true
                        failedValueAIDs.insert(aid)
                        responseItems.append(["aid": aid, "iid": iid, "status": HAPStatusCode.invalidValueInWrite.rawValue])
                        continue
                    }
                    if let pendingEVChange {
                        if pendingEVChange.enable { subscribedEVKeys.insert(pendingEVChange.key) } else { subscribedEVKeys.remove(pendingEVChange.key) }
                    }
                    if triggerIdentify { onIdentify(aid) }
                    responseItems.append(["aid": aid, "iid": iid, "status": 0])
                    continue
                }

                if iid == 108 { // TemperatureDisplayUnits (`0` or `1`)
                    guard let unitsVal = Self.strictJSONInt(rawValue), unitsVal == 0 || unitsVal == 1 else {
                        anyNonZeroStatus = true
                        failedValueAIDs.insert(aid)
                        responseItems.append(["aid": aid, "iid": iid, "status": HAPStatusCode.invalidValueInWrite.rawValue])
                        continue
                    }
                    if let pendingEVChange {
                        if pendingEVChange.enable { subscribedEVKeys.insert(pendingEVChange.key) } else { subscribedEVKeys.remove(pendingEVChange.key) }
                    }
                    let aidKey = "\(aid)"
                    if (existingDisplayUnits[aidKey] ?? 0) != unitsVal {
                        existingDisplayUnits[aidKey] = unitsVal
                        pendingDisplayUnits[aid] = unitsVal
                        stagedDisplayEvents.append((aid, 108, .int(unitsVal)))
                    }
                    stagedAcceptedValues.append((aid, 108, .int(unitsVal)))
                    var itemResp: [String: Any] = ["aid": aid, "iid": iid, "status": 0]
                    if wantsRead { itemResp["value"] = unitsVal }
                    responseItems.append(itemResp)
                    continue
                }

                // Paired HeaterCooler controls (`102`, `104`, `106`, `107`)
                guard unitIDByAID[aid] != nil else {
                    anyNonZeroStatus = true
                    failedValueAIDs.insert(aid)
                    responseItems.append(["aid": aid, "iid": iid, "status": HAPStatusCode.resourceDoesNotExist.rawValue])
                    continue
                }

                var acc = unitAccumulators[aid] ?? UnitAccumulator()
                var validationStatus: Int = 0
                var readBackValue: Any?
                var acceptedJSONVal: HAPJSONValue?

                switch iid {
                case 102: // Active (uint8: 0 or 1, NOT JSON bool!)
                    guard let v = Self.strictJSONInt(rawValue), v == 0 || v == 1 else {
                        validationStatus = HAPStatusCode.invalidValueInWrite.rawValue
                        break
                    }
                    acc.active = (v == 1)
                    readBackValue = v
                    acceptedJSONVal = .int(v)
                case 104: // TargetHeaterCoolerState (uint8: 1 or 2)
                    guard let v = Self.strictJSONInt(rawValue), let mode = ConservativeTargetMode(rawValue: v) else {
                        validationStatus = HAPStatusCode.invalidValueInWrite.rawValue
                        break
                    }
                    acc.targetState = mode
                    readBackValue = v
                    acceptedJSONVal = .int(v)
                case 106: // CoolingThresholdTemperature (`18.0...30.0`)
                    guard let d = Self.strictJSONDouble(rawValue), (18.0...30.0).contains(d) else {
                        validationStatus = HAPStatusCode.invalidValueInWrite.rawValue
                        break
                    }
                    let rounded = (d * 2.0).rounded() / 2.0
                    acc.coolingThreshold = rounded
                    readBackValue = rounded
                    acceptedJSONVal = .double(d)
                    if abs(d - rounded) > 1e-9 {
                        roundedRollbackAIDs.insert(aid)
                    }
                case 107: // HeatingThresholdTemperature (`18.0...30.0`)
                    guard let d = Self.strictJSONDouble(rawValue), (18.0...30.0).contains(d) else {
                        validationStatus = HAPStatusCode.invalidValueInWrite.rawValue
                        break
                    }
                    let rounded = (d * 2.0).rounded() / 2.0
                    acc.heatingThreshold = rounded
                    readBackValue = rounded
                    acceptedJSONVal = .double(d)
                    if abs(d - rounded) > 1e-9 {
                        roundedRollbackAIDs.insert(aid)
                    }
                default:
                    validationStatus = HAPStatusCode.readOnlyWrite.rawValue
                }

                if validationStatus != 0 {
                    anyNonZeroStatus = true
                    failedValueAIDs.insert(aid)
                    responseItems.append(["aid": aid, "iid": iid, "status": validationStatus])
                } else {
                    if let pendingEVChange {
                        if pendingEVChange.enable { subscribedEVKeys.insert(pendingEVChange.key) } else { subscribedEVKeys.remove(pendingEVChange.key) }
                    }
                    if let acceptedJSONVal {
                        stagedAcceptedValues.append((aid, iid, acceptedJSONVal))
                    }
                    acc.iids.append(iid)
                    unitAccumulators[aid] = acc
                    let respIdx = responseItems.count
                    hcValueIndicesByAID[aid, default: []].append(respIdx)
                    var itemResp: [String: Any] = ["aid": aid, "iid": iid, "status": 0]
                    if wantsRead, let readBackValue {
                        itemResp["value"] = readBackValue
                    }
                    responseItems.append(itemResp)
                }
            }
        }

        // Persist changed iid == 108 display unit updates once outside database.lock (``).
        let committedDisplayUpdates = pendingDisplayUnits.filter { !failedValueAIDs.contains($0.key) }
        if !committedDisplayUpdates.isEmpty {
            _ = try? pairingStore.update { state in
                for (aid, unitsVal) in committedDisplayUpdates {
                    state.temperatureDisplayUnitsByAID["\(aid)"] = unitsVal
                }
            }
        }
        let immediateEvents = stagedDisplayEvents.filter { !failedValueAIDs.contains($0.aid) }

        // Convert accumulated per-aid updates into HAPUnitWriteCommands,
        // partitioning Active == 0 BEFORE Active == 1 / mode / temp.
        // Enforce per-aid non-OFF atomicity (``) while preserving unconditional Emergency OFF (``).
        var offCommands: [HAPUnitWriteCommand] = []
        var nonOffCommands: [HAPUnitWriteCommand] = []
        var rollbackAIDs: [UInt64] = []
        var offOnlyAIDs = Set<UInt64>()

        lock.withLock {
            for (aid, acc) in unitAccumulators {
                guard let unitID = unitIDByAID[aid] else { continue }
                if acc.active == false {
                    if acc.iids.count > 1 {
                        rollbackAIDs.append(aid)
                    }
                    offOnlyAIDs.insert(aid)
                    let cmd = HAPUnitWriteCommand(
                        unitID: unitID,
                        aid: aid,
                        isEmergencyOff: true,
                        intent: .homeKitComposite(
                            active: false,
                            targetState: nil,
                            heatingThreshold: nil,
                            coolingThreshold: nil
                        ),
                        requestedIIDs: [102]
                    )
                    offCommands.append(cmd)
                    continue
                }
                if failedValueAIDs.contains(aid) {
                    anyNonZeroStatus = true
                    for idx in hcValueIndicesByAID[aid] ?? [] {
                        responseItems[idx]["status"] = HAPStatusCode.serviceCommunicationFailure.rawValue
                        responseItems[idx].removeValue(forKey: "value")
                    }
                    rollbackAIDs.append(aid)
                    continue
                }
                if roundedRollbackAIDs.contains(aid) {
                    rollbackAIDs.append(aid)
                }
                let intent = ConservativeClimateIntent.homeKitComposite(
                    active: acc.active,
                    targetState: acc.targetState,
                    heatingThreshold: acc.heatingThreshold,
                    coolingThreshold: acc.coolingThreshold
                )
                let cmd = HAPUnitWriteCommand(
                    unitID: unitID,
                    aid: aid,
                    isEmergencyOff: false,
                    intent: intent,
                    requestedIIDs: acc.iids
                )
                nonOffCommands.append(cmd)
            }
        }

        let committedAcceptedValues = stagedAcceptedValues.filter { item in
            if failedValueAIDs.contains(item.aid) { return false }
            if offOnlyAIDs.contains(item.aid) && item.iid != 102 { return false }
            return true
        }

        let orderedCommands = offCommands + nonOffCommands

        // Note: if write commands exist, HAPBridgeServer will execute them via AppModel and update responseItems
        // if any unit rejects at the safety/transport layer (-70402 / -70404). If there are no commands
        // (e.g. only ev/Identify/displayUnits/validation errors), return HTTP response directly.
        if orderedCommands.isEmpty {
            if !anyNonZeroStatus && !anyReadRequested {
                return HAPCharacteristicsWriteOutput(statusCode: 204, responseJSON: nil, pendingCommands: [], eventNotifications: immediateEvents, rollbackAIDs: rollbackAIDs, acceptedValues: committedAcceptedValues)
            }
            let json = try JSONSerialization.data(withJSONObject: ["characteristics": responseItems], options: [.sortedKeys, .withoutEscapingSlashes])
            return HAPCharacteristicsWriteOutput(statusCode: 207, responseJSON: json, pendingCommands: [], eventNotifications: immediateEvents, rollbackAIDs: rollbackAIDs, acceptedValues: committedAcceptedValues)
        }

        let prelimJSON = try JSONSerialization.data(withJSONObject: ["characteristics": responseItems], options: [.sortedKeys, .withoutEscapingSlashes])
        return HAPCharacteristicsWriteOutput(
            statusCode: (!anyNonZeroStatus && !anyReadRequested) ? 204 : 207,
            responseJSON: (!anyNonZeroStatus && !anyReadRequested) ? nil : prelimJSON,
            pendingCommands: orderedCommands,
            eventNotifications: immediateEvents,
            rollbackAIDs: rollbackAIDs,
            acceptedValues: committedAcceptedValues
        )
    }

    /// Rebuilds final PUT `/characteristics` response after executing `HAPUnitWriteCommand`s,
    /// preserving any pre-execution validation/permission/EV errors alongside runtime command failures.
    public func finalizePutResponse(
        originalBody: Data,
        preliminaryResponseJSON: Data? = nil,
        commandErrorsByAID: [UInt64: Int]
    ) throws -> (statusCode: Int, body: Data?) {
        let root = (try? JSONSerialization.jsonObject(with: originalBody) as? [String: Any]) ?? [:]
        let rawItems = (root["characteristics"] as? [[String: Any]]) ?? []
        let prelimRoot = preliminaryResponseJSON.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
        let prelimItems = (prelimRoot?["characteristics"] as? [[String: Any]]) ?? []

        var anyFailure = !commandErrorsByAID.isEmpty
        var anyRead = false
        var finalItems: [[String: Any]] = []

        lock.withLock {
            for (idx, raw) in rawItems.enumerated() {
                let prelim = idx < prelimItems.count ? prelimItems[idx] : nil
                let prelimStatus = prelim?["status"] as? Int ?? 0
                let aid = raw["aid"].flatMap({ Self.strictJSONUInt64($0) }) ?? 0
                let iid = raw["iid"].flatMap({ Self.strictJSONUInt64($0) }) ?? 0
                let wantsRead = (raw["r"].map { Self.isJSONBoolean($0) && (($0 as? Bool) == true) } ?? false)
                if wantsRead { anyRead = true }

                if prelimStatus != 0 {
                    anyFailure = true
                    finalItems.append(["aid": aid, "iid": iid, "status": prelimStatus])
                    continue
                }

                if let errCode = commandErrorsByAID[aid], raw["value"] != nil, iid >= 100 && iid <= 107 {
                    anyFailure = true
                    finalItems.append(["aid": aid, "iid": iid, "status": errCode])
                    continue
                }
                var resp: [String: Any] = ["aid": aid, "iid": iid, "status": 0]
                if wantsRead {
                    let readOutcome = readCharacteristicLocked(aid: aid, iid: iid, includeMeta: false, includePerms: false, includeType: false, includeEv: false)
                    if readOutcome.status == 0, let val = readOutcome.dict["value"] {
                        resp["value"] = val
                    } else if readOutcome.status != 0 {
                        resp["status"] = readOutcome.status
                        anyFailure = true
                    }
                }
                finalItems.append(resp)
            }
        }

        if !anyFailure && !anyRead {
            return (204, nil)
        }
        let body = try JSONSerialization.data(withJSONObject: ["characteristics": finalItems], options: [.sortedKeys, .withoutEscapingSlashes])
        return (207, body)
    }

    // MARK: - Private Builders & Helpers

    private func syncTopologyLocked(snapshot: HAPDatabaseSnapshot) -> (Bool, UInt16) {
        var newUnitAID: [UUID: UInt64] = [:]
        var newOutdoorAID: [String: UInt64] = [:]
        var newUnitByAID: [UInt64: UUID] = [:]
        var newOutdoorByAID: [UInt64: String] = [:]
        var topologyParts: [String] = ["1:3E:2,3,4,5,6,7", "1:A2:9"]

        for unit in snapshot.units {
            if let aid = try? pairingStore.aid(forUnitID: unit.id) {
                newUnitAID[unit.id] = aid
                newUnitByAID[aid] = unit.id
                if unit.isPaired {
                    topologyParts.append("\(aid):BC:101,102,103,104,105,106,107,108,109:\(unit.name)")
                } else {
                    topologyParts.append("\(aid):8A:21,22,23,24:\(unit.name)")
                }
            }
        }
        var outdoorAIDs: [(String, UInt64, String)] = []
        for sensor in snapshot.outdoorSensors {
            if let aid = try? pairingStore.aid(forOutdoorGroupKey: sensor.groupKey) {
                newOutdoorAID[sensor.groupKey] = aid
                newOutdoorByAID[aid] = sensor.groupKey
                outdoorAIDs.append((sensor.groupKey, aid, sensor.defaultDisplayName))
            }
        }

        self.unitAIDByID = newUnitAID
        self.outdoorAIDByGroupKey = newOutdoorAID
        self.unitIDByAID = newUnitByAID
        self.outdoorKeyByAID = newOutdoorByAID

        var changed = false
        var newConfigNum: UInt16 = 1
        _ = try? pairingStore.update { state in
            for (gKey, _, defaultName) in outdoorAIDs where state.outdoorDisplayNamesByKey[gKey] == nil {
                state.outdoorDisplayNamesByKey[gKey] = defaultName
            }
            var fullParts = topologyParts
            for (gKey, aid, defaultName) in outdoorAIDs {
                let stabilized = state.outdoorDisplayNamesByKey[gKey] ?? defaultName
                fullParts.append("\(aid):8A:21,22,23,24:\(stabilized)")
            }
            let hashInput = fullParts.sorted().joined(separator: "|")
            let hashHex = SHA256.hash(data: Data(hashInput.utf8)).map { String(format: "%02x", $0) }.joined()
            if !state.lastExportedTopologyHash.isEmpty && state.lastExportedTopologyHash != hashHex {
                state.configurationNumber = (state.configurationNumber == UInt16.max) ? 1 : (state.configurationNumber + 1)
                changed = true
            }
            state.lastExportedTopologyHash = hashHex
            newConfigNum = state.configurationNumber
        }
        return (changed, newConfigNum)
    }

    private struct CharacteristicDescriptor {
        let format: String
        let perms: [String]
        let type: String
        let unit: String?
        let minValue: Double?
        let maxValue: Double?
        let minStep: Double?
        let validValues: [Int]?
        let supportsEV: Bool
        let supportsPW: Bool
        let isLiveTelemetry: Bool
    }

    private func characteristicDescriptorLocked(aid: UInt64, iid: UInt64) -> CharacteristicDescriptor? {
        if aid == 1 {
            switch iid {
            case 2: return CharacteristicDescriptor(format: "bool", perms: ["pw"], type: "14", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: true, isLiveTelemetry: false)
            case 3: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "20", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
            case 4: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "21", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
            case 5: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "23", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
            case 6: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "30", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
            case 7: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "52", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
            case 9: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "37", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
            default: return nil
            }
        }

        let isIndoor = unitIDByAID[aid] != nil
        let isOutdoor = outdoorKeyByAID[aid] != nil
        guard isIndoor || isOutdoor else { return nil }

        switch iid {
        case 2: return CharacteristicDescriptor(format: "bool", perms: ["pw"], type: "14", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: true, isLiveTelemetry: false)
        case 3: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "20", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
        case 4: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "21", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
        case 5: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "23", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
        case 6: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "30", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
        case 7: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "52", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
        default: break
        }

        if let uid = unitIDByAID[aid],
           let unit = snapshot.units.first(where: { $0.id == uid }),
           unit.isPaired {
            switch iid {
            case 101: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "23", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
            case 102: return CharacteristicDescriptor(format: "uint8", perms: ["pr", "pw", "ev"], type: "B0", unit: nil, minValue: 0, maxValue: 1, minStep: 1, validValues: [0, 1], supportsEV: true, supportsPW: true, isLiveTelemetry: true)
            case 103: return CharacteristicDescriptor(format: "uint8", perms: ["pr", "ev"], type: "B1", unit: nil, minValue: 0, maxValue: 3, minStep: 1, validValues: [0, 1, 2, 3], supportsEV: true, supportsPW: false, isLiveTelemetry: true)
            case 104: return CharacteristicDescriptor(format: "uint8", perms: ["pr", "pw", "ev"], type: "B2", unit: nil, minValue: 1, maxValue: 2, minStep: 1, validValues: [1, 2], supportsEV: true, supportsPW: true, isLiveTelemetry: true)
            case 105: return CharacteristicDescriptor(format: "float", perms: ["pr", "ev"], type: "11", unit: "celsius", minValue: -50.0, maxValue: 100.0, minStep: 0.1, validValues: nil, supportsEV: true, supportsPW: false, isLiveTelemetry: true)
            case 106: return CharacteristicDescriptor(format: "float", perms: ["pr", "pw", "ev"], type: "D", unit: "celsius", minValue: 18.0, maxValue: 30.0, minStep: 0.5, validValues: nil, supportsEV: true, supportsPW: true, isLiveTelemetry: true)
            case 107: return CharacteristicDescriptor(format: "float", perms: ["pr", "pw", "ev"], type: "12", unit: "celsius", minValue: 18.0, maxValue: 30.0, minStep: 0.5, validValues: nil, supportsEV: true, supportsPW: true, isLiveTelemetry: true)
            case 108: return CharacteristicDescriptor(format: "uint8", perms: ["pr", "pw", "ev"], type: "36", unit: nil, minValue: 0, maxValue: 1, minStep: 1, validValues: [0, 1], supportsEV: true, supportsPW: true, isLiveTelemetry: false)
            case 109: return CharacteristicDescriptor(format: "uint8", perms: ["pr", "ev"], type: "77", unit: nil, minValue: 0, maxValue: 1, minStep: 1, validValues: [0, 1], supportsEV: true, supportsPW: false, isLiveTelemetry: false)
            default: return nil
            }
        } else {
            switch iid {
            case 21: return CharacteristicDescriptor(format: "string", perms: ["pr"], type: "23", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: false, supportsPW: false, isLiveTelemetry: false)
            case 22: return CharacteristicDescriptor(format: "float", perms: ["pr", "ev"], type: "11", unit: "celsius", minValue: -50.0, maxValue: 100.0, minStep: 0.1, validValues: nil, supportsEV: true, supportsPW: false, isLiveTelemetry: true)
            case 23: return CharacteristicDescriptor(format: "bool", perms: ["pr", "ev"], type: "75", unit: nil, minValue: nil, maxValue: nil, minStep: nil, validValues: nil, supportsEV: true, supportsPW: false, isLiveTelemetry: false)
            case 24: return CharacteristicDescriptor(format: "uint8", perms: ["pr", "ev"], type: "77", unit: nil, minValue: 0, maxValue: 1, minStep: 1, validValues: [0, 1], supportsEV: true, supportsPW: false, isLiveTelemetry: false)
            default: return nil
            }
        }
    }

    private func readCharacteristicLocked(
        aid: UInt64,
        iid: UInt64,
        includeMeta: Bool,
        includePerms: Bool,
        includeType: Bool,
        includeEv: Bool,
        subscribedEVKeys: Set<String> = []
    ) -> (status: Int, dict: [String: Any]) {
        guard let desc = characteristicDescriptorLocked(aid: aid, iid: iid) else {
            return (HAPStatusCode.resourceDoesNotExist.rawValue, ["aid": aid, "iid": iid, "status": HAPStatusCode.resourceDoesNotExist.rawValue])
        }
        if iid == 2 { // Write-only Identify -> -70405
            return (HAPStatusCode.writeOnlyRead.rawValue, ["aid": aid, "iid": iid, "status": HAPStatusCode.writeOnlyRead.rawValue])
        }

        var value: Any?
        var reachableForLive = true

        if aid == 1 {
            switch iid {
            case 3: value = Self.bridgeManufacturer
            case 4: value = Self.bridgeModel
            case 5: value = Self.bridgeModel
            case 6: value = snapshot.bridgeSerial
            case 7: value = Self.bridgeFirmware
            case 9: value = Self.hapProtocolVersion
            default: break
            }
        } else if let uid = unitIDByAID[aid],
                  let unit = snapshot.units.first(where: { $0.id == uid }) {
            reachableForLive = unit.isReachable
            switch iid {
            case 3: value = Self.bridgeManufacturer
            case 4: value = "Indoor Split Unit"
            case 5, 21, 101: value = unit.name
            case 6: value = pairingStore.serialNumber(forKey: "unit:\(unit.id.uuidString.lowercased())", rawMacToAvoid: unit.airconId)
            case 7: value = Self.bridgeFirmware
            case 22, 105: value = unit.indoorTempCelsius
            case 23: value = unit.isReachable
            case 24, 109: value = (!unit.isReachable || unit.activeHardwareFaultCode != nil || unit.faultCode != nil) ? 1 : 0
            case 102: value = (unit.power == true) ? 1 : 0
            case 103: value = unit.activityState.rawValue
            case 104: value = (unit.conservativeTargetMode ?? .cool).rawValue
            case 106, 107: value = unit.homeKitClampedSetpointCelsius
            case 108:
                let state = try? pairingStore.loadOrCreate()
                value = state?.temperatureDisplayUnitsByAID["\(aid)"] ?? 0
            default: break
            }
        } else if let gKey = outdoorKeyByAID[aid],
                  let sensor = snapshot.outdoorSensors.first(where: { $0.groupKey == gKey }) {
            reachableForLive = sensor.isReachable
            let state = try? pairingStore.loadOrCreate()
            let stabilizedName = state?.outdoorDisplayNamesByKey[gKey] ?? sensor.defaultDisplayName
            switch iid {
            case 3: value = Self.bridgeManufacturer
            case 4: value = "Outdoor Temperature Sensor"
            case 5, 21: value = stabilizedName
            case 6: value = pairingStore.serialNumber(forKey: "outdoor:\(gKey)")
            case 7: value = Self.bridgeFirmware
            case 22: value = sensor.outdoorTempCelsius
            case 23: value = sensor.isReachable
            case 24: value = (!sensor.isReachable || sensor.hasFault) ? 1 : 0
            default: break
            }
        }

        if desc.isLiveTelemetry && (!reachableForLive || value == nil) {
            return (HAPStatusCode.serviceCommunicationFailure.rawValue, [
                "aid": aid,
                "iid": iid,
                "status": HAPStatusCode.serviceCommunicationFailure.rawValue
            ])
        }

        var dict: [String: Any] = [
            "aid": aid,
            "iid": iid,
            "status": 0
        ]
        if let value {
            dict["value"] = value
        }
        if includeMeta {
            dict["format"] = desc.format
            if let unit = desc.unit { dict["unit"] = unit }
            if let minV = desc.minValue { dict["minValue"] = minV }
            if let maxV = desc.maxValue { dict["maxValue"] = maxV }
            if let step = desc.minStep { dict["minStep"] = step }
            if let vv = desc.validValues { dict["valid-values"] = vv }
        }
        if includePerms { dict["perms"] = desc.perms }
        if includeType { dict["type"] = desc.type }
        if includeEv { dict["ev"] = subscribedEVKeys.contains("\(aid).\(iid)") }
        return (0, dict)
    }

    private func buildBridgeAccessoryJSON() -> [String: Any] {
        let infoService = buildAccessoryInfoService(
            name: Self.bridgeModel,
            model: Self.bridgeModel,
            serial: snapshot.bridgeSerial
        )
        let protoService: [String: Any] = [
            "iid": 8,
            "type": Self.shortUUID(0xA2),
            "characteristics": [
                [
                    "iid": 9,
                    "type": Self.shortUUID(0x37),
                    "format": "string",
                    "perms": ["pr"],
                    "value": Self.hapProtocolVersion
                ]
            ]
        ]
        return [
            "aid": 1,
            "services": [infoService, protoService]
        ]
    }

    private func buildAccessoryInfoService(name: String, model: String, serial: String) -> [String: Any] {
        [
            "iid": 1,
            "type": Self.shortUUID(0x3E),
            "characteristics": [
                [
                    "iid": 2,
                    "type": Self.shortUUID(0x14),
                    "format": "bool",
                    "perms": ["pw"]
                ],
                [
                    "iid": 3,
                    "type": Self.shortUUID(0x20),
                    "format": "string",
                    "perms": ["pr"],
                    "value": Self.bridgeManufacturer
                ],
                [
                    "iid": 4,
                    "type": Self.shortUUID(0x21),
                    "format": "string",
                    "perms": ["pr"],
                    "value": model
                ],
                [
                    "iid": 5,
                    "type": Self.shortUUID(0x23),
                    "format": "string",
                    "perms": ["pr"],
                    "value": name
                ],
                [
                    "iid": 6,
                    "type": Self.shortUUID(0x30),
                    "format": "string",
                    "perms": ["pr"],
                    "value": serial
                ],
                [
                    "iid": 7,
                    "type": Self.shortUUID(0x52),
                    "format": "string",
                    "perms": ["pr"],
                    "value": Self.bridgeFirmware
                ]
            ]
        ]
    }

    private func buildTemperatureSensorService(
        name: String,
        tempCelsius: Double,
        isReachable: Bool,
        hasFault: Bool
    ) -> [String: Any] {
        [
            "iid": 20,
            "type": Self.shortUUID(0x8A),
            "primary": true,
            "characteristics": [
                [
                    "iid": 21,
                    "type": Self.shortUUID(0x23),
                    "format": "string",
                    "perms": ["pr"],
                    "value": name
                ],
                [
                    "iid": 22,
                    "type": Self.shortUUID(0x11),
                    "format": "float",
                    "perms": ["pr", "ev"],
                    "unit": "celsius",
                    "minValue": -50.0,
                    "maxValue": 100.0,
                    "minStep": 0.1,
                    "value": tempCelsius
                ],
                [
                    "iid": 23,
                    "type": Self.shortUUID(0x75),
                    "format": "bool",
                    "perms": ["pr", "ev"],
                    "value": isReachable
                ],
                [
                    "iid": 24,
                    "type": Self.shortUUID(0x77),
                    "format": "uint8",
                    "perms": ["pr", "ev"],
                    "minValue": 0,
                    "maxValue": 1,
                    "minStep": 1,
                    "valid-values": [0, 1],
                    "value": hasFault ? 1 : 0
                ]
            ]
        ]
    }

    private func buildHeaterCoolerService(unit: ConservativeUnitStatus, displayUnits: Int) -> [String: Any] {
        let activeVal: Int = (unit.power == true) ? 1 : 0
        let currentState: Int = unit.activityState.rawValue
        let targetState: Int = (unit.conservativeTargetMode ?? .cool).rawValue
        let currentTemp: Double = unit.indoorTempCelsius ?? 20.0
        let setpoint: Double = unit.homeKitClampedSetpointCelsius
        let faultVal: Int = (!unit.isReachable || unit.activeHardwareFaultCode != nil || unit.faultCode != nil) ? 1 : 0

        return [
            "iid": 100,
            "type": Self.shortUUID(0xBC),
            "primary": true,
            "characteristics": [
                [
                    "iid": 101,
                    "type": Self.shortUUID(0x23),
                    "format": "string",
                    "perms": ["pr"],
                    "value": unit.name
                ],
                [
                    "iid": 102,
                    "type": Self.shortUUID(0xB0),
                    "format": "uint8",
                    "perms": ["pr", "pw", "ev"],
                    "minValue": 0,
                    "maxValue": 1,
                    "minStep": 1,
                    "valid-values": [0, 1],
                    "value": activeVal
                ],
                [
                    "iid": 103,
                    "type": Self.shortUUID(0xB1),
                    "format": "uint8",
                    "perms": ["pr", "ev"],
                    "minValue": 0,
                    "maxValue": 3,
                    "minStep": 1,
                    "valid-values": [0, 1, 2, 3],
                    "value": currentState
                ],
                [
                    "iid": 104,
                    "type": Self.shortUUID(0xB2),
                    "format": "uint8",
                    "perms": ["pr", "pw", "ev"],
                    "minValue": 1,
                    "maxValue": 2,
                    "minStep": 1,
                    "valid-values": [1, 2],
                    "value": targetState
                ],
                [
                    "iid": 105,
                    "type": Self.shortUUID(0x11),
                    "format": "float",
                    "perms": ["pr", "ev"],
                    "unit": "celsius",
                    "minValue": -50.0,
                    "maxValue": 100.0,
                    "minStep": 0.1,
                    "value": currentTemp
                ],
                [
                    "iid": 106,
                    "type": Self.shortUUID(0x0D),
                    "format": "float",
                    "perms": ["pr", "pw", "ev"],
                    "unit": "celsius",
                    "minValue": 18.0,
                    "maxValue": 30.0,
                    "minStep": 0.5,
                    "value": setpoint
                ],
                [
                    "iid": 107,
                    "type": Self.shortUUID(0x12),
                    "format": "float",
                    "perms": ["pr", "pw", "ev"],
                    "unit": "celsius",
                    "minValue": 18.0,
                    "maxValue": 30.0,
                    "minStep": 0.5,
                    "value": setpoint
                ],
                [
                    "iid": 108,
                    "type": Self.shortUUID(0x36),
                    "format": "uint8",
                    "perms": ["pr", "pw", "ev"],
                    "minValue": 0,
                    "maxValue": 1,
                    "minStep": 1,
                    "valid-values": [0, 1],
                    "value": displayUnits
                ],
                [
                    "iid": 109,
                    "type": Self.shortUUID(0x77),
                    "format": "uint8",
                    "perms": ["pr", "ev"],
                    "minValue": 0,
                    "maxValue": 1,
                    "minStep": 1,
                    "valid-values": [0, 1],
                    "value": faultVal
                ]
            ]
        ]
    }
}
