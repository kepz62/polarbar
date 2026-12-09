// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// UnitCommandPayloads.swift — Codable WF-RAC Beaver JSON Envelopes & UnitSnapshot
//
// Defines the root POST `/beaver/command/<command>` request wrapper, command-
// specific `contents` payloads, resilient response decoders (including
// `UnitCommandAckResponse` for string/empty-object acks), and `UnitSnapshot`.
// ============================================================================

import Foundation

/// Root JSON request envelope sent to `POST /beaver/command/<command>`.
public struct UnitCommandRequest<Contents: Encodable & Sendable>: Encodable, Sendable {
    public let apiVer: String
    public let command: String
    public let deviceId: String
    public let operatorId: String
    public let opemode: Int?
    public let timestamp: Int
    public let contents: Contents

    public init(
        apiVer: String = "1.0",
        command: String,
        deviceId: String,
        operatorId: String,
        opemode: Int? = nil,
        timestamp: Int,
        contents: Contents
    ) {
        self.apiVer = apiVer
        self.command = command
        self.deviceId = deviceId
        self.operatorId = operatorId
        self.opemode = opemode
        self.timestamp = timestamp
        self.contents = contents
    }
}

public struct EmptyContents: Codable, Sendable, Equatable {
    public init() {}
}

public struct GetAirconStatContents: Codable, Sendable, Equatable {
    public let airconId: String?

    public init(airconId: String?) {
        self.airconId = airconId
    }
}

public struct UpdateAccountInfoContents: Codable, Sendable, Equatable {
    public let accountId: String
    public let airconId: String
    public let remote: Int
    public let timezone: String

    public init(accountId: String, airconId: String, remote: Int = 0, timezone: String) {
        self.accountId = accountId
        self.airconId = airconId
        self.remote = remote
        self.timezone = timezone
    }
}

public struct DeleteAccountInfoContents: Codable, Sendable, Equatable {
    public let accountId: String
    public let airconId: String

    public init(accountId: String, airconId: String) {
        self.accountId = accountId
        self.airconId = airconId
    }
}

public struct SetAirconStatContents: Codable, Sendable, Equatable {
    public let airconId: String
    public let airconStat: String

    public init(airconId: String, airconStat: String) {
        self.airconId = airconId
        self.airconStat = airconStat
    }
}

public struct UnitCommandResponse<Contents: Decodable & Sendable>: Decodable, Sendable {
    public let command: String?
    public let apiVer: String?
    public let result: Int
    public let contents: Contents?
}

/// Resilient acknowledgment decoder for `updateAccountInfo` / `deleteAccountInfo`
/// whose `"contents"` field may arrive as `""`, `{}`, or be omitted entirely.
public struct UnitCommandAckResponse: Decodable, Sendable, Equatable {
    public let command: String?
    public let apiVer: String?
    public let result: Int

    public init(command: String? = nil, apiVer: String? = nil, result: Int) {
        self.command = command
        self.apiVer = apiVer
        self.result = result
    }
}

public struct DeviceInfoContents: Codable, Sendable, Equatable {
    public let airconId: String
    public let macAddress: String?
    public let apMode: Int?
}

public struct FirmwareVersion: Codable, Sendable, Equatable {
    public let firmVer: String?
}

public struct AirconStatContents: Codable, Sendable, Equatable {
    public let airconId: String?
    public let airconStat: String?
    public let logStat: Int?
    public let updatedBy: String?
    public let expires: Int?
    public let ledStat: Int?
    public let autoHeating: Int?
    public let highTemp: String?
    public let lowTemp: String?
    public let wireless: FirmwareVersion?
    public let mcu: FirmwareVersion?
    public let timezone: String?
    public let remoteList: [String]?
    public let numOfAccount: Int?
    public let firmType: String?

    private enum CodingKeys: String, CodingKey {
        case airconId, airconStat, logStat, updatedBy, expires, ledStat
        case autoHeating, highTemp, lowTemp, wireless, mcu, timezone
        case remoteList, numOfAccount, firmType
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.airconId = try c.decodeIfPresent(String.self, forKey: .airconId)
        self.airconStat = try c.decodeIfPresent(String.self, forKey: .airconStat)
        self.updatedBy = try c.decodeIfPresent(String.self, forKey: .updatedBy)
        self.expires = try c.decodeIfPresent(Int.self, forKey: .expires)
        self.timezone = try c.decodeIfPresent(String.self, forKey: .timezone)
        if let strictRemotes = try? c.decodeIfPresent([String].self, forKey: .remoteList) {
            self.remoteList = strictRemotes
        } else if let nullableRemotes = try? c.decodeIfPresent([String?].self, forKey: .remoteList) {
            self.remoteList = nullableRemotes.map { $0 ?? "" }
        } else {
            self.remoteList = nil
        }
        self.numOfAccount = try c.decodeIfPresent(Int.self, forKey: .numOfAccount)
        self.firmType = try c.decodeIfPresent(String.self, forKey: .firmType)

        // Fault-tolerant decoding for optional/non-essential firmware metadata (``).
        self.logStat = try? c.decodeIfPresent(Int.self, forKey: .logStat)
        self.ledStat = try? c.decodeIfPresent(Int.self, forKey: .ledStat)
        if let intAuto = try? c.decodeIfPresent(Int.self, forKey: .autoHeating) {
            self.autoHeating = intAuto
        } else if let boolAuto = try? c.decodeIfPresent(Bool.self, forKey: .autoHeating) {
            self.autoHeating = boolAuto ? 1 : 0
        } else {
            self.autoHeating = nil
        }
        if let sHigh = try? c.decodeIfPresent(String.self, forKey: .highTemp) {
            self.highTemp = sHigh
        } else if let dHigh = try? c.decodeIfPresent(Double.self, forKey: .highTemp) {
            self.highTemp = String(dHigh)
        } else {
            self.highTemp = nil
        }
        if let sLow = try? c.decodeIfPresent(String.self, forKey: .lowTemp) {
            self.lowTemp = sLow
        } else if let dLow = try? c.decodeIfPresent(Double.self, forKey: .lowTemp) {
            self.lowTemp = String(dLow)
        } else {
            self.lowTemp = nil
        }
        self.wireless = try? c.decodeIfPresent(FirmwareVersion.self, forKey: .wireless)
        self.mcu = try? c.decodeIfPresent(FirmwareVersion.self, forKey: .mcu)
    }
}

public struct SetAirconStatEchoContents: Codable, Sendable, Equatable {
    public let airconId: String?
    public let airconStat: String?
}

/// Point-in-time decoded state and pairing/lock metadata returned by `UnitClient`.
public struct UnitSnapshot: Sendable, Equatable {
    public var state: ACState
    public var airconId: String
    public var wirelessFirmVer: String?
    public var mcuFirmVer: String?
    public var firmType: String?
    public var timezone: String?
    public var remoteList: [String]
    public var numOfAccount: Int
    public var isPaired: Bool
    /// `true` when the connector shares a single hardware account slot across all controllers
    /// (so pairing is never blocked by `numOfAccount >= 4` and unpairing is strictly local).
    public var usesSharedAccountSlot: Bool
    public var expires: Int
    public var lockedForSeconds: Int
    public var updatedBy: String?
    public var usedScheme: String
    public var fetchedAt: Date

    public init(
        state: ACState,
        airconId: String,
        wirelessFirmVer: String? = nil,
        mcuFirmVer: String? = nil,
        firmType: String? = nil,
        timezone: String? = nil,
        remoteList: [String] = [],
        numOfAccount: Int = 0,
        isPaired: Bool = false,
        usesSharedAccountSlot: Bool = false,
        expires: Int = 0,
        lockedForSeconds: Int = 0,
        updatedBy: String? = nil,
        usedScheme: String = "https",
        fetchedAt: Date = Date()
    ) {
        self.state = state
        self.airconId = airconId
        self.wirelessFirmVer = wirelessFirmVer
        self.mcuFirmVer = mcuFirmVer
        self.firmType = firmType
        self.timezone = timezone
        self.remoteList = remoteList
        self.numOfAccount = numOfAccount
        self.isPaired = isPaired
        self.usesSharedAccountSlot = usesSharedAccountSlot
        self.expires = expires
        self.lockedForSeconds = lockedForSeconds
        self.updatedBy = updatedBy
        self.usedScheme = usedScheme
        self.fetchedAt = fetchedAt
    }
}
