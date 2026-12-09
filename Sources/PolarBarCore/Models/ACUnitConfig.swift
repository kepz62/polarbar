// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ACUnitConfig.swift — Persistent Air Conditioner Endpoint Configuration
//
// Defines the human-editable configuration model for a single compatible split-AC
// indoor unit stored inside config.json.
//
// Design Notes:
//   - Zero hardcoded personal LAN defaults: v2.0 removed static defaultUnits.
//     First-run setup starts empty and relies on NetworkDiscoveryService or
//     manual entry in Settings/Onboarding.
//   - Strict decode-time validation (``): validates `host`, `port`, and
//     `scheme` via `EndpointSecurityValidator` so crafted config files fail
//     non-destructively rather than smuggling headers/requests.
// ============================================================================

import Foundation

/// Persisted configuration for a single compatible split-AC WF-RAC unit.
public struct ACUnitConfig: Identifiable, Codable, Equatable, Sendable {
    /// Stable local identifier used by SwiftUI lists and AppModel dictionaries.
    public var id: UUID

    /// User-facing room or unit name (e.g., "Wohnzimmer").
    public var name: String

    /// IPv4 address or local hostname of the WF-RAC Wi-Fi module.
    public var host: String

    /// TCP port of the embedded WF-RAC HTTP/HTTPS server (default `51443`).
    public var port: Int

    /// Transport scheme (`"https"` preferred for firmware 025; `"http"` explicit-only).
    public var scheme: String

    /// 12-hex hardware MAC / `airconId` discovered via `getDeviceInfo`.
    /// Used to survive DHCP IP drift when rediscovered on the LAN.
    public var airconId: String

    /// IANA timezone identifier sent during `updateAccountInfo` pairing.
    public var timezone: String

    /// Multi-Split condenser group identifier. Units sharing any group ID other
    /// than `"standalone"` share a single 2-pipe reversing valve and must
    /// operate in compatible refrigerant cycle directions when powered ON.
    public var outdoorGroupID: String

    /// Modular connector identifier selecting the `ACDeviceConnector` protocol driver.
    public var connectorID: String

    /// Normalized case-insensitive condenser group key (`"main"` if empty).
    public var normalizedOutdoorGroupID: String {
        let trimmed = outdoorGroupID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return trimmed.isEmpty ? "main" : trimmed
    }

    /// Returns `true` if this unit operates on a dedicated standalone condenser.
    public var isStandaloneGroup: Bool {
        normalizedOutdoorGroupID == "standalone"
    }

    /// Creates an `ACUnitConfig` resolving default port and scheme from `ACConnectorRegistry`.
    public init(
        id: UUID = UUID(),
        name: String,
        host: String,
        port: Int? = nil,
        scheme: String? = nil,
        airconId: String = "",
        timezone: String = TimeZone.current.identifier,
        outdoorGroupID: String = "main",
        connectorID: String = ACConnectorRegistry.defaultConnectorID
    ) {
        let cleanConnector = EndpointSecurityValidator.sanitizeDisplayLabel(connectorID).lowercased()
        let resolvedConnectorID = cleanConnector.isEmpty ? ACConnectorRegistry.defaultConnectorID : cleanConnector
        let connector = ACConnectorRegistry.shared.connector(for: resolvedConnectorID)
        self.id = id
        self.host = host
        let cleanName = EndpointSecurityValidator.sanitizeDisplayLabel(name)
        self.name = cleanName.isEmpty ? host : cleanName
        self.port = port ?? connector.defaultPort
        self.scheme = scheme ?? connector.defaultScheme
        self.airconId = airconId
        self.timezone = timezone
        let cleanGroup = EndpointSecurityValidator.sanitizeDisplayLabel(outdoorGroupID)
        self.outdoorGroupID = cleanGroup.isEmpty ? "main" : cleanGroup
        self.connectorID = resolvedConnectorID
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case host
        case port
        case scheme
        case airconId
        case timezone
        case outdoorGroupID
        case connectorID
    }

    /// Decodes and validates a unit config while allowing omitted optional fields in hand-edited JSON.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        let rawName = try container.decode(String.self, forKey: .name)

        let decodedHost = try container.decode(String.self, forKey: .host)
        do {
            self.host = try EndpointSecurityValidator.validateHost(decodedHost)
        } catch {
            throw DecodingError.dataCorruptedError(
                forKey: .host,
                in: container,
                debugDescription: error.localizedDescription
            )
        }
        let cleanName = EndpointSecurityValidator.sanitizeDisplayLabel(rawName)
        self.name = cleanName.isEmpty ? self.host : cleanName

        let rawConnector = try container.decodeIfPresent(String.self, forKey: .connectorID) ?? ""
        let cleanConnector = EndpointSecurityValidator.sanitizeDisplayLabel(rawConnector).lowercased()
        let resolvedConnectorID = cleanConnector.isEmpty ? ACConnectorRegistry.defaultConnectorID : cleanConnector
        self.connectorID = resolvedConnectorID
        let connector = ACConnectorRegistry.shared.connector(for: resolvedConnectorID)

        let decodedPort = try container.decodeIfPresent(Int.self, forKey: .port) ?? connector.defaultPort
        do {
            try EndpointSecurityValidator.validatePort(decodedPort)
            self.port = decodedPort
        } catch {
            throw DecodingError.dataCorruptedError(
                forKey: .port,
                in: container,
                debugDescription: error.localizedDescription
            )
        }

        let rawScheme = try container.decodeIfPresent(String.self, forKey: .scheme) ?? connector.defaultScheme
        do {
            self.scheme = try EndpointSecurityValidator.validateScheme(rawScheme)
        } catch {
            throw DecodingError.dataCorruptedError(
                forKey: .scheme,
                in: container,
                debugDescription: error.localizedDescription
            )
        }

        let rawAirconId = try container.decodeIfPresent(String.self, forKey: .airconId) ?? ""
        if rawAirconId.isEmpty {
            self.airconId = ""
        } else {
            do {
                self.airconId = try EndpointSecurityValidator.validateAirconId(rawAirconId)
            } catch {
                throw DecodingError.dataCorruptedError(
                    forKey: .airconId,
                    in: container,
                    debugDescription: error.localizedDescription
                )
            }
        }

        let rawTimezone = try container.decodeIfPresent(String.self, forKey: .timezone) ?? TimeZone.current.identifier
        do {
            self.timezone = try EndpointSecurityValidator.validateTimezone(rawTimezone)
        } catch {
            throw DecodingError.dataCorruptedError(
                forKey: .timezone,
                in: container,
                debugDescription: error.localizedDescription
            )
        }
        let rawGroup = try container.decodeIfPresent(String.self, forKey: .outdoorGroupID) ?? ""
        let cleanGroup = EndpointSecurityValidator.sanitizeDisplayLabel(rawGroup)
        self.outdoorGroupID = cleanGroup.isEmpty ? "main" : cleanGroup
    }
}
