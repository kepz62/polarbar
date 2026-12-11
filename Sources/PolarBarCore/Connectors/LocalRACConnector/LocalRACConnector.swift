// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// LocalRACConnector.swift — Modular Local Port-51443 Split-AC Connector
//
// Encapsulates device-specific capability derivation, serialized session actor
// creation (`UnitClient`), and hybrid Bonjour + subnet LAN discovery
// (`NetworkDiscoveryService`) for port-51443 split air conditioner Wi-Fi modules.
// ============================================================================

import Foundation

/// Built-in modular connector for compatible local port-51443 split-AC Wi-Fi modules.
public struct LocalRACConnector: ACDeviceConnector, Sendable {
    public static let connectorIdentifier = "local-rac"

    public let id: String = Self.connectorIdentifier
    public let displayName: String = "Local Split-AC Wi-Fi Module (Port 51443)"
    public let defaultPort: Int = 51443
    public let defaultScheme: String = "https"
    public let pairingModel: ACPairingModel = .slotBased(maxSlots: 4)

    public init() {}

    /// Translates protocol `modelNr` / `modelNrRaw` hardware flags into generic `ACUnitCapabilities`.
    ///
    /// - `modelNr == 0` (entry-level wall units, ducted `SRR`, ceiling cassettes `FDTC`) or
    ///   single-axis bit `(modelNrRaw & 0x40) != 0` report `horizontalVaneCount = 0`,
    ///   `supports3DAuto = false`, and `supportsSelfClean = false`.
    /// - `modelNr == 1` or `2` without bit `0x40` support dual-axis louvers, `3D Auto`, and `Self-Clean`.
    /// - `Vacant` property envelope is supported exclusively on `modelNr == 1`.
    public func capabilities(for state: ACState?) -> ACUnitCapabilities {
        guard let state else {
            return ACUnitCapabilities(pairingModel: pairingModel)
        }
        let isSingleAxisFlag = (state.modelNrRaw & 0x40) != 0
        let supportsHorizontal = state.hasLeftRightVane && (state.modelNr != 0) && !isSingleAxisFlag
        let supportsSelfClean = (state.modelNr == 1 || state.modelNr == 2) && !isSingleAxisFlag
        let supportsVacant = (state.modelNr == 1) && !isSingleAxisFlag
        let activeModeSupports3D = state.mode.supports3DAuto && supportsHorizontal

        return ACUnitCapabilities(
            supportedModes: ACMode.uiOrder,
            supportedFanSpeeds: FanSpeed.allCases,
            verticalVaneCount: 4,
            horizontalVaneCount: supportsHorizontal ? 7 : 0,
            supports3DAuto: activeModeSupports3D,
            supportsSelfClean: supportsSelfClean,
            supportsFrostProtection: true,
            supportsVacantMode: supportsVacant,
            pairingModel: pairingModel,
            hasWriteLeaseLock: true,
            reportsCycleEnergy: state.runCycleKWh != nil,
            reportsOutdoorTemp: state.outdoorTemp != nil
        )
    }

    public func makeSession(
        config: ACUnitConfig,
        operatorId: String,
        deviceId: String,
        initiallyPaired: Bool = false,
        initialOwnLockUntil: Int? = nil,
        transport: UnitHTTPTransportProtocol? = nil,
        pinStore: TLSPinStore? = nil,
        knownPairedAirconIDsProvider: (@Sendable () -> Set<String>)? = nil,
        minInterval: Duration? = nil,
        nowProvider: @escaping @Sendable () -> Date = { Date() },
        onOwnLockUpdated: (@Sendable (Int, String, String, Int) -> Void)? = nil,
        logger: DiagnosticLogger = .shared
    ) -> any ACUnitSessionProtocol {
        UnitClient(
            config: config,
            operatorId: operatorId,
            deviceId: deviceId,
            initiallyPaired: initiallyPaired,
            initialOwnLockUntil: initialOwnLockUntil,
            transport: transport ?? UnitHTTPTransport(pinStore: pinStore, logger: logger),
            pinStore: pinStore,
            knownPairedAirconIDsProvider: knownPairedAirconIDsProvider,
            minInterval: minInterval ?? .milliseconds(1100),
            nowProvider: nowProvider,
            onOwnLockUpdated: onOwnLockUpdated,
            logger: logger
        )
    }

    public func discoverDevices(
        excludedReachableHosts: Set<String> = [],
        customSubnetPrefix: String? = nil,
        port: Int? = nil,
        pinStore: TLSPinStore? = nil,
        logger: DiagnosticLogger = .shared
    ) async -> [DiscoveredDevice] {
        let service = NetworkDiscoveryService(logger: logger, pinStore: pinStore)
        return await service.discoverAll(
            excludedReachableHosts: excludedReachableHosts,
            customSubnetPrefix: customSubnetPrefix,
            port: port ?? defaultPort
        )
    }

    public var sourceAttributions: [SourceAttribution] {
        [
            SourceAttribution(
                id: "mitsubishi-wf-rac-integration",
                category: .protocolAndFirmware,
                title: "Mitsubishi-WF-RAC-Integration",
                authorsOrIssuer: "jeatheak · blues-sechseck & Contributors",
                licenseOrKindBadge: "MIT",
                summaryLocalizationKey: "about.source.wfrac.summary",
                links: [
                    SourceAttributionLink(
                        label: "blues-sechseck/Mitsubishi-WF-RAC-Integration",
                        url: URL(string: "https://github.com/blues-sechseck/Mitsubishi-WF-RAC-Integration")!
                    ),
                    SourceAttributionLink(
                        label: "jeatheak/Mitsubishi-WF-RAC-Integration",
                        url: URL(string: "https://github.com/jeatheak/Mitsubishi-WF-RAC-Integration")!
                    )
                ]
            ),
            SourceAttribution(
                id: "mhi-ac-ctrl",
                category: .protocolAndFirmware,
                title: "MHI-AC-Ctrl",
                authorsOrIssuer: "absalom-muc & Contributors",
                licenseOrKindBadge: "MIT",
                summaryLocalizationKey: "about.source.mhi_ac_ctrl.summary",
                links: [
                    SourceAttributionLink(
                        label: "absalom-muc/MHI-AC-Ctrl",
                        url: URL(string: "https://github.com/absalom-muc/MHI-AC-Ctrl")!
                    )
                ]
            ),
            SourceAttribution(
                id: "iobroker-openhab-wfrac",
                category: .protocolAndFirmware,
                title: "ioBroker.mhi-wfrac & openHAB Smart M-Air Communities",
                authorsOrIssuer: "hacki11 · openHAB Contributors",
                licenseOrKindBadge: "OSS",
                summaryLocalizationKey: "about.source.iobroker_openhab.summary",
                links: [
                    SourceAttributionLink(
                        label: "hacki11/ioBroker.mhi-wfrac",
                        url: URL(string: "https://github.com/hacki11/ioBroker.mhi-wfrac")!
                    ),
                    SourceAttributionLink(
                        label: "openhab/openhab-addons",
                        url: URL(string: "https://github.com/openhab/openhab-addons")!
                    )
                ]
            ),
            SourceAttribution(
                id: "published-hvac-technical-manuals",
                category: .hardwareAndSafety,
                title: "SRK-T-250/255/329/359 · SCM-T-264/307 · RKW502A200* / RKZ012A106*",
                authorsOrIssuer: "MHI Thermal Systems · MHIAE · S-Klima",
                licenseOrKindBadge: "Tech Docs",
                summaryLocalizationKey: "about.source.manuals.summary",
                links: [
                    SourceAttributionLink(
                        label: "mhi-mth.co.jp",
                        url: URL(string: "https://www.mhi-mth.co.jp/en/products/detail/room_air-conditioner.html")!
                    ),
                    SourceAttributionLink(
                        label: "mhiae.com",
                        url: URL(string: "https://mhiae.com/")!
                    ),
                    SourceAttributionLink(
                        label: "s-klima.de",
                        url: URL(string: "https://www.s-klima.de/")!
                    )
                ]
            )
        ]
    }
}
