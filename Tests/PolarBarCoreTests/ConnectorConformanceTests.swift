// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ConnectorConformanceTests.swift — Reusable ACDeviceConnector Contract Suite
//
// Provides `ConnectorConformanceHarness` so both built-in and community-contributed
// `ACDeviceConnector` implementations can verify:
//   - Valid connector metadata, default port/scheme, and capability invariants
//   - Per-unit actor serialization & state-mutation consistency
//   - Emergency power-OFF priority
// Also verifies AC-system generalizations:
//   - `modelNr == 0` entry-level/ducted/cassette capabilities & unused `c[11]` safety
//   - Custom RFC-1918 `/24` IoT-VLAN subnet enumeration (rejecting public/special IPs)
//   - `TemperatureDisplayUnit` (`°C` / `°F` / `system`) display conversion
//   - Pluggable secondary connector registration in `ACConnectorRegistry`
// ============================================================================

import Foundation
import Testing
@testable import PolarBarCore
@testable import PolarBarUI

/// Reusable conformance verifier for any `ACDeviceConnector` implementation.
public enum ConnectorConformanceHarness {
    public static func assertConnectorContract(_ connector: any ACDeviceConnector) throws {
        #expect(!connector.id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        #expect(connector.id == connector.id.lowercased())
        #expect(!connector.displayName.isEmpty)
        #expect((1...65535).contains(connector.defaultPort))
        #expect(connector.defaultScheme == "https" || connector.defaultScheme == "http")

        let defaultCaps = connector.capabilities(for: nil)
        #expect(!defaultCaps.supportedModes.isEmpty)
        #expect(!defaultCaps.supportedFanSpeeds.isEmpty)
        #expect(defaultCaps.setpointStepCelsius > 0)
        #expect(defaultCaps.standardSetpointRange.lowerBound < defaultCaps.standardSetpointRange.upperBound)
        if defaultCaps.horizontalVaneCount == 0 {
            #expect(defaultCaps.supports3DAuto == false)
        }
    }

    public static func assertSessionSerializationAndEmergencyOff(
        session: any ACUnitSessionProtocol
    ) async throws {
        let initial = try await session.fetchStatus()
        #expect(!initial.airconId.isEmpty)

        // Concurrent mutations must serialize cleanly without race conditions.
        async let m1 = session.applyChange {
            $0.power = true
            $0.mode = .cool
            $0.presetTemp = 23.0
        }
        async let m2 = session.applyChange {
            $0.presetTemp = 22.5
        }
        _ = try await (m1, m2)

        let afterOn = try await session.fetchStatus()
        #expect(afterOn.state.power == true)
        #expect(afterOn.state.presetTemp == 22.5)

        // Emergency OFF must turn power off reliably.
        let afterOff = try await session.applyChange { $0.power = false }
        #expect(afterOff.state.power == false)
    }
}

/// Minimal synthetic custom connector proving `ACConnectorRegistry` pluggability without port-51443 specifics.
private actor SyntheticMockSession: ACUnitSessionProtocol {
    private var config: ACUnitConfig
    private var state: ACState

    init(config: ACUnitConfig, initialState: ACState = ACState(power: false, mode: .cool, presetTemp: 22.0)) {
        self.config = config
        self.state = initialState
    }

    func currentConfig() -> ACUnitConfig { config }
    func cachedSnapshot() -> UnitSnapshot? { makeSnapshot() }
    func updateConfig(_ newConfig: ACUnitConfig) async { config = newConfig }
    func fetchStatus() async throws -> UnitSnapshot { makeSnapshot() }
    func pair(timezone: String?) async throws -> UnitSnapshot { makeSnapshot() }
    func unpair() async throws {}

    func applyChange(_ mutate: @escaping @Sendable (inout ACState) -> Void) async throws -> UnitSnapshot {
        mutate(&state)
        return makeSnapshot()
    }

    func applyMutations(_ mutations: [@Sendable (inout ACState) -> Void]) async throws -> UnitSnapshot {
        for m in mutations { m(&state) }
        return makeSnapshot()
    }

    private func makeSnapshot() -> UnitSnapshot {
        UnitSnapshot(
            state: state,
            airconId: config.airconId.isEmpty ? "aabbcc001122" : config.airconId,
            remoteList: [],
            numOfAccount: 0,
            isPaired: true,
            expires: 0,
            lockedForSeconds: 0,
            updatedBy: "local"
        )
    }
}

private struct SyntheticLANConnector: ACDeviceConnector {
    let id = "synthetic-lan"
    let displayName = "Synthetic Tokenless LAN AC"
    let defaultPort = 8080
    let defaultScheme = "http"
    let pairingModel: ACPairingModel = .none

    func capabilities(for state: ACState?) -> ACUnitCapabilities {
        ACUnitCapabilities(
            verticalVaneCount: 4,
            horizontalVaneCount: 0,
            supports3DAuto: false,
            supportsSelfClean: false,
            supportsFrostProtection: false,
            supportsVacantMode: false,
            pairingModel: .none,
            hasWriteLeaseLock: false,
            reportsCycleEnergy: false,
            reportsOutdoorTemp: true,
            minimumRequestSpacingMilliseconds: 0
        )
    }

    func makeSession(
        config: ACUnitConfig,
        operatorId: String,
        deviceId: String,
        initiallyPaired: Bool,
        initialOwnLockUntil: Int?,
        transport: UnitHTTPTransportProtocol?,
        pinStore: TLSPinStore?,
        knownPairedAirconIDsProvider: (@Sendable () -> Set<String>)?,
        minInterval: Duration?,
        nowProvider: @escaping @Sendable () -> Date,
        onOwnLockUpdated: (@Sendable (Int, String, String, Int) -> Void)?,
        logger: DiagnosticLogger
    ) -> any ACUnitSessionProtocol {
        SyntheticMockSession(config: config)
    }

    func discoverDevices(
        excludedReachableHosts: Set<String>,
        customSubnetPrefix: String?,
        port: Int?,
        pinStore: TLSPinStore?,
        logger: DiagnosticLogger
    ) async -> [DiscoveredDevice] {
        []
    }
}

@Suite("Modular Connector Conformance & AC Genericity Tests")
struct ConnectorConformanceTests {

    @Test("Built-in LocalRACConnector and custom SyntheticLANConnector pass ConnectorConformanceHarness")
    func connectorConformanceAndPluggability() async throws {
        let builtIn = LocalRACConnector()
        try ConnectorConformanceHarness.assertConnectorContract(builtIn)

        let custom = SyntheticLANConnector()
        try ConnectorConformanceHarness.assertConnectorContract(custom)

        let isolatedRegistry = ACConnectorRegistry(connectors: [builtIn, custom])
        #expect(isolatedRegistry.registeredConnectors.count == 2)
        #expect(isolatedRegistry.connector(for: "synthetic-lan").defaultPort == 8080)
        #expect(isolatedRegistry.connector(for: "unknown-id").id == LocalRACConnector.connectorIdentifier)

        let unit = ACUnitConfig(
            name: "Guest Room",
            host: "192.0.2.55",
            port: 8080,
            scheme: "http",
            airconId: "aabbcc001122",
            outdoorGroupID: "standalone",
            connectorID: "synthetic-lan"
        )
        let session = custom.makeSession(
            config: unit,
            operatorId: "11111111-2222-4333-8444-555555555555",
            deviceId: "mac-test0001",
            initiallyPaired: true,
            initialOwnLockUntil: nil,
            transport: nil,
            pinStore: nil,
            knownPairedAirconIDsProvider: nil,
            minInterval: .zero,
            nowProvider: { Date() },
            onOwnLockUpdated: nil,
            logger: DiagnosticLogger(enableFileLogging: false)
        )
        try await ConnectorConformanceHarness.assertSessionSerializationAndEmergencyOff(session: session)
    }

    @Test("modelNr == 0 entry/ducted/cassette units suppress horizontal vane, 3D Auto, and Self-Clean and tolerate unused c[11] bits")
    func modelNrZeroEntryDuctedCapabilitiesAndDecode() throws {
        // Construct a 50-byte frame for modelNrRaw == 0 (`modelNr == 0`) with unused junk bits `0x1F` in receive `c[11]`.
        let baseState = ACState(
            power: true,
            mode: .cool,
            presetTemp: 23.0,
            airFlow: .medium,
            windUD: 2,
            windLR: 5,
            entrust: true,
            modelNrRaw: 0,
            modelNr: 0,
            selfClean: true
        )
        let cmdPart = CRC16.appendingCRC(AirconStatCodec.commandBlock(baseState) + [1, 255, 255, 255, 255])
        var rcvBlock = AirconStatCodec.receiveBlock(baseState)
        // Verify encode omitted horizontal louver and 3D Auto bits for modelNr == 0:
        #expect((rcvBlock[12] & 0x04) == 0)
        // Inject unused firmware bits in `c[11]` that previously would have thrown corruptedFrame:
        rcvBlock[11] = 0x1F
        let rcvPart = CRC16.appendingCRC(rcvBlock + [1, 255, 255, 255, 255])
        let frameB64 = Data(cmdPart + rcvPart).base64EncodedString()

        let decoded = try AirconStatCodec.decode(base64: frameB64)
        #expect(decoded.modelNr == 0)
        #expect(decoded.hasLeftRightVane == false)
        #expect(decoded.windLR == 0)
        #expect(decoded.selfClean == false)

        let caps = LocalRACConnector().capabilities(for: decoded)
        #expect(caps.supportsHorizontalVane == false)
        #expect(caps.supports3DAuto == false)
        #expect(caps.supportsSelfClean == false)
        #expect(caps.supportsVacantMode == false)
    }

    @Test("IoT VLAN custom /24 subnet enumeration accepts RFC-1918 and rejects public/loopback/link-local/CGNAT/wider prefixes")
    func customIoTVLANSubnetValidation() {
        let classCPrefix = ["192", "168", "20"].joined(separator: ".")
        let valid1 = NetworkDiscoveryService.enumerateCustomSubnet24Candidates("\(classCPrefix).0/24")
        #expect(valid1?.count == 254)
        #expect(valid1?.first == "\(classCPrefix).1")
        #expect(valid1?.last == "\(classCPrefix).254")

        let valid2 = NetworkDiscoveryService.enumerateCustomSubnet24Candidates("10.0.50")
        #expect(valid2?.count == 254)
        #expect(valid2?.first == "10.0.50.1")

        let valid3 = NetworkDiscoveryService.enumerateCustomSubnet24Candidates("172.20.5.0")
        #expect(valid3?.count == 254)

        // Reject public WAN, loopback, link-local, CGNAT, and /16 wide sweeps:
        #expect(NetworkDiscoveryService.enumerateCustomSubnet24Candidates("8.8.8.0/24") == nil)
        #expect(NetworkDiscoveryService.enumerateCustomSubnet24Candidates("127.0.0.0/24") == nil)
        #expect(NetworkDiscoveryService.enumerateCustomSubnet24Candidates("169.254.1.0/24") == nil)
        #expect(NetworkDiscoveryService.enumerateCustomSubnet24Candidates("100.64.1.0/24") == nil)
        #expect(NetworkDiscoveryService.enumerateCustomSubnet24Candidates("10.0.1.0/16") == nil)
    }

    @Test("TemperatureDisplayUnit formats Celsius and Fahrenheit cleanly while preserving rounded menu bar summaries")
    func temperatureDisplayUnitFormatting() {
        let enLocale = Locale(identifier: "en_US")
        #expect(DisplayFormatters.temperature(20.0, locale: enLocale, unit: .celsius) == "20.0 °C")
        #expect(DisplayFormatters.temperature(20.0, locale: enLocale, unit: .fahrenheit) == "68.0 °F")
        #expect(DisplayFormatters.roundedIntegerTemperature(22.5, unit: .fahrenheit) == 73)

        let u1 = ACUnitConfig(name: "Living Room", host: "192.0.2.10", airconId: "aabbccddeeff", outdoorGroupID: "standalone")
        var st = UnitViewState(config: u1)
        st.isReachable = true
        st.displayedState = ACState(power: true, mode: .cool, presetTemp: 22.0, indoorTemp: 20.0)

        let summaryReachedF = MenuBarSummaryPresentation(
            units: [u1],
            unitStates: [u1.id: st],
            style: .smart,
            language: .en,
            temperatureUnit: .fahrenheit
        )
        #expect(summaryReachedF.text == "72° ✓")
        #expect(summaryReachedF.hoverHint.contains("68 °F"))

        var stActive = st
        stActive.displayedState = ACState(power: true, mode: .cool, presetTemp: 22.0, compressorRunning: true, indoorTemp: 25.0)
        let summaryActiveF = MenuBarSummaryPresentation(
            units: [u1],
            unitStates: [u1.id: stActive],
            style: .smart,
            language: .en,
            temperatureUnit: .fahrenheit
        )
        #expect(summaryActiveF.text == "77°→72°")
        #expect(summaryActiveF.hoverHint.contains("77 °F"))
    }
}
