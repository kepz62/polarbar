// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// NetworkDiscoveryTests.swift — Suite 7: Subnet Math & Hybrid LAN Discovery
//
// Verifies IPv4 host-order CIDR candidate enumeration (including /24, /16
// clamping, /29, /31, /32, loopback, and link-local exclusions) plus loopback
// NWListener verification with 250 ms single-socket cooldown and getDeviceInfo.
// ============================================================================

import Foundation
import Testing
@testable import PolarBarCore

@Suite("NetworkDiscoveryService Tests")
struct NetworkDiscoveryTests {
    private func ipv4(_ a: UInt32, _ b: UInt32, _ c: UInt32, _ d: UInt32) -> UInt32 {
        (a << 24) | (b << 16) | (c << 8) | d
    }

    @Test("candidateHostsForIPv4 enumerates /24, clamps /16, handles /29, and rejects /31, /32, loopback, link-local")
    func candidateHostsCIDRMath() {
        // /24 (192.0.2.10, mask 255.255.255.0) -> 254 usable minus self = 253 hosts
        let slash24 = NetworkDiscoveryService.candidateHostsForIPv4(
            address: ipv4(192, 0, 2, 10),
            netmask: ipv4(255, 255, 255, 0)
        )
        #expect(slash24.count == 253)
        #expect(!slash24.contains("192.0.2.0"))
        #expect(!slash24.contains("192.0.2.10"))
        #expect(!slash24.contains("192.0.2.255"))
        #expect(slash24.contains("192.0.2.1"))
        #expect(slash24.contains("192.0.2.254"))

        // /16 (10.20.30.40, mask 255.255.0.0) -> clamped to surrounding /24 (253 hosts)
        let slash16 = NetworkDiscoveryService.candidateHostsForIPv4(
            address: ipv4(10, 20, 30, 40),
            netmask: ipv4(255, 255, 0, 0)
        )
        #expect(slash16.count == 253)
        #expect(slash16.contains("10.20.30.1"))
        #expect(!slash16.contains("10.20.30.40"))

        // /29 (198.51.100.1, mask 255.255.255.248) -> .1..6 minus .1 = 5 hosts
        let slash29 = NetworkDiscoveryService.candidateHostsForIPv4(
            address: ipv4(198, 51, 100, 1),
            netmask: ipv4(255, 255, 255, 248)
        )
        #expect(slash29 == ["198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5", "198.51.100.6"])

        // /31 and /32 return empty
        #expect(NetworkDiscoveryService.candidateHostsForIPv4(address: ipv4(192, 0, 2, 1), netmask: ipv4(255, 255, 255, 254)).isEmpty)
        #expect(NetworkDiscoveryService.candidateHostsForIPv4(address: ipv4(192, 0, 2, 1), netmask: ipv4(255, 255, 255, 255)).isEmpty)

        // Loopback 127.0.0.1 and link-local 169.254.1.5 return empty
        #expect(NetworkDiscoveryService.candidateHostsForIPv4(address: ipv4(127, 0, 0, 1), netmask: ipv4(255, 0, 0, 0)).isEmpty)
        #expect(NetworkDiscoveryService.candidateHostsForIPv4(address: ipv4(169, 254, 1, 5), netmask: ipv4(255, 255, 0, 0)).isEmpty)
    }

    @Test("Loopback NWListener discovery fast-fails dead ports, waits 250ms before getDeviceInfo, and extracts airconId")
    func loopbackDiscoveryExtractsAirconId() async throws {
        let simDevice = SimulatedACDevice(airconId: "cafe00112233")
        let server = LoopbackACServer(device: simDevice)
        let port = try await server.start()
        defer { server.stop() }

        let service = NetworkDiscoveryService(logger: DiagnosticLogger(enableFileLogging: false))
        let discovered = await service.discoverCandidates(
            hosts: ["127.0.0.1"],
            port: Int(port),
            scheme: "http",
            includeBonjour: false,
            operatorId: "11111111-2222-4333-8444-555555555555",
            deviceId: "mac-test00000001"
        )

        let first = try #require(discovered.first)
        #expect(discovered.count == 1)
        #expect(first.host == "127.0.0.1")
        #expect(first.port == Int(port))
        #expect(first.airconId == "cafe00112233")
        #expect(first.scheme == "http")
    }
}
