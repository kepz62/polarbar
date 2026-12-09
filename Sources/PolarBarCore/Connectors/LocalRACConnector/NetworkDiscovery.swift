// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// NetworkDiscovery.swift — Hardened Single-Socket Hybrid LAN Discovery
//
// Discovers compatible split-AC air conditioners on the local Wi-Fi network safely:
//   - Prong A (``, ``): Bonjour (`_beaver._tcp`) via NWBrowser with
//     withTaskCancellationHandler, 32-resolver cap, strict RFC 1918 LAN IPv4
//     filter, and exact port validation (`== requiredPort`).
//   - Prong B (``, ``): Bounds-checked Darwin `getifaddrs` netmask
//     extraction handling variable-length `sa_len` safely (zero OOB reads),
//     plus pooled serial DispatchQueues and 32-way TCP port sweep.
//   - Prong C (``, ``, ``): Sleeps 250 ms after TCP probes close, then
//     issues read-only `getDeviceInfo` capturing the leaf TLS SHA-256
//     fingerprint for authenticated DHCP reconciliation without silently
//     downgrading HTTPS to HTTP.
// ============================================================================

import Darwin
import dnssd
import Foundation
import Network

/// How a WF-RAC unit was discovered during a local network scan.
public enum DiscoverySource: String, Codable, Sendable {
    case bonjour
    case subnetSweep
}

/// Verified compatible split-AC module returned by `NetworkDiscoveryService`.
public struct DiscoveredDevice: Identifiable, Equatable, Sendable {
    public var id: String {
        airconId.isEmpty ? "\(host.lowercased()):\(port)" : "\(host.lowercased()):\(port):\(airconId.lowercased())"
    }

    public let name: String
    public let host: String
    public let port: Int
    public let scheme: String
    public let airconId: String
    public let source: DiscoverySource
    public let tlsFingerprint: String?

    public init(
        name: String,
        host: String,
        port: Int,
        scheme: String,
        airconId: String,
        source: DiscoverySource,
        tlsFingerprint: String? = nil
    ) {
        self.name = name
        self.host = host
        self.port = port
        self.scheme = scheme
        self.airconId = airconId
        self.source = source
        self.tlsFingerprint = tlsFingerprint
    }
}

/// Hybrid Bonjour + bounded `/24` TCP sweep + read-only `getDeviceInfo` verifier.
public final class NetworkDiscoveryService: @unchecked Sendable {
    private static let probeQueuePool: [DispatchQueue] = (0..<4).map { idx in
        DispatchQueue(label: "io.github.kepz62.polarbar.tcp-probe.\(idx)")
    }

    private let logger: DiagnosticLogger
    private let pinStore: TLSPinStore?

    public init(logger: DiagnosticLogger = .shared, pinStore: TLSPinStore? = nil) {
        self.logger = logger
        self.pinStore = pinStore
    }

    /// Safely extracts a host-byte-order IPv4 netmask from a variable-length BSD `sockaddr` buffer (``).
    ///
    /// Darwin `getifaddrs` frequently packs truncated `ifa_netmask` structures whose `sa_len` is
    /// `0`, `4`, `5`, `6`, or `7` bytes (`< MemoryLayout<sockaddr_in>.size == 16`), omitting trailing
    /// zero bytes of the netmask. Reading beyond `sa_len` causes heap/stack OOB memory reads.
    public static func extractIPv4Netmask(from maskPtr: UnsafePointer<sockaddr>) -> UInt32 {
        let saLen = Int(maskPtr.pointee.sa_len)
        guard saLen > 4 else {
            return 0
        }
        let count = min(4, saLen - 4)
        var octets: [UInt8] = [0, 0, 0, 0]
        let rawBytes = UnsafeRawPointer(maskPtr).advanced(by: 4).assumingMemoryBound(to: UInt8.self)
        for i in 0..<count {
            octets[i] = rawBytes[i]
        }
        return (UInt32(octets[0]) << 24)
            | (UInt32(octets[1]) << 16)
            | (UInt32(octets[2]) << 8)
            | UInt32(octets[3])
    }

    /// Bounds-checked test entry point accepting raw variable-length `sockaddr` bytes (``).
    public static func extractIPv4Netmask(fromRawSockaddrBytes bytes: [UInt8]) -> UInt32 {
        guard !bytes.isEmpty else { return 0 }
        let declaredLen = Int(bytes[0])
        let effectiveLen = min(bytes.count, declaredLen)
        guard effectiveLen > 4 else { return 0 }
        let count = min(4, effectiveLen - 4)
        var octets: [UInt8] = [0, 0, 0, 0]
        for i in 0..<count {
            octets[i] = bytes[4 + i]
        }
        return (UInt32(octets[0]) << 24)
            | (UInt32(octets[1]) << 16)
            | (UInt32(octets[2]) << 8)
            | UInt32(octets[3])
    }

    /// Computes candidate IPv4 host strings for a host-byte-order `address` and `netmask`.
    public static func candidateHostsForIPv4(address: UInt32, netmask: UInt32) -> [String] {
        let firstOctet = address >> 24
        // Reject BSD `0.0.0.0/8` (`b1 == 0`), loopback (`127.x.x.x`), link-local (`169.254.x.x`),
        // and multicast/reserved/broadcast (`224.0.0.0/4+`, `b1 >= 224`) (``).
        if firstOctet == 0 || firstOctet == 127 || (address & 0xFFFF_0000) == 0xA9FE_0000 || firstOctet >= 224 {
            return []
        }

        // Verify contiguous subnet mask and compute prefix length.
        let prefixLength = netmask.nonzeroBitCount
        let expectedMask: UInt32 = prefixLength == 0 ? 0 : (~UInt32(0) << (32 - prefixLength))
        guard netmask == expectedMask, prefixLength > 0, prefixLength <= 30 else {
            return []
        }

        let effectiveMask: UInt32 = prefixLength < 24 ? 0xFFFF_FF00 : netmask
        let network = address & effectiveMask
        let broadcast = network | ~effectiveMask
        guard broadcast > network + 1 else {
            return []
        }

        var hosts: [String] = []
        hosts.reserveCapacity(Int(broadcast - network - 1))
        for raw in (network + 1) ..< broadcast where raw != address {
            hosts.append(formatIPv4(raw))
        }
        return hosts
    }

    /// Enumerates candidate IPv4 host strings across all active local Wi-Fi/Ethernet interfaces.
    public static func enumerateLocalSubnetCandidates() -> [String] {
        var ifaddrPointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPointer) == 0, let firstAddr = ifaddrPointer else {
            return []
        }
        defer { freeifaddrs(firstAddr) }

        var uniqueHosts = Set<String>()
        var orderedHosts: [String] = []

        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = cursor {
            let interface = current.pointee
            cursor = interface.ifa_next

            guard let addrPtr = interface.ifa_addr,
                  let maskPtr = interface.ifa_netmask,
                  addrPtr.pointee.sa_family == UInt8(AF_INET),
                  Int(addrPtr.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size else {
                continue
            }

            let flags = Int32(interface.ifa_flags)
            let isUpAndRunning = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
            let isExcludedFlag = (flags & IFF_LOOPBACK) != 0 || (flags & IFF_POINTOPOINT) != 0
            guard isUpAndRunning, !isExcludedFlag else { continue }

            let name = String(cString: interface.ifa_name)
            if name.hasPrefix("utun") || name.hasPrefix("awdl") || name.hasPrefix("llw") || name.hasPrefix("bridge") {
                continue
            }

            let ipv4Addr = addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
            let hostOrderIP = UInt32(bigEndian: ipv4Addr)
            let hostOrderMask = extractIPv4Netmask(from: maskPtr)

            for candidate in candidateHostsForIPv4(address: hostOrderIP, netmask: hostOrderMask) {
                if uniqueHosts.insert(candidate).inserted {
                    orderedHosts.append(candidate)
                }
            }
        }

        return orderedHosts
    }

    /// Returns `true` if `host` matches the network base or directed-broadcast address
    /// of any active local IPv4 interface (blocking non-`/24` subnet broadcast probes, ``).
    public static func isActiveLocalSubnetBoundaryAddress(_ host: String) -> Bool {
        var addr = in_addr()
        guard host.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) else {
            return false
        }
        let targetIP = UInt32(bigEndian: addr.s_addr)

        var ifaddrPointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPointer) == 0, let firstAddr = ifaddrPointer else {
            return false
        }
        defer { freeifaddrs(firstAddr) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = cursor {
            let interface = current.pointee
            cursor = interface.ifa_next

            guard let addrPtr = interface.ifa_addr,
                  let maskPtr = interface.ifa_netmask,
                  addrPtr.pointee.sa_family == UInt8(AF_INET),
                  Int(addrPtr.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size else {
                continue
            }

            let flags = Int32(interface.ifa_flags)
            let isUpAndRunning = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
            let isExcludedFlag = (flags & IFF_LOOPBACK) != 0 || (flags & IFF_POINTOPOINT) != 0
            guard isUpAndRunning, !isExcludedFlag else { continue }

            let name = String(cString: interface.ifa_name)
            if name.hasPrefix("utun") || name.hasPrefix("awdl") || name.hasPrefix("llw") || name.hasPrefix("bridge") {
                continue
            }

            let ipv4Addr = addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
            let hostOrderIP = UInt32(bigEndian: ipv4Addr)
            let hostOrderMask = extractIPv4Netmask(from: maskPtr)
            guard hostOrderMask != 0 else { continue }

            let network = hostOrderIP & hostOrderMask
            let broadcast = network | ~hostOrderMask
            if targetIP == network || targetIP == broadcast {
                return true
            }
        }
        return false
    }

    /// Returns `true` when `host` lies strictly inside an active local non-loopback IPv4 subnet
    /// wider than `/24` (`netmask < 255.255.255.0`), so interior `.0`/`.255` host bytes are legitimate (``).
    public static func isInteriorOfActiveWiderSubnet(_ host: String) -> Bool {
        var addr = in_addr()
        guard host.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) else {
            return false
        }
        let targetIP = UInt32(bigEndian: addr.s_addr)

        var ifaddrPointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPointer) == 0, let firstAddr = ifaddrPointer else {
            return false
        }
        defer { freeifaddrs(firstAddr) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = cursor {
            let interface = current.pointee
            cursor = interface.ifa_next

            guard let addrPtr = interface.ifa_addr,
                  let maskPtr = interface.ifa_netmask,
                  addrPtr.pointee.sa_family == UInt8(AF_INET),
                  Int(addrPtr.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size else {
                continue
            }

            let flags = Int32(interface.ifa_flags)
            let isUpAndRunning = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
            let isExcludedFlag = (flags & IFF_LOOPBACK) != 0 || (flags & IFF_POINTOPOINT) != 0
            guard isUpAndRunning, !isExcludedFlag else { continue }

            let name = String(cString: interface.ifa_name)
            if name.hasPrefix("utun") || name.hasPrefix("awdl") || name.hasPrefix("llw") || name.hasPrefix("bridge") {
                continue
            }

            let ipv4Addr = addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
            let hostOrderIP = UInt32(bigEndian: ipv4Addr)
            let hostOrderMask = extractIPv4Netmask(from: maskPtr)
            guard hostOrderMask != 0, hostOrderMask < 0xFFFF_FF00 else { continue }

            let network = hostOrderIP & hostOrderMask
            let broadcast = network | ~hostOrderMask
            if (targetIP & hostOrderMask) == network && targetIP != network && targetIP != broadcast {
                return true
            }
        }
        return false
    }

    /// Enumerates `.1 ... .254` host candidates for a user-supplied private RFC-1918 `/24` subnet
    /// (e.g., `"10.0.20.0/24"`, `"10.0.20.0"`, or `"10.0.20"`), returning `nil` if the
    /// input is malformed or outside RFC-1918 private IPv4 space.
    public static func enumerateCustomSubnet24Candidates(_ rawInput: String) -> [String]? {
        var trimmed = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        if let slashRange = trimmed.range(of: "/") {
            let suffix = trimmed[slashRange.upperBound...]
            guard suffix == "24" else { return nil }
            trimmed = String(trimmed[..<slashRange.lowerBound])
        }
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 || parts.count == 4 else { return nil }
        guard let b1 = UInt8(parts[0]),
              let b2 = UInt8(parts[1]),
              let b3 = UInt8(parts[2]) else {
            return nil
        }
        if parts.count == 4, UInt8(parts[3]) == nil {
            return nil
        }
        let probeSample = "\(b1).\(b2).\(b3).1"
        guard EndpointSecurityValidator.isValidDiscoveryLANHost(probeSample) else {
            return nil
        }
        return (1...254).map { "\(b1).\(b2).\(b3).\($0)" }
    }

    /// Runs full hybrid LAN discovery (Bonjour `_beaver._tcp` + local/custom `/24` subnet `:51443` sweep + `getDeviceInfo`).
    ///
    /// - Note: `operatorId` and `deviceId` parameters are retained for call-site compatibility,
    ///   but discovery always uses a fresh per-scan ephemeral identity.
    public func discoverAll(
        excludedReachableHosts: Set<String> = [],
        customSubnetPrefix: String? = nil,
        port: Int = 51443,
        operatorId: String = "",
        deviceId: String = ""
    ) async -> [DiscoveredDevice] {
        let normalizedExcluded = Set(excludedReachableHosts.map { $0.lowercased() })
        var combinedHosts = Self.enumerateLocalSubnetCandidates()
        if let customSubnetPrefix,
           let customHosts = Self.enumerateCustomSubnet24Candidates(customSubnetPrefix),
           !customHosts.isEmpty {
            // Put explicit custom IoT-VLAN candidates first so bounded scans probe the requested VLAN immediately.
            var seen: Set<String> = []
            var merged: [String] = []
            for h in customHosts + combinedHosts where seen.insert(h).inserted {
                merged.append(h)
            }
            combinedHosts = merged
        }
        let subnetHosts = combinedHosts
            .filter {
                !normalizedExcluded.contains($0.lowercased())
                    && EndpointSecurityValidator.isValidDiscoveryLANHost($0)
                    && !Self.isActiveLocalSubnetBoundaryAddress($0)
            }
        return await discoverCandidates(
            hosts: subnetHosts,
            port: port,
            scheme: "https",
            includeBonjour: true,
            excludedReachableHosts: normalizedExcluded,
            operatorId: operatorId,
            deviceId: deviceId
        )
    }

    /// Deterministic discovery pipeline usable with explicit host lists in unit tests.
    public func discoverCandidates(
        hosts: [String],
        port: Int,
        scheme: String = "https",
        includeBonjour: Bool,
        excludedReachableHosts: Set<String> = [],
        operatorId: String = "",
        deviceId: String = ""
    ) async -> [DiscoveredDevice] {
        guard (1...65535).contains(port),
              let normalizedScheme = try? EndpointSecurityValidator.validateScheme(scheme) else {
            return []
        }
        let normalizedExcluded = Set(excludedReachableHosts.map { $0.lowercased() })
        // Security invariant (``): never transmit persisted pairing credentials to arbitrary
        // LAN hosts or TLS-aborting MITMs during discovery; use a per-scan ephemeral identity.
        let probeOperatorId = UUID().uuidString.lowercased()
        let probeDeviceHex = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(8)
        let probeDeviceId = "mac-disc-\(probeDeviceHex)"

        logger.info(
            category: "app",
            message: "Starting hybrid discovery (bonjour=\(includeBonjour), subnetCandidates=\(hosts.count), port=\(port), scheme=\(scheme))"
        )

        var sourceByHost: [String: (name: String?, port: Int, source: DiscoverySource)] = [:]

        if includeBonjour {
            let bonjourHits = await browseBonjour(timeoutSeconds: 2.5, requiredPort: port)
            for hit in bonjourHits where !normalizedExcluded.contains(hit.host.lowercased()) {
                guard EndpointSecurityValidator.isValidDiscoveryLANHost(hit.host),
                      !Self.isActiveLocalSubnetBoundaryAddress(hit.host),
                      hit.port == port else {
                    continue
                }
                sourceByHost[hit.host] = (hit.name, hit.port, .bonjour)
            }
        }

        let sweepCandidates = hosts.filter {
            sourceByHost[$0] == nil && !normalizedExcluded.contains($0.lowercased())
        }
        if !sweepCandidates.isEmpty {
            let openHosts = await sweepTCPPort(hosts: sweepCandidates, port: port, maxConcurrency: 32, timeoutMs: 400)
            for openHost in openHosts where sourceByHost[openHost] == nil {
                sourceByHost[openHost] = (nil, port, .subnetSweep)
            }
        }

        // Wait 250 ms after TCP probe closes so the WF-RAC single-socket server tears down before getDeviceInfo.
        if !sourceByHost.isEmpty {
            try? await Task.sleep(for: .milliseconds(250))
        }
        guard !Task.isCancelled else { return [] }

        // Ephemeral pinStore (`nil`) prevents stale `host:port` pins from blocking discovery while
        // still capturing the server's leaf X.509 SHA-256 fingerprint for authenticated DHCP reconciliation.
        let transport = UnitHTTPTransport(
            connectTimeoutSeconds: 2.5,
            readTimeoutSeconds: 3.0,
            pinStore: nil,
            logger: logger
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]

        // Bounded 8-way concurrent Prong-C verification (max 64 hosts, `.bonjour` first, 1 socket per IP) (``).
        let orderedHosts = sourceByHost.keys.sorted { lhs, rhs in
            let lhsBonjour = sourceByHost[lhs]?.source == .bonjour
            let rhsBonjour = sourceByHost[rhs]?.source == .bonjour
            if lhsBonjour != rhsBonjour {
                return lhsBonjour
            }
            return lhs < rhs
        }
        let cappedHosts = Array(orderedHosts.prefix(64))

        func makeVerifiedDevice(host: String, meta: (name: String?, port: Int, source: DiscoverySource), respData: Data, usedScheme: String, fingerprint: String?) -> DiscoveredDevice? {
            guard let decoded = try? JSONDecoder().decode(UnitCommandResponse<DeviceInfoContents>.self, from: respData),
                  decoded.result == 0,
                  let info = decoded.contents,
                  let validatedID = try? EndpointSecurityValidator.validateAirconId(info.airconId) else {
                return nil
            }
            let normalizedID = validatedID.lowercased()
            logger.registerSensitiveLiteral(validatedID)
            let cleanedMeta = meta.name.map { EndpointSecurityValidator.sanitizeDisplayLabel($0) } ?? ""
            let suggestedName = !cleanedMeta.isEmpty
                ? cleanedMeta
                : L10n.format("onboarding.suggested_name", String(normalizedID.suffix(4)).uppercased())

            logger.info(
                category: "app",
                unitHost: host,
                message: "Discovery verified WF-RAC unit airconId=\(validatedID) via \(meta.source.rawValue) (\(usedScheme))"
            )
            return DiscoveredDevice(
                name: suggestedName,
                host: host,
                port: meta.port,
                scheme: usedScheme,
                airconId: validatedID,
                source: meta.source,
                tlsFingerprint: fingerprint
            )
        }

        let probeLogger = self.logger
        var verifiedDevices: [DiscoveredDevice] = []
        let maxConcurrency = 8

        await withTaskGroup(of: DiscoveredDevice?.self) { group in
            var nextIdx = 0

            func enqueue(_ host: String) {
                guard let meta = sourceByHost[host] else { return }
                group.addTask {
                    guard !Task.isCancelled else { return nil }
                    let payload = UnitCommandRequest(
                        command: "getDeviceInfo",
                        deviceId: probeDeviceId,
                        operatorId: probeOperatorId,
                        timestamp: Int(Date().timeIntervalSince1970),
                        contents: EmptyContents()
                    )
                    guard let body = try? encoder.encode(payload) else { return nil }

                    do {
                        let (respData, usedScheme, fingerprint) = try await transport.sendWithMetadata(
                            host: host,
                            port: meta.port,
                            scheme: normalizedScheme,
                            command: "getDeviceInfo",
                            body: body,
                            pinKey: nil,
                            recordOnFirstUse: false
                        )
                        return makeVerifiedDevice(host: host, meta: meta, respData: respData, usedScheme: usedScheme, fingerprint: fingerprint)
                    } catch let err as UnitHTTPTransportError where normalizedScheme == "https" && {
                        switch err {
                        case .tlsError, .connectTimeout, .readTimeout, .connectionFailed:
                            return true
                        default:
                            return false
                        }
                    }() {
                        // Legacy pre-025 modules serve plain HTTP on 51443 and abort or timeout TLS ClientHello;
                        // wait 250 ms for the single-socket acceptor to reset before read-only HTTP getDeviceInfo (``).
                        try? await Task.sleep(for: .milliseconds(250))
                        guard !Task.isCancelled else { return nil }
                        do {
                            let (respData, usedScheme, _) = try await transport.sendWithMetadata(
                                host: host,
                                port: meta.port,
                                scheme: "http",
                                command: "getDeviceInfo",
                                body: body,
                                pinKey: nil,
                                recordOnFirstUse: false
                            )
                            return makeVerifiedDevice(host: host, meta: meta, respData: respData, usedScheme: usedScheme, fingerprint: nil)
                        } catch {
                            probeLogger.debug(
                                category: "app",
                                unitHost: host,
                                message: "Discovery probe skipped \(host):\(meta.port) after TLS/HTTP failure (\(error.localizedDescription))"
                            )
                            return nil
                        }
                    } catch {
                        probeLogger.debug(
                            category: "app",
                            unitHost: host,
                            message: "Discovery probe skipped \(host):\(meta.port) (\(error.localizedDescription))"
                        )
                        return nil
                    }
                }
            }

            while nextIdx < cappedHosts.count && nextIdx < maxConcurrency {
                enqueue(cappedHosts[nextIdx])
                nextIdx += 1
            }

            for await result in group {
                if let device = result {
                    verifiedDevices.append(device)
                }
                if nextIdx < cappedHosts.count && !Task.isCancelled {
                    enqueue(cappedHosts[nextIdx])
                    nextIdx += 1
                }
            }
        }

        verifiedDevices.sort { lhs, rhs in
            if lhs.source != rhs.source {
                return lhs.source == .bonjour
            }
            return lhs.host < rhs.host
        }
        return verifiedDevices
    }

    // MARK: - Prong A: Passive, Lock-Synchronized <dnssd.h> Bonjour (_beaver._tcp)

    fileprivate struct BonjourHit: Sendable {
        let name: String
        let host: String
        let port: Int
    }

    fileprivate final class BonjourResolveContext: @unchecked Sendable {
        let id = UUID()
        let key: String
        let serviceName: String
        let interfaceIndex: UInt32
        let requiredPort: Int
        weak var state: BonjourBrowseState?
        var serviceRef: DNSServiceRef?
        var completed = false

        init(key: String, serviceName: String, interfaceIndex: UInt32, requiredPort: Int, state: BonjourBrowseState) {
            self.key = key
            self.serviceName = serviceName
            self.interfaceIndex = interfaceIndex
            self.requiredPort = requiredPort
            self.state = state
        }
    }

    fileprivate final class BonjourAddrContext: @unchecked Sendable {
        let id = UUID()
        let key: String
        let serviceName: String
        let resolvedPort: Int
        weak var state: BonjourBrowseState?
        var serviceRef: DNSServiceRef?
        var completed = false

        init(key: String, serviceName: String, resolvedPort: Int, state: BonjourBrowseState) {
            self.key = key
            self.serviceName = serviceName
            self.resolvedPort = resolvedPort
            self.state = state
        }
    }

    fileprivate final class BonjourBrowseState: @unchecked Sendable {
        let lock = NSLock()
        let queue: DispatchQueue
        let browser: NWBrowser
        var resolveContexts: [UUID: BonjourResolveContext] = [:]
        var addrContexts: [UUID: BonjourAddrContext] = [:]
        var startedServiceKeys: Set<String> = []
        var hitsByID: [String: BonjourHit] = [:]
        var finished = false
        var cancelled = false
        var continuation: CheckedContinuation<[BonjourHit], Never>?
        var timeoutItem: DispatchWorkItem?
        var selfRetain: BonjourBrowseState?

        init(browser: NWBrowser, queue: DispatchQueue) {
            self.browser = browser
            self.queue = queue
        }

        func start(
            continuation: CheckedContinuation<[BonjourHit], Never>,
            timeoutSeconds: Double,
            requiredPort: Int
        ) {
            lock.lock()
            if cancelled || finished || Task.isCancelled {
                finished = true
                lock.unlock()
                browser.cancel()
                continuation.resume(returning: [])
                return
            }
            self.continuation = continuation
            self.selfRetain = self
            let timeoutItem = DispatchWorkItem { [weak self] in
                self?.finish()
            }
            self.timeoutItem = timeoutItem
            lock.unlock()

            browser.browseResultsChangedHandler = { [weak self] results, _ in
                self?.handleBrowseResults(results, requiredPort: requiredPort)
            }
            // Pre-start cancel fence (``): avoid calling browser.start after cancel raced.
            let abortStart = lock.withLock { cancelled || finished || Task.isCancelled }
            if abortStart {
                finish()
                return
            }
            browser.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timeoutItem)
        }

        func cancel() {
            lock.lock()
            cancelled = true
            lock.unlock()
            finish()
        }

        func finish() {
            let (cont, workItem, hits) = lock.withLock { () -> (CheckedContinuation<[BonjourHit], Never>?, DispatchWorkItem?, [BonjourHit]) in
                guard !finished else { return (nil, nil, []) }
                finished = true
                let c = continuation
                continuation = nil
                let item = timeoutItem
                timeoutItem = nil
                let collected = Array(hitsByID.values)
                return (c, item, collected)
            }

            workItem?.cancel()
            cont?.resume(returning: hits)

            // Deallocate all C DNSServiceRef handles strictly on the serial dispatch queue so
            // no in-flight C callback can observe a freed context pointer (``, ``).
            queue.async { [self] in
                self.cleanupServicesOnQueue()
            }
        }

        private func cleanupServicesOnQueue() {
            browser.cancel()
            let (resolves, addrs) = lock.withLock { () -> ([BonjourResolveContext], [BonjourAddrContext]) in
                let r = Array(resolveContexts.values)
                let a = Array(addrContexts.values)
                resolveContexts.removeAll()
                addrContexts.removeAll()
                selfRetain = nil
                return (r, a)
            }
            for ctx in resolves {
                ctx.completed = true
                if let ref = ctx.serviceRef {
                    ctx.serviceRef = nil
                    DNSServiceRefDeallocate(ref)
                }
            }
            for ctx in addrs {
                ctx.completed = true
                if let ref = ctx.serviceRef {
                    ctx.serviceRef = nil
                    DNSServiceRefDeallocate(ref)
                }
            }
        }

        private func handleBrowseResults(_ results: Set<NWBrowser.Result>, requiredPort: Int) {
            let isDone = lock.withLock { finished }
            guard !isDone else { return }

            for result in results {
                guard case .service(let serviceName, let serviceType, let serviceDomain, _) = result.endpoint else {
                    continue
                }
                var interfaceIdx: UInt32 = 0
                if let firstInterface = result.interfaces.first {
                    interfaceIdx = UInt32(firstInterface.index)
                }
                let serviceKey = "\(result.endpoint)#if\(interfaceIdx)"
                let endpointKey = "\(result.endpoint)"

                let ctx = BonjourResolveContext(
                    key: endpointKey,
                    serviceName: EndpointSecurityValidator.sanitizeDisplayLabel(serviceName),
                    interfaceIndex: interfaceIdx,
                    requiredPort: requiredPort,
                    state: self
                )

                let shouldStartResolve = lock.withLock { () -> Bool in
                    guard !finished else { return false }
                    guard !startedServiceKeys.contains(serviceKey),
                          startedServiceKeys.count < 256,
                          (resolveContexts.count + addrContexts.count) < 32 else {
                        return false
                    }
                    startedServiceKeys.insert(serviceKey)
                    resolveContexts[ctx.id] = ctx
                    return true
                }
                guard shouldStartResolve else { continue }

                var sdRef: DNSServiceRef?
                let err = DNSServiceResolve(
                    &sdRef,
                    0,
                    interfaceIdx,
                    serviceName,
                    serviceType,
                    serviceDomain,
                    bonjourResolveReply,
                    Unmanaged.passUnretained(ctx).toOpaque()
                )
                if err == kDNSServiceErr_NoError, let sdRef {
                    ctx.serviceRef = sdRef
                    if DNSServiceSetDispatchQueue(sdRef, queue) != kDNSServiceErr_NoError {
                        ctx.completed = true
                        ctx.serviceRef = nil
                        DNSServiceRefDeallocate(sdRef)
                        lock.withLock { _ = resolveContexts.removeValue(forKey: ctx.id) }
                    }
                } else {
                    ctx.completed = true
                    lock.withLock { _ = resolveContexts.removeValue(forKey: ctx.id) }
                }
            }
        }

        fileprivate func didResolveService(
            context: BonjourResolveContext,
            interfaceIndex: UInt32,
            errorCode: DNSServiceErrorType,
            hostTarget: String?,
            portNetworkOrder: UInt16
        ) {
            guard !context.completed else { return }
            context.completed = true
            // Retire DNSServiceRef asynchronously after DNSServiceProcessResult finishes unwinding
            // its C stack frame (``), retaining `context` strongly until the cleanup block runs.
            queue.async { [self, context] in
                if let ref = context.serviceRef {
                    context.serviceRef = nil
                    DNSServiceRefDeallocate(ref)
                }
                lock.withLock { _ = resolveContexts.removeValue(forKey: context.id) }
            }

            let isDone = lock.withLock { finished }
            guard !isDone, errorCode == kDNSServiceErr_NoError, let hostTarget, !hostTarget.isEmpty else {
                return
            }

            // Passive port check BEFORE resolving/connecting (``): discard mismatched ports early.
            let resolvedPort = Int(UInt16(bigEndian: portNetworkOrder))
            guard resolvedPort == context.requiredPort else {
                return
            }

            let addrCtx = BonjourAddrContext(
                key: context.key,
                serviceName: context.serviceName,
                resolvedPort: resolvedPort,
                state: self
            )
            let inserted = lock.withLock { () -> Bool in
                guard !finished, addrContexts.count < 32 else { return false }
                addrContexts[addrCtx.id] = addrCtx
                return true
            }
            guard inserted else { return }

            var addrRef: DNSServiceRef?
            let err = DNSServiceGetAddrInfo(
                &addrRef,
                0,
                interfaceIndex,
                DNSServiceProtocol(kDNSServiceProtocol_IPv4),
                hostTarget,
                bonjourGetAddrInfoReply,
                Unmanaged.passUnretained(addrCtx).toOpaque()
            )
            if err == kDNSServiceErr_NoError, let addrRef {
                addrCtx.serviceRef = addrRef
                if DNSServiceSetDispatchQueue(addrRef, queue) != kDNSServiceErr_NoError {
                    addrCtx.completed = true
                    addrCtx.serviceRef = nil
                    DNSServiceRefDeallocate(addrRef)
                    lock.withLock { _ = addrContexts.removeValue(forKey: addrCtx.id) }
                }
            } else {
                addrCtx.completed = true
                lock.withLock { _ = addrContexts.removeValue(forKey: addrCtx.id) }
            }
        }

        fileprivate func didResolveAddress(
            context: BonjourAddrContext,
            errorCode: DNSServiceErrorType,
            flags: DNSServiceFlags,
            sockaddrPtr: UnsafePointer<sockaddr>?
        ) {
            guard !context.completed else { return }

            var acceptedHit: BonjourHit?
            if errorCode == kDNSServiceErr_NoError,
               NetworkDiscoveryService.isAddressCallbackAddEvent(flags: flags),
               let sockaddrPtr,
               sockaddrPtr.pointee.sa_family == UInt8(AF_INET),
               Int(sockaddrPtr.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size {
                let rawAddr = sockaddrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    $0.pointee.sin_addr.s_addr
                }
                let ip = NetworkDiscoveryService.formatIPv4(UInt32(bigEndian: rawAddr))
                // Passive RFC 1918 + subnet-boundary validation before any NWConnection TCP packet (``).
                if EndpointSecurityValidator.isValidDiscoveryLANHost(ip),
                   !NetworkDiscoveryService.isActiveLocalSubnetBoundaryAddress(ip) {
                    acceptedHit = BonjourHit(name: context.serviceName, host: ip, port: context.resolvedPort)
                }
            }

            if let acceptedHit {
                lock.withLock {
                    if !finished {
                        hitsByID[context.key] = acceptedHit
                    }
                }
            }

            let shouldDeallocate = (acceptedHit != nil) || (errorCode != kDNSServiceErr_NoError) || ((flags & DNSServiceFlags(kDNSServiceFlagsMoreComing)) == 0)
            if shouldDeallocate {
                context.completed = true
                // Defer deallocation & map removal until after DNSServiceProcessResult exits C (``).
                queue.async { [self, context] in
                    if let ref = context.serviceRef {
                        context.serviceRef = nil
                        DNSServiceRefDeallocate(ref)
                    }
                    lock.withLock { _ = addrContexts.removeValue(forKey: context.id) }
                }
            }
        }
    }

    private func browseBonjour(timeoutSeconds: Double, requiredPort: Int) async -> [BonjourHit] {
        let queue = DispatchQueue(label: "io.github.kepz62.polarbar.bonjour-discovery")
        let browser = NWBrowser(for: .bonjour(type: "_beaver._tcp", domain: nil), using: .tcp)
        let state = BonjourBrowseState(browser: browser, queue: queue)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                state.start(continuation: continuation, timeoutSeconds: timeoutSeconds, requiredPort: requiredPort)
            }
        } onCancel: {
            state.cancel()
        }
    }

    // MARK: - Prong B: Bounded Concurrent TCP Sweep

    private func sweepTCPPort(
        hosts: [String],
        port: Int,
        maxConcurrency: Int,
        timeoutMs: Int
    ) async -> [String] {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)), port > 0, port <= 65535 else {
            return []
        }

        var openHosts: [String] = []
        await withTaskGroup(of: String?.self) { group in
            var nextIndex = 0
            let initialBatch = min(maxConcurrency, hosts.count)

            for _ in 0..<initialBatch {
                let idx = nextIndex
                let host = hosts[idx]
                nextIndex += 1
                group.addTask {
                    let queue = Self.probeQueuePool[idx % Self.probeQueuePool.count]
                    return await Self.probeTCP(host: host, port: nwPort, timeoutMs: timeoutMs, queue: queue) ? host : nil
                }
            }

            while let result = await group.next() {
                if let host = result {
                    openHosts.append(host)
                }
                if nextIndex < hosts.count && !Task.isCancelled {
                    let idx = nextIndex
                    let host = hosts[idx]
                    nextIndex += 1
                    group.addTask {
                        let queue = Self.probeQueuePool[idx % Self.probeQueuePool.count]
                        return await Self.probeTCP(host: host, port: nwPort, timeoutMs: timeoutMs, queue: queue) ? host : nil
                    }
                }
            }
        }
        return openHosts
    }

    private static func probeTCP(
        host: String,
        port: NWEndpoint.Port,
        timeoutMs: Int,
        queue: DispatchQueue
    ) async -> Bool {
        final class ProbeBox: @unchecked Sendable {
            let lock = NSLock()
            let conn: NWConnection
            let queue: DispatchQueue
            var finished = false
            var cancelled = false
            var selfRetain: ProbeBox?
            var timeoutItem: DispatchWorkItem?
            var cont: CheckedContinuation<Bool, Never>?

            init(conn: NWConnection, queue: DispatchQueue) {
                self.conn = conn
                self.queue = queue
            }

            func start(continuation: CheckedContinuation<Bool, Never>, timeoutMs: Int) {
                lock.lock()
                if cancelled || finished || Task.isCancelled {
                    finished = true
                    lock.unlock()
                    conn.cancel()
                    continuation.resume(returning: false)
                    return
                }
                self.cont = continuation
                self.selfRetain = self
                let timeoutItem = DispatchWorkItem { [weak self] in
                    self?.complete(false)
                }
                self.timeoutItem = timeoutItem
                lock.unlock()

                queue.asyncAfter(deadline: .now() + .milliseconds(timeoutMs), execute: timeoutItem)

                conn.stateUpdateHandler = { [weak self] state in
                    switch state {
                    case .ready:
                        self?.complete(true)
                    case .waiting, .failed, .cancelled:
                        // Treat ANY .waiting state as immediate failure so offline hosts never stall.
                        self?.complete(false)
                    default:
                        break
                    }
                }
                // Pre-start cancel fence (``): avoid starting conn if cancel already ran.
                let abortStart = lock.withLock { cancelled || finished || Task.isCancelled }
                if abortStart {
                    complete(false)
                    return
                }
                conn.start(queue: queue)
            }

            func cancel() {
                lock.lock()
                cancelled = true
                lock.unlock()
                complete(false)
            }

            func complete(_ reachable: Bool) {
                let (c, item) = lock.withLock { () -> (CheckedContinuation<Bool, Never>?, DispatchWorkItem?) in
                    guard !finished else { return (nil, nil) }
                    finished = true
                    let continuation = cont
                    cont = nil
                    let tItem = timeoutItem
                    timeoutItem = nil
                    selfRetain = nil
                    return (continuation, tItem)
                }
                guard let c else { return }
                item?.cancel()
                conn.cancel()
                c.resume(returning: reachable)
            }
        }

        let conn = NWConnection(host: NWEndpoint.Host(host), port: port, using: .tcp)
        let box = ProbeBox(conn: conn, queue: queue)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                box.start(continuation: continuation, timeoutMs: timeoutMs)
            }
        } onCancel: {
            box.cancel()
        }
    }

    /// Returns `true` when a `<dnssd.h>` `DNSServiceGetAddrInfo` callback represents an active `Add` event (``).
    public static func isAddressCallbackAddEvent(flags: DNSServiceFlags) -> Bool {
        (flags & DNSServiceFlags(kDNSServiceFlagsAdd)) != 0
    }

    private static func formatIPv4(_ hostOrder: UInt32) -> String {
        let b1 = (hostOrder >> 24) & 0xFF
        let b2 = (hostOrder >> 16) & 0xFF
        let b3 = (hostOrder >> 8) & 0xFF
        let b4 = hostOrder & 0xFF
        return "\(b1).\(b2).\(b3).\(b4)"
    }
}

private let bonjourResolveReply: DNSServiceResolveReply = { _, _, interfaceIndex, errorCode, _, hostTarget, portNetworkOrder, _, _, rawContext in
    guard let rawContext else { return }
    let ctx = Unmanaged<NetworkDiscoveryService.BonjourResolveContext>.fromOpaque(rawContext).takeUnretainedValue()
    let target = hostTarget.map { String(cString: $0) }
    ctx.state?.didResolveService(
        context: ctx,
        interfaceIndex: interfaceIndex,
        errorCode: errorCode,
        hostTarget: target,
        portNetworkOrder: portNetworkOrder
    )
}

private let bonjourGetAddrInfoReply: DNSServiceGetAddrInfoReply = { _, flags, _, errorCode, _, address, _, rawContext in
    guard let rawContext else { return }
    let ctx = Unmanaged<NetworkDiscoveryService.BonjourAddrContext>.fromOpaque(rawContext).takeUnretainedValue()
    ctx.state?.didResolveAddress(
        context: ctx,
        errorCode: errorCode,
        flags: flags,
        sockaddrPtr: address
    )
}
