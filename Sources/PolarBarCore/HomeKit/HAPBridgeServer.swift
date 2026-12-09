// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HAPBridgeServer.swift — Native HAP-IP R2 Bridge TCP Server (``, ``)
//
// Coordinates the local Apple HomeKit Bridge on `NWListener`:
//   - Binds configured `homeKitPort` (`1024...65535`) or persisted
//     `lastAssignedPort`, falling back automatically to ephemeral `.any` (`0`)
//     on async `.failed(.posix(.EADDRINUSE))` when `homeKitPort == 0`.
//   - Registers/updates Bonjour `_hap._tcp` strictly via `HAPBonjourAdvertiser`.
//   - Enforces `maxConcurrentConnections = 16` and `30 s` idle/handshake
//     timeout ONLY prior to `Pair-Verify M4` upgrade (``).
//   - Enforces Pre-`M4` `470 Connection Authorization Required` gate,
//     Post-`M4` `400 Bad Request` gate on `/pair-setup` & `/pair-verify`, and
//     rejects any trailing plaintext bytes buffered after `Pair-Verify M3`.
//   - Serializes every outbound HTTP response AND `EVENT/1.0` notification per
//     session through a bounded (`256 KiB`) FIFO queue awaiting `.contentProcessed`
//     so multi-frame `GET /accessories` replies and `EVENT/1.0` pushes never
//     interleave or scramble ChaCha20-Poly1305 AEAD nonces.
// ============================================================================

import Foundation
import Network

/// Result reported back to `HAPBridgeServer` by `AppModel` after executing a conservative HAP command.
public struct HAPWriteExecutionResult: Sendable {
    public let hapStatus: HAPStatusCode
    public let requiresRollbackEvent: Bool

    public init(hapStatus: HAPStatusCode, requiresRollbackEvent: Bool = false) {
        self.hapStatus = hapStatus
        self.requiresRollbackEvent = requiresRollbackEvent
    }
}

/// Complete HAP-IP R2 server orchestrating `NWListener`, Bonjour, crypto sessions, and `EVENT/1.0`.
public final class HAPBridgeServer: @unchecked Sendable {
    public static let maxConcurrentConnections = 16
    public static let maxUnauthenticatedConnections = 4
    public static let maxQueuedRequestsPerSession = 16
    public static let maxPendingOutboundBytes = 256 * 1024
    public static let unverifiedHandshakeTimeout: Duration = .seconds(30)

    public typealias WriteExecutor = @Sendable (HAPUnitWriteCommand) async -> HAPWriteExecutionResult
    public typealias IdentifyHandler = @Sendable (UInt64) -> Void
    public typealias StateObserver = @Sendable (HAPBridgeRuntimeInfo) -> Void

    /// Live operational metrics published to `AppModel` and `HomeKitSettingsTabView`.
    public struct HAPBridgeRuntimeInfo: Equatable, Sendable {
        public let listeningPort: UInt16?
        public let pairedControllerCount: Int
        public let connectedControllerCount: Int
        public let configurationNumber: UInt16
        public let setupCode: String
        public let setupURI: String
        public let setupID: String
    }

    private final class OutboundItem: @unchecked Sendable {
        let data: Data
        let isEncrypted: Bool
        let closeAfterSend: Bool
        let onFlushed: (@Sendable () -> Void)?

        init(data: Data, isEncrypted: Bool, closeAfterSend: Bool = false, onFlushed: (@Sendable () -> Void)? = nil) {
            self.data = data
            self.isEncrypted = isEncrypted
            self.closeAfterSend = closeAfterSend
            self.onFlushed = onFlushed
        }
    }

    private final class ClientSession: @unchecked Sendable {
        let id = UUID()
        var sequence: UInt64 = 0
        let connection: NWConnection
        let crypto = HAPSessionCryptoContext()
        let sendQueue = DispatchQueue(label: "io.github.kepz62.polarbar.hap-session-send.\(UUID().uuidString)")
        let lock = NSLock()

        var plaintextBuffer = Data()
        var decryptedBuffer = Data()
        var preparedWrite: HAPPreparedWrite?
        var subscribedEVKeys: Set<String> = []
        var unverifiedTimeoutTask: Task<Void, Never>?
        var pendingEncryptedRequests: [HAPHTTPRequest] = []
        var processingTask: Task<Void, Never>?
        var isExecutingPut = false
        var activeWriteAcceptedValues: [String: HAPJSONValue] = [:]
        var deferredEventItems: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)] = []
        var closing = false
        var closed = false

        private var pendingOutbound: [OutboundItem] = []
        private var pendingBytes = 0
        private var isSending = false

        init(connection: NWConnection) {
            self.connection = connection
        }

        func enqueueOutbound(_ item: OutboundItem, onOverflow: @escaping @Sendable () -> Void) {
            let overflow = lock.withLock { () -> Bool in
                guard !closed else { return false }
                if item.closeAfterSend {
                    closing = true
                    plaintextBuffer.removeAll(keepingCapacity: false)
                    decryptedBuffer.removeAll(keepingCapacity: false)
                }
                if pendingBytes + item.data.count > HAPBridgeServer.maxPendingOutboundBytes {
                    return true
                }
                pendingOutbound.append(item)
                pendingBytes += item.data.count
                return false
            }
            if overflow {
                onOverflow()
                return
            }
            pumpNextSend()
        }

        private func pumpNextSend() {
            let next: OutboundItem? = lock.withLock {
                guard !closed, !isSending, !pendingOutbound.isEmpty else { return nil }
                isSending = true
                let first = pendingOutbound.removeFirst()
                pendingBytes = max(0, pendingBytes - first.data.count)
                return first
            }
            guard let item = next else { return }

            let wireData: Data
            if item.isEncrypted {
                guard let encrypted = try? crypto.encryptOutgoingAEAD(item.data) else {
                    lock.withLock {
                        isSending = false
                        closed = true
                    }
                    crypto.closeAndZeroize()
                    connection.cancel()
                    return
                }
                wireData = encrypted
            } else {
                wireData = item.data
            }

            connection.send(content: wireData, completion: .contentProcessed { [weak self] error in
                guard let self else {
                    item.onFlushed?()
                    return
                }
                item.onFlushed?()
                if error != nil || item.closeAfterSend {
                    self.lock.withLock {
                        self.isSending = false
                        self.closed = true
                        self.pendingOutbound.removeAll()
                        self.pendingBytes = 0
                    }
                    self.crypto.closeAndZeroize()
                    self.connection.cancel()
                    return
                }
                self.lock.withLock { self.isSending = false }
                self.pumpNextSend()
            })
        }

        func close() {
            let taskToCancel = lock.withLock { () -> Task<Void, Never>? in
                guard !closed else { return nil }
                closing = true
                closed = true
                plaintextBuffer.removeAll(keepingCapacity: false)
                decryptedBuffer.removeAll(keepingCapacity: false)
                pendingOutbound.removeAll()
                pendingBytes = 0
                pendingEncryptedRequests.removeAll()
                let pt = processingTask
                processingTask = nil
                unverifiedTimeoutTask?.cancel()
                unverifiedTimeoutTask = nil
                return pt
            }
            taskToCancel?.cancel()
            crypto.closeAndZeroize()
            connection.cancel()
        }
    }

    private struct CachedEventState {
        let isReachable: Bool
        let value: HAPJSONValue
    }

    private let pairingStore: HAPPairingStore
    private let database: HAPAccessoryDatabase
    private let cryptoCoordinator: HAPCryptoCoordinator
    private let advertiser = HAPBonjourAdvertiser()
    private let writeExecutor: WriteExecutor
    private let identifyHandler: IdentifyHandler
    private let stateObserver: StateObserver?

    private let networkQueue = DispatchQueue(label: "io.github.kepz62.polarbar.hap-listener")
    private let lock = NSLock()
    private var listener: NWListener?
    private var configuredPort: UInt16 = 0
    private var activePort: UInt16?
    private var allowWakeEphemeralFallback = false
    private var triedEphemeralFallback = false
    private var isRunning = false
    private var shouldBeRunning = false
    private var listenerFailedOrCancelled = false
    private var nextSessionSequence: UInt64 = 0
    private var sessions: [UUID: ClientSession] = [:]
    private var lastEventCache: [String: CachedEventState] = [:]
    private var lastUnpairedIdentifyAt: ContinuousClock.Instant?
    private var startContinuation: CheckedContinuation<UInt16, Error>?

    public init(
        pairingStore: HAPPairingStore,
        initialSnapshot: HAPDatabaseSnapshot,
        writeExecutor: @escaping WriteExecutor,
        identifyHandler: @escaping IdentifyHandler = { _ in },
        stateObserver: StateObserver? = nil
    ) {
        self.pairingStore = pairingStore
        self.database = HAPAccessoryDatabase(pairingStore: pairingStore, initialSnapshot: initialSnapshot)
        self.cryptoCoordinator = HAPCryptoCoordinator(pairingStore: pairingStore)
        self.writeExecutor = writeExecutor
        self.identifyHandler = identifyHandler
        self.stateObserver = stateObserver
        seedEventCache(from: database.currentEventValues())
    }

    deinit {
        stop()
    }

    /// Starts (or restarts on port change) the HAP TCP listener and Bonjour advertiser.
    @discardableResult
    public func start(configuredPort: Int) async throws -> UInt16 {
        try await startImpl(configuredPort: configuredPort, allowEphemeralFallback: false)
    }

    @discardableResult
    private func startImpl(configuredPort: Int, allowEphemeralFallback: Bool) async throws -> UInt16 {
        stop()

        let requestedPort: UInt16
        if (1024...65535).contains(configuredPort) {
            requestedPort = UInt16(configuredPort)
        } else {
            requestedPort = 0
        }

        let targetPort: UInt16
        if requestedPort != 0 {
            targetPort = requestedPort
        } else {
            let state = try pairingStore.loadOrCreate()
            if (1024...65535).contains(state.lastAssignedPort) {
                targetPort = UInt16(state.lastAssignedPort)
            } else {
                targetPort = 0
            }
        }

        return try await withCheckedThrowingContinuation { cont in
            lock.withLock {
                self.isRunning = true
                self.shouldBeRunning = true
                self.listenerFailedOrCancelled = false
                self.configuredPort = requestedPort
                self.allowWakeEphemeralFallback = allowEphemeralFallback
                self.triedEphemeralFallback = (targetPort == 0)
                self.startContinuation = cont
            }
            launchListener(on: targetPort)
        }
    }

    /// Stops listener, Bonjour advertisement, and all active controller TCP sessions.
    public func stop() {
        let (oldListener, oldSessions, pendingCont) = lock.withLock {
            isRunning = false
            shouldBeRunning = false
            listenerFailedOrCancelled = false
            activePort = nil
            let l = listener
            listener = nil
            let s = Array(sessions.values)
            sessions.removeAll()
            let c = startContinuation
            startContinuation = nil
            return (l, s, c)
        }
        pendingCont?.resume(throwing: CancellationError())
        advertiser.stop()
        oldListener?.cancel()
        for session in oldSessions {
            session.close()
        }
        publishRuntimeInfo()
    }

    /// Updates live AC/outdoor snapshot, detects `c#` topology changes, and pushes `EVENT/1.0` diffs.
    public func updateSnapshot(_ snapshot: HAPDatabaseSnapshot) {
        let (topologyChanged, newConfigNum) = database.updateSnapshot(snapshot)
        if topologyChanged {
            refreshBonjourTXT(explicitConfigNumber: newConfigNum)
        }
        pushSnapshotDiffs(forceAID: nil)
        publishRuntimeInfo()
    }

    /// Rotates bridge identity keys/PIN/setupID, closes all sessions, and re-registers Bonjour.
    @discardableResult
    public func resetPairings() throws -> HAPBridgeState {
        let rotated = try pairingStore.resetHomeKitPairings()
        let activeSessions = lock.withLock {
            let copy = Array(sessions.values)
            sessions.removeAll()
            return copy
        }
        for s in activeSessions {
            s.close()
        }
        cryptoCoordinator.resetSessionState()

        if let port = lock.withLock({ isRunning ? activePort : nil }) {
            let setupHash = HAPSetupPayload.setupHash(
                setupID: rotated.setupID,
                bridgeDeviceID: rotated.bridgeDeviceID
            )
            advertiser.start(
                port: port,
                bridgeDeviceID: rotated.bridgeDeviceID,
                configurationNumber: rotated.configurationNumber,
                isPaired: false,
                setupHash: setupHash
            )
        }
        publishRuntimeInfo()
        return rotated
    }

    /// Verifies Bonjour/listener health after macOS sleep wake or network route changes (``, ``).
    public func handleWakeOrNetworkChange(configuredPort: Int) async {
        // Evict dead/cancelled sessions (``).
        let deadSessions = lock.withLock { () -> [ClientSession] in
            var victims: [ClientSession] = []
            for (id, session) in sessions {
                let isClosed = session.lock.withLock { session.closed }
                let connDead: Bool
                switch session.connection.state {
                case .failed, .cancelled:
                    connDead = true
                default:
                    connDead = false
                }
                if isClosed || connDead {
                    victims.append(session)
                    sessions.removeValue(forKey: id)
                }
            }
            return victims
        }
        for victim in deadSessions {
            victim.close()
            cryptoCoordinator.sessionDisconnected(victim.crypto)
        }
        if !deadSessions.isEmpty {
            publishRuntimeInfo()
        }

        let (running, needsRecreate) = lock.withLock { () -> (Bool, Bool) in
            guard shouldBeRunning else { return (false, false) }
            return (true, listener == nil || listenerFailedOrCancelled || !isRunning)
        }
        guard running else { return }
        if needsRecreate {
            _ = try? await startImpl(configuredPort: configuredPort, allowEphemeralFallback: true)
        } else {
            refreshBonjourTXT(explicitConfigNumber: nil)
        }
    }

    internal func simulateListenerFailureForTesting() {
        let old = lock.withLock { () -> NWListener? in
            listenerFailedOrCancelled = true
            activePort = nil
            let l = listener
            listener = nil
            return l
        }
        old?.cancel()
        publishRuntimeInfo()
    }

    public func currentRuntimeInfo() -> HAPBridgeRuntimeInfo {
        let state = try? pairingStore.loadOrCreate()
        let (port, connectedCount) = lock.withLock { () -> (UInt16?, Int) in
            let encryptedCount = sessions.values.filter { $0.crypto.isEncrypted }.count
            return (activePort, encryptedCount)
        }
        let code = state?.setupCode ?? "000-00-000"
        let setupID = state?.setupID ?? "0000"
        return HAPBridgeRuntimeInfo(
            listeningPort: port,
            pairedControllerCount: state?.pairings.count ?? 0,
            connectedControllerCount: connectedCount,
            configurationNumber: state?.configurationNumber ?? 1,
            setupCode: code,
            setupURI: HAPSetupPayload.setupURI(setupCode: code, setupID: setupID),
            setupID: setupID
        )
    }

    // MARK: - `NWListener` Lifecycle & Async `EADDRINUSE` Fallback

    private func launchListener(on port: UInt16) {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.prohibitedInterfaceTypes = [.cellular]

        let nwPort: NWEndpoint.Port = (port == 0) ? .any : (NWEndpoint.Port(rawValue: port) ?? .any)
        let newListener: NWListener
        do {
            newListener = try NWListener(using: params, on: nwPort)
        } catch {
            let canFallback = lock.withLock { () -> Bool in
                guard (configuredPort == 0 || allowWakeEphemeralFallback), !triedEphemeralFallback else { return false }
                triedEphemeralFallback = true
                return true
            }
            if canFallback {
                launchListener(on: 0)
                return
            }
            let cont = lock.withLock { () -> CheckedContinuation<UInt16, Error>? in
                let c = startContinuation
                startContinuation = nil
                return c
            }
            cont?.resume(throwing: error)
            return
        }

        lock.withLock { self.listener = newListener }

        newListener.stateUpdateHandler = { [weak self] state in
            self?.handleListenerState(newListener, state: state)
        }
        newListener.newConnectionHandler = { [weak self] conn in
            self?.acceptConnection(conn)
        }
        newListener.start(queue: networkQueue)
    }

    private func handleListenerState(_ target: NWListener, state: NWListener.State) {
        let isCurrent = lock.withLock { listener === target && isRunning }
        guard isCurrent else { return }

        switch state {
        case .ready:
            guard let boundPort = target.port?.rawValue else { return }
            lock.withLock {
                activePort = boundPort
                listenerFailedOrCancelled = false
            }
            _ = try? pairingStore.update { $0.lastAssignedPort = Int(boundPort) }
            if let st = try? pairingStore.loadOrCreate() {
                let sh = HAPSetupPayload.setupHash(setupID: st.setupID, bridgeDeviceID: st.bridgeDeviceID)
                advertiser.start(
                    port: boundPort,
                    bridgeDeviceID: st.bridgeDeviceID,
                    configurationNumber: st.configurationNumber,
                    isPaired: st.isPaired,
                    setupHash: sh
                )
            }
            let cont = lock.withLock { () -> CheckedContinuation<UInt16, Error>? in
                let c = startContinuation
                startContinuation = nil
                return c
            }
            cont?.resume(returning: boundPort)
            publishRuntimeInfo()

        case .failed(let error):
            let shouldFallbackEphemeral = lock.withLock { () -> Bool in
                guard (configuredPort == 0 || allowWakeEphemeralFallback), !triedEphemeralFallback else { return false }
                if case .posix(let code) = error,
                   code == .EADDRINUSE || code == .EINVAL || code == .EADDRNOTAVAIL {
                    triedEphemeralFallback = true
                    listener = nil
                    return true
                }
                return false
            }
            if shouldFallbackEphemeral {
                target.cancel()
                launchListener(on: 0)
                return
            }
            let (cont, wasReady) = lock.withLock { () -> (CheckedContinuation<UInt16, Error>?, Bool) in
                let readyBefore = (activePort != nil)
                listenerFailedOrCancelled = true
                activePort = nil
                if listener === target { listener = nil }
                let c = startContinuation
                startContinuation = nil
                return (c, readyBefore)
            }
            target.cancel()
            if wasReady {
                advertiser.stop()
            }
            cont?.resume(throwing: error)
            publishRuntimeInfo()

        case .cancelled:
            let (cont, wasReady) = lock.withLock { () -> (CheckedContinuation<UInt16, Error>?, Bool) in
                let readyBefore = (activePort != nil)
                listenerFailedOrCancelled = true
                activePort = nil
                if listener === target { listener = nil }
                let c = startContinuation
                startContinuation = nil
                return (c, readyBefore)
            }
            target.cancel()
            if wasReady {
                advertiser.stop()
            }
            cont?.resume(throwing: CancellationError())
            publishRuntimeInfo()

        default:
            break
        }
    }

    // MARK: - TCP Connection Handling

    private func acceptConnection(_ connection: NWConnection) {
        let session = ClientSession(connection: connection)
        let (accepted, evicted) = lock.withLock { () -> (Bool, [ClientSession]) in
            guard isRunning else { return (false, []) }
            var toEvict: [ClientSession] = []

            func pickOldestUnencrypted() -> ClientSession? {
                let unencrypted = sessions.values.filter { !$0.crypto.isEncrypted }
                guard !unencrypted.isEmpty else { return nil }
                let nonSetup = unencrypted.filter { !cryptoCoordinator.isActivePairSetupSession($0.crypto.sessionID) }
                let pool = nonSetup.isEmpty ? unencrypted : nonSetup
                return pool.min(by: { $0.sequence < $1.sequence })
            }

            // Cap pre-M4 unauthenticated TCP connections and evict oldest so paired Home Hubs are never starved (``).
            while sessions.values.filter({ !$0.crypto.isEncrypted }).count >= Self.maxUnauthenticatedConnections {
                guard let victim = pickOldestUnencrypted() else { break }
                sessions.removeValue(forKey: victim.id)
                toEvict.append(victim)
            }

            while sessions.count >= Self.maxConcurrentConnections {
                guard let victim = pickOldestUnencrypted() else {
                    return (false, toEvict)
                }
                sessions.removeValue(forKey: victim.id)
                toEvict.append(victim)
            }

            nextSessionSequence &+= 1
            session.sequence = nextSessionSequence
            sessions[session.id] = session
            return (true, toEvict)
        }
        for victim in evicted {
            victim.close()
            cryptoCoordinator.sessionDisconnected(victim.crypto)
        }
        guard accepted else {
            connection.cancel()
            return
        }

        // Enforce 30s timeout ONLY while the session has not completed Pair-Verify M4 (``).
        session.lock.withLock {
            session.unverifiedTimeoutTask = Task { [weak self, weak session] in
                try? await Task.sleep(for: HAPBridgeServer.unverifiedHandshakeTimeout)
                guard let self, let session, !Task.isCancelled else { return }
                if !session.crypto.isEncrypted {
                    self.dropSession(session)
                }
            }
        }

        connection.stateUpdateHandler = { [weak self, weak session] state in
            guard let self, let session else { return }
            switch state {
            case .ready:
                if !Self.isPermittedLocalHomeKitPeer(session.connection.currentPath?.remoteEndpoint) {
                    self.dropSession(session)
                }
            case .failed, .cancelled:
                self.dropSession(session)
            default:
                break
            }
        }
        connection.start(queue: networkQueue)
        receiveNext(on: session)
    }

    /// Rejects off-link public WAN or VPN tunnel connections to `HAPBridgeServer` while permitting
    /// loopback (`127/8`, `::1`), RFC-1918 IPv4, RFC-4193 ULA (`fc00::/7`), link-local (`169.254/16`, `fe80::/10`),
    /// and peers on the on-link subnet prefix of any active non-tunnel local interface.
    internal static func isPermittedLocalHomeKitPeer(_ endpoint: NWEndpoint?) -> Bool {
        guard let endpoint, case .hostPort(let host, _) = endpoint else {
            return false
        }
        var raw = "\(host)".trimmingCharacters(in: .whitespacesAndNewlines)
        if let pct = raw.firstIndex(of: "%") {
            raw = String(raw[..<pct])
        }
        var v4 = in_addr()
        if inet_pton(AF_INET, raw, &v4) == 1 {
            let addr = UInt32(bigEndian: v4.s_addr)
            if (addr & 0xFF00_0000) == 0x7F00_0000 { return true } // 127.0.0.0/8 loopback
            if (addr & 0xFF00_0000) == 0x0A00_0000 { return true } // 10.0.0.0/8
            if (addr & 0xFFF0_0000) == 0xAC10_0000 { return true } // 172.16.0.0/12
            if (addr & 0xFFFF_0000) == 0xC0A8_0000 { return true } // RFC-1918 Class C /16 private range (0xC0A8 / 16)
            if (addr & 0xFFFF_0000) == 0xA9FE_0000 { return true } // 169.254.0.0/16 link-local
            return isOnLinkPhysicalSubnetIPv4(addr)
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, raw, &v6) == 1 {
            let bytes = withUnsafeBytes(of: &v6) { Array($0) }
            guard bytes.count == 16 else { return false }
            if bytes.dropLast().allSatisfy({ $0 == 0 }) && bytes[15] == 1 { return true } // ::1
            if (bytes[0] & 0xFE) == 0xFC { return true } // fc00::/7 ULA
            if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 { return true } // fe80::/10 link-local
            if bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xFF && bytes[11] == 0xFF {
                let mapped = (UInt32(bytes[12]) << 24) | (UInt32(bytes[13]) << 16) | (UInt32(bytes[14]) << 8) | UInt32(bytes[15])
                if (mapped & 0xFF00_0000) == 0x7F00_0000
                    || (mapped & 0xFF00_0000) == 0x0A00_0000
                    || (mapped & 0xFFF0_0000) == 0xAC10_0000
                    || (mapped & 0xFFFF_0000) == 0xC0A8_0000
                    || (mapped & 0xFFFF_0000) == 0xA9FE_0000 {
                    return true
                }
                return isOnLinkPhysicalSubnetIPv4(mapped)
            }
            return isOnLinkPhysicalSubnetIPv6(bytes)
        }
        return false
    }

    private static func isTunnelInterfaceName(_ name: String) -> Bool {
        let lower = name.lowercased()
        return lower.hasPrefix("utun") || lower.hasPrefix("ppp") || lower.hasPrefix("ipsec") || lower.hasPrefix("gif") || lower.hasPrefix("stf")
    }

    private static func isOnLinkPhysicalSubnetIPv4(_ targetHostOrder: UInt32) -> Bool {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return false }
        defer { freeifaddrs(first) }
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let ifa = cur {
            defer { cur = ifa.pointee.ifa_next }
            let flags = Int32(ifa.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0,
                  (flags & IFF_POINTOPOINT) == 0,
                  let namePtr = ifa.pointee.ifa_name,
                  !isTunnelInterfaceName(String(cString: namePtr)),
                  let addr = ifa.pointee.ifa_addr,
                  let mask = ifa.pointee.ifa_netmask,
                  addr.pointee.sa_family == sa_family_t(AF_INET),
                  mask.pointee.sa_family == sa_family_t(AF_INET) else {
                continue
            }
            let ifIP = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            let ifMask = mask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            if ifMask != 0 && (ifIP & ifMask) == (targetHostOrder & ifMask) {
                return true
            }
        }
        return false
    }

    private static func isOnLinkPhysicalSubnetIPv6(_ targetBytes: [UInt8]) -> Bool {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return false }
        defer { freeifaddrs(first) }
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let ifa = cur {
            defer { cur = ifa.pointee.ifa_next }
            let flags = Int32(ifa.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0,
                  (flags & IFF_POINTOPOINT) == 0,
                  let namePtr = ifa.pointee.ifa_name,
                  !isTunnelInterfaceName(String(cString: namePtr)),
                  let addr = ifa.pointee.ifa_addr,
                  let mask = ifa.pointee.ifa_netmask,
                  addr.pointee.sa_family == sa_family_t(AF_INET6),
                  mask.pointee.sa_family == sa_family_t(AF_INET6) else {
                continue
            }
            let ifBytes = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { ptr in
                var a = ptr.pointee.sin6_addr
                return withUnsafeBytes(of: &a) { Array($0) }
            }
            let maskBytes = mask.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { ptr in
                var m = ptr.pointee.sin6_addr
                return withUnsafeBytes(of: &m) { Array($0) }
            }
            guard ifBytes.count == 16, maskBytes.count == 16, maskBytes.contains(where: { $0 != 0 }) else { continue }
            var match = true
            for i in 0..<16 where (ifBytes[i] & maskBytes[i]) != (targetBytes[i] & maskBytes[i]) {
                match = false
                break
            }
            if match { return true }
        }
        return false
    }

    private func dropSession(_ session: ClientSession) {
        let removed = lock.withLock { sessions.removeValue(forKey: session.id) != nil }
        session.close()
        cryptoCoordinator.sessionDisconnected(session.crypto)
        if removed {
            publishRuntimeInfo()
        }
    }

    private func receiveNext(on session: ClientSession) {
        session.connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self, weak session] data, _, isComplete, error in
            guard let self, let session else { return }
            let isClosedOrClosing = session.lock.withLock { session.closed || session.closing }
            guard !isClosedOrClosing else { return }

            if let data, !data.isEmpty {
                self.processIncomingBytes(data, on: session)
            }
            if isComplete || error != nil {
                self.dropSession(session)
                return
            }
            let stillAccepting = session.lock.withLock { !session.closed && !session.closing }
            if stillAccepting {
                self.receiveNext(on: session)
            }
        }
    }

    private func processIncomingBytes(_ data: Data, on session: ClientSession) {
        guard session.lock.withLock({ !session.closed && !session.closing }) else { return }
        if !session.crypto.isEncrypted {
            session.plaintextBuffer.append(data)
            if session.plaintextBuffer.count > HAPHTTPCodec.maxTotalBufferBytes {
                let resp = HAPHTTPCodec.serializeResponse(statusCode: 400, reasonPhrase: "Bad Request", closeConnection: true)
                sendResponse(resp, encrypted: false, closeAfterSend: true, on: session)
                return
            }
            while true {
                let req: HAPHTTPRequest
                do {
                    guard let popped = try HAPHTTPCodec.popRequest(from: &session.plaintextBuffer) else {
                        break
                    }
                    req = popped
                } catch {
                    let resp = HAPHTTPCodec.serializeResponse(statusCode: 400, reasonPhrase: "Bad Request", closeConnection: true)
                    sendResponse(resp, encrypted: false, closeAfterSend: true, on: session)
                    return
                }

                // Pre-M4 HAP-IP R2 §6.7.6 `POST /identify` (only when unpaired + empty body).
                if req.method == "POST" && req.path == "/identify" {
                    let isPaired = (try? pairingStore.loadOrCreate().isPaired) ?? true
                    guard !isPaired, req.body.isEmpty else {
                        let resp = HAPHTTPCodec.serializeResponse(
                            statusCode: 400,
                            reasonPhrase: "Bad Request",
                            contentType: "application/hap+json",
                            body: Data("{\"status\":-70401}".utf8)
                        )
                        sendResponse(resp, encrypted: false, closeAfterSend: false, on: session)
                        return
                    }
                    let shouldTrigger = lock.withLock { () -> Bool in
                        let now = ContinuousClock.now
                        if let last = lastUnpairedIdentifyAt, now - last < .seconds(1) {
                            return false
                        }
                        lastUnpairedIdentifyAt = now
                        return true
                    }
                    if shouldTrigger {
                        identifyHandler(1)
                    }
                    let resp = HAPHTTPCodec.serializeResponse(statusCode: 204, reasonPhrase: "No Content")
                    sendResponse(resp, encrypted: false, closeAfterSend: false, on: session)
                    return
                }

                // Pre-M4 Gate: ONLY Pair-Setup, Pair-Verify, and unpaired /identify allowed over plaintext (``, ``).
                guard req.method == "POST" && (req.path == "/pair-setup" || req.path == "/pair-verify") else {
                    let resp = HAPHTTPCodec.serializeResponse(
                        statusCode: 470,
                        reasonPhrase: "Connection Authorization Required",
                        closeConnection: true
                    )
                    sendResponse(resp, encrypted: false, closeAfterSend: true, on: session)
                    return
                }

                if req.path == "/pair-setup" {
                    let wasPaired = (try? pairingStore.loadOrCreate().isPaired) ?? false
                    do {
                        let tlv = try cryptoCoordinator.handlePairSetup(tlvData: req.body, session: session.crypto)
                        let resp = HAPHTTPCodec.serializeResponse(
                            statusCode: 200,
                            reasonPhrase: "OK",
                            contentType: "application/pairing+tlv8",
                            body: tlv
                        )
                        sendResponse(resp, encrypted: false, closeAfterSend: false, on: session)
                        let nowPaired = (try? pairingStore.loadOrCreate().isPaired) ?? false
                        if !wasPaired && nowPaired {
                            refreshBonjourTXT(explicitConfigNumber: nil)
                            publishRuntimeInfo()
                        }
                    } catch {
                        let resp = HAPHTTPCodec.serializeResponse(statusCode: 400, reasonPhrase: "Bad Request", closeConnection: true)
                        sendResponse(resp, encrypted: false, closeAfterSend: true, on: session)
                        return
                    }
                } else { // /pair-verify
                    do {
                        let tlv = try cryptoCoordinator.handlePairVerify(tlvData: req.body, session: session.crypto)
                        if session.crypto.isEncrypted {
                            // Reject trailing pipelined plaintext bytes buffered after Pair-Verify M3 (``).
                            if !session.plaintextBuffer.isEmpty {
                                session.crypto.closeAndZeroize()
                                let resp = HAPHTTPCodec.serializeResponse(statusCode: 400, reasonPhrase: "Bad Request", closeConnection: true)
                                sendResponse(resp, encrypted: false, closeAfterSend: true, on: session)
                                return
                            }
                            session.lock.withLock {
                                session.unverifiedTimeoutTask?.cancel()
                                session.unverifiedTimeoutTask = nil
                            }
                            // Send Pair-Verify M4 in plaintext before AEAD frames follow.
                            let resp = HAPHTTPCodec.serializeResponse(
                                statusCode: 200,
                                reasonPhrase: "OK",
                                contentType: "application/pairing+tlv8",
                                body: tlv
                            )
                            sendResponse(resp, encrypted: false, closeAfterSend: false, on: session)
                            publishRuntimeInfo()
                            return
                        } else {
                            let resp = HAPHTTPCodec.serializeResponse(
                                statusCode: 200,
                                reasonPhrase: "OK",
                                contentType: "application/pairing+tlv8",
                                body: tlv
                            )
                            sendResponse(resp, encrypted: false, closeAfterSend: false, on: session)
                        }
                    } catch {
                        let resp = HAPHTTPCodec.serializeResponse(statusCode: 400, reasonPhrase: "Bad Request", closeConnection: true)
                        sendResponse(resp, encrypted: false, closeAfterSend: true, on: session)
                        return
                    }
                }
            }
            return
        }

        // Encrypted AEAD Session Path
        let plainChunks: [Data]
        do {
            plainChunks = try session.crypto.decryptIncomingAEAD(data)
        } catch {
            dropSession(session)
            return
        }

        for chunk in plainChunks {
            session.decryptedBuffer.append(chunk)
        }
        if session.decryptedBuffer.count > HAPHTTPCodec.maxTotalBufferBytes {
            let resp = HAPHTTPCodec.serializeResponse(statusCode: 400, reasonPhrase: "Bad Request", closeConnection: true)
            sendResponse(resp, encrypted: true, closeAfterSend: true, on: session)
            return
        }

        var poppedRequests: [HAPHTTPRequest] = []
        while true {
            let req: HAPHTTPRequest
            do {
                guard let popped = try HAPHTTPCodec.popRequest(from: &session.decryptedBuffer) else {
                    break
                }
                req = popped
            } catch {
                let resp = HAPHTTPCodec.serializeResponse(statusCode: 400, reasonPhrase: "Bad Request", closeConnection: true)
                sendResponse(resp, encrypted: true, closeAfterSend: true, on: session)
                return
            }

            // Post-M4 Gate: disallow Pair-Setup / Pair-Verify on already upgraded connections (``).
            if req.path == "/pair-setup" || req.path == "/pair-verify" {
                let resp = HAPHTTPCodec.serializeResponse(statusCode: 400, reasonPhrase: "Bad Request", closeConnection: true)
                sendResponse(resp, encrypted: true, closeAfterSend: true, on: session)
                return
            }

            poppedRequests.append(req)
        }

        guard !poppedRequests.isEmpty else { return }

        // Enqueue encrypted requests in strict per-session FIFO order (``).
        let overflow = session.lock.withLock { () -> Bool in
            guard !session.closed else { return false }
            if session.pendingEncryptedRequests.count + poppedRequests.count > Self.maxQueuedRequestsPerSession {
                return true
            }
            session.pendingEncryptedRequests.append(contentsOf: poppedRequests)
            if session.processingTask == nil {
                session.processingTask = Task { [weak self, weak session] in
                    guard let self, let session else { return }
                    await self.drainEncryptedRequests(on: session)
                }
            }
            return false
        }
        if overflow {
            dropSession(session)
        }
    }

    private func drainEncryptedRequests(on session: ClientSession) async {
        while true {
            let nextReq: HAPHTTPRequest? = session.lock.withLock {
                guard !session.closed, !session.pendingEncryptedRequests.isEmpty else {
                    session.processingTask = nil
                    return nil
                }
                return session.pendingEncryptedRequests.removeFirst()
            }
            guard let req = nextReq else { return }
            if Task.isCancelled {
                session.lock.withLock { session.processingTask = nil }
                return
            }
            await handleEncryptedRequestAsync(req, on: session)
        }
    }

    private func handleEncryptedRequestAsync(_ req: HAPHTTPRequest, on session: ClientSession) async {
        switch (req.method, req.path) {
        case ("GET", "/accessories"):
            do {
                let body = try database.buildAccessoriesJSON()
                let resp = HAPHTTPCodec.serializeResponse(statusCode: 200, reasonPhrase: "OK", contentType: "application/hap+json", body: body)
                sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)
            } catch {
                let resp = HAPHTTPCodec.serializeResponse(statusCode: 500, reasonPhrase: "Internal Server Error")
                sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)
            }

        case ("GET", "/characteristics"):
            let subscribed = session.lock.withLock { session.subscribedEVKeys }
            do {
                let outcome = try database.handleGetCharacteristics(queryItems: req.queryItems, subscribedEVKeys: subscribed)
                let phrase = outcome.statusCode == 207 ? "Multi-Status" : (outcome.statusCode == 400 ? "Bad Request" : "OK")
                let resp = HAPHTTPCodec.serializeResponse(
                    statusCode: outcome.statusCode,
                    reasonPhrase: phrase,
                    contentType: outcome.body.isEmpty ? nil : "application/hap+json",
                    body: outcome.body
                )
                sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)
            } catch {
                let resp = HAPHTTPCodec.serializeResponse(statusCode: 400, reasonPhrase: "Bad Request")
                sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)
            }

        case ("PUT", "/prepare"):
            let res = database.handlePutPrepare(body: req.body)
            session.lock.withLock {
                if let prep = res.preparedWrite {
                    session.preparedWrite = prep
                } else {
                    session.preparedWrite = nil
                }
            }
            let resp = HAPHTTPCodec.serializeResponse(statusCode: res.statusCode, reasonPhrase: "OK", contentType: "application/hap+json", body: res.body)
            sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)

        case ("PUT", "/characteristics"):
            do {
                var prepared = session.lock.withLock { session.preparedWrite }
                var subscribed = session.lock.withLock { session.subscribedEVKeys }
                let output = try database.handlePutCharacteristics(
                    body: req.body,
                    preparedWrite: &prepared,
                    subscribedEVKeys: &subscribed,
                    onIdentify: identifyHandler
                )
                session.lock.withLock {
                    session.preparedWrite = prepared
                    session.subscribedEVKeys = subscribed
                }

                var acceptedMap: [String: HAPJSONValue] = [:]
                for item in output.acceptedValues {
                    acceptedMap["\(item.aid).\(item.iid)"] = item.value
                }

                if output.pendingCommands.isEmpty {
                    let phrase = output.statusCode == 204 ? "No Content" : (output.statusCode == 207 ? "Multi-Status" : "Bad Request")
                    let resp = HAPHTTPCodec.serializeResponse(
                        statusCode: output.statusCode,
                        reasonPhrase: phrase,
                        contentType: (output.responseJSON?.isEmpty == false) ? "application/hap+json" : nil,
                        body: output.responseJSON ?? Data()
                    )
                    sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)
                    if !output.eventNotifications.isEmpty {
                        broadcastExplicitEvents(
                            output.eventNotifications,
                            suppressingWriterSession: session,
                            acceptedValues: acceptedMap
                        )
                    }
                    for aid in output.rollbackAIDs {
                        pushSnapshotDiffs(
                            forceAID: aid,
                            suppressingWriterSession: session,
                            acceptedValues: acceptedMap
                        )
                    }
                    return
                }

                // Execute and finalize synchronously inside the per-session FIFO drain loop (``, ``).
                await executeAndFinalizePut(
                    originalBody: req.body,
                    preliminaryJSON: output.responseJSON,
                    commands: output.pendingCommands,
                    acceptedValues: acceptedMap,
                    immediateEvents: output.eventNotifications,
                    initialRollbackAIDs: output.rollbackAIDs,
                    on: session
                )
            } catch {
                let resp = HAPHTTPCodec.serializeResponse(statusCode: 400, reasonPhrase: "Bad Request")
                sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)
            }

        case ("POST", "/identify"):
            let resp = HAPHTTPCodec.serializeResponse(
                statusCode: 400,
                reasonPhrase: "Bad Request",
                contentType: "application/hap+json",
                body: Data("{\"status\":-70401}".utf8)
            )
            sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)

        case ("POST", "/pairings"):
            do {
                let outcome = try cryptoCoordinator.handlePairings(
                    tlvData: req.body,
                    isAdminSession: session.crypto.controllerIsAdmin,
                    callerIdentifier: session.crypto.controllerIdentifier
                )
                let resp = HAPHTTPCodec.serializeResponse(
                    statusCode: 200,
                    reasonPhrase: "OK",
                    contentType: "application/pairing+tlv8",
                    body: outcome.responseTLV
                )

                let sessionsToDrop: [ClientSession] = lock.withLock {
                    if outcome.purgedAllPairings {
                        let all = Array(sessions.values)
                        sessions.removeAll()
                        return all
                    } else if let removedID = outcome.removedControllerIdentifier {
                        let matching = sessions.values.filter { $0.crypto.controllerIdentifier == removedID }
                        for s in matching { sessions.removeValue(forKey: s.id) }
                        return matching
                    } else if let demotedID = outcome.demotedControllerIdentifier {
                        let matching = sessions.values.filter { $0.crypto.controllerIdentifier == demotedID }
                        for s in matching {
                            s.crypto.revokeAdminPrivilege()
                            sessions.removeValue(forKey: s.id)
                        }
                        return matching
                    }
                    return []
                }

                if outcome.purgedAllPairings || outcome.removedControllerIdentifier != nil {
                    refreshBonjourTXT(explicitConfigNumber: nil)
                }

                // Flush 200 OK `.contentProcessed` cleanly before terminating removed/demoted controller sockets.
                let currentIncluded = sessionsToDrop.contains { $0 === session }
                let otherSessions = sessionsToDrop.filter { $0 !== session }
                for other in otherSessions {
                    other.close()
                }
                sendResponse(resp, encrypted: true, closeAfterSend: currentIncluded, on: session) { [weak self] in
                    self?.publishRuntimeInfo()
                }
                if !currentIncluded {
                    publishRuntimeInfo()
                }
            } catch {
                let resp = HAPHTTPCodec.serializeResponse(statusCode: 400, reasonPhrase: "Bad Request")
                sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)
            }

        default:
            let resp = HAPHTTPCodec.serializeResponse(statusCode: 404, reasonPhrase: "Not Found")
            sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)
        }
    }

    private func executeAndFinalizePut(
        originalBody: Data,
        preliminaryJSON: Data?,
        commands: [HAPUnitWriteCommand],
        acceptedValues: [String: HAPJSONValue],
        immediateEvents: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)],
        initialRollbackAIDs: [UInt64] = [],
        on session: ClientSession
    ) async {
        var commandErrorsByAID: [UInt64: Int] = [:]
        var rollbackAIDs: [UInt64] = initialRollbackAIDs
        var remainingAcceptedValues = acceptedValues

        session.lock.withLock {
            session.isExecutingPut = true
            session.activeWriteAcceptedValues = remainingAcceptedValues
            session.deferredEventItems.removeAll()
        }
        defer {
            session.lock.withLock {
                session.isExecutingPut = false
                session.activeWriteAcceptedValues.removeAll()
                session.deferredEventItems.removeAll()
            }
        }

        for cmd in commands {
            if session.lock.withLock({ session.closed }) || Task.isCancelled {
                return
            }
            let res = await writeExecutor(cmd)
            if res.hapStatus != .success {
                commandErrorsByAID[cmd.aid] = res.hapStatus.rawValue
            }
            if res.hapStatus != .success || res.requiresRollbackEvent {
                let aidPrefix = "\(cmd.aid)."
                remainingAcceptedValues = remainingAcceptedValues.filter { !$0.key.hasPrefix(aidPrefix) }
                session.lock.withLock {
                    session.activeWriteAcceptedValues = remainingAcceptedValues
                }
                if res.requiresRollbackEvent {
                    rollbackAIDs.append(cmd.aid)
                }
            }
        }

        if session.lock.withLock({ session.closed }) || Task.isCancelled {
            return
        }

        do {
            let final = try database.finalizePutResponse(
                originalBody: originalBody,
                preliminaryResponseJSON: preliminaryJSON,
                commandErrorsByAID: commandErrorsByAID
            )
            let phrase = final.statusCode == 204 ? "No Content" : "Multi-Status"
            let resp = HAPHTTPCodec.serializeResponse(
                statusCode: final.statusCode,
                reasonPhrase: phrase,
                contentType: (final.body?.isEmpty == false) ? "application/hap+json" : nil,
                body: final.body ?? Data()
            )
            sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)
        } catch {
            let resp = HAPHTTPCodec.serializeResponse(statusCode: 500, reasonPhrase: "Internal Server Error")
            sendResponse(resp, encrypted: true, closeAfterSend: false, on: session)
        }

        // Release writer-session buffering AFTER HTTP response is queued (``, HAP-IP R2 §6.8),
        // then flush buffered events (suppressing unchanged accepted writes while keeping peer/rollback events).
        let deferredForWriter = session.lock.withLock { () -> [(aid: UInt64, iid: UInt64, value: HAPJSONValue)] in
            let items = session.deferredEventItems
            session.isExecutingPut = false
            session.activeWriteAcceptedValues.removeAll()
            session.deferredEventItems.removeAll()
            return items
        }

        if !deferredForWriter.isEmpty {
            flushDeferredWriterEvents(deferredForWriter, acceptedValues: remainingAcceptedValues, on: session)
        }
        if !immediateEvents.isEmpty {
            broadcastExplicitEvents(
                immediateEvents,
                suppressingWriterSession: session,
                acceptedValues: remainingAcceptedValues
            )
        }
        // Push updated state diffs and forced rollbacks to ALL subscribed sessions (including writer).
        for aid in rollbackAIDs {
            pushSnapshotDiffs(
                forceAID: aid,
                suppressingWriterSession: session,
                acceptedValues: remainingAcceptedValues
            )
        }
        pushSnapshotDiffs(
            forceAID: nil,
            suppressingWriterSession: session,
            acceptedValues: remainingAcceptedValues
        )
    }

    private func sendResponse(
        _ data: Data,
        encrypted: Bool,
        closeAfterSend: Bool,
        on session: ClientSession,
        onFlushed: (@Sendable () -> Void)? = nil
    ) {
        let item = OutboundItem(
            data: data,
            isEncrypted: encrypted,
            closeAfterSend: closeAfterSend,
            onFlushed: onFlushed
        )
        session.enqueueOutbound(item) { [weak self, weak session] in
            if let session {
                self?.dropSession(session)
            }
        }
    }

    // MARK: - `EVENT/1.0` Diff & Push

    private func seedEventCache(from values: [(aid: UInt64, iid: UInt64, isReachable: Bool, value: HAPJSONValue)]) {
        lock.withLock {
            lastEventCache.removeAll()
            for entry in values {
                let key = "\(entry.aid).\(entry.iid)"
                lastEventCache[key] = CachedEventState(
                    isReachable: entry.isReachable,
                    value: entry.value
                )
            }
        }
    }

    private func pushSnapshotDiffs(
        forceAID: UInt64?,
        suppressingWriterSession: ClientSession? = nil,
        acceptedValues: [String: HAPJSONValue] = [:]
    ) {
        let current = database.currentEventValues()
        var changedEvents: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)] = []

        lock.withLock {
            var presentKeys = Set<String>()
            for entry in current {
                let key = "\(entry.aid).\(entry.iid)"
                presentKeys.insert(key)

                // Suppress stale/fallback live telemetry pushes when offline (``): emit only 23, 24, 109.
                if !entry.isReachable && entry.iid != 23 && entry.iid != 24 && entry.iid != 109 {
                    continue
                }

                if let forceAID, entry.aid == forceAID {
                    changedEvents.append((entry.aid, entry.iid, entry.value))
                    lastEventCache[key] = CachedEventState(isReachable: entry.isReachable, value: entry.value)
                    continue
                }

                if let prev = lastEventCache[key] {
                    if prev.isReachable != entry.isReachable || prev.value != entry.value {
                        changedEvents.append((entry.aid, entry.iid, entry.value))
                    }
                } else {
                    changedEvents.append((entry.aid, entry.iid, entry.value))
                }
                lastEventCache[key] = CachedEventState(isReachable: entry.isReachable, value: entry.value)
            }
            lastEventCache = lastEventCache.filter { presentKeys.contains($0.key) }
        }

        if !changedEvents.isEmpty {
            broadcastExplicitEvents(
                changedEvents,
                suppressingWriterSession: suppressingWriterSession,
                acceptedValues: acceptedValues
            )
        }
    }

    private func flushDeferredWriterEvents(
        _ deferred: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)],
        acceptedValues: [String: HAPJSONValue],
        on session: ClientSession
    ) {
        var latestByKey: [String: (aid: UInt64, iid: UInt64, value: HAPJSONValue)] = [:]
        var orderedKeys: [String] = []
        for item in deferred {
            let key = "\(item.aid).\(item.iid)"
            if latestByKey[key] == nil {
                orderedKeys.append(key)
            }
            latestByKey[key] = item
        }
        let subs = session.lock.withLock { session.subscribedEVKeys }
        let itemsToSend: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)] = orderedKeys.compactMap { key in
            guard subs.contains(key), let item = latestByKey[key] else { return nil }
            if let accepted = acceptedValues[key], accepted == item.value {
                return nil
            }
            return item
        }
        guard !itemsToSend.isEmpty else { return }
        let payloadItems: [[String: Any]] = itemsToSend.map { item in
            ["aid": item.aid, "iid": item.iid, "value": item.value.jsonObject]
        }
        guard let body = try? JSONSerialization.data(
            withJSONObject: ["characteristics": payloadItems],
            options: [.sortedKeys, .withoutEscapingSlashes]
        ) else { return }
        let packet = HAPHTTPCodec.serializeEvent(body: body)
        sendResponse(packet, encrypted: true, closeAfterSend: false, on: session)
    }

    private func broadcastExplicitEvents(
        _ events: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)],
        suppressingWriterSession: ClientSession? = nil,
        acceptedValues: [String: HAPJSONValue] = [:]
    ) {
        let activeSessions = lock.withLock { Array(sessions.values) }
        for session in activeSessions {
            guard session.crypto.isEncrypted else { continue }
            let subs = session.lock.withLock { session.subscribedEVKeys }
            let filtered = events.filter { subs.contains("\($0.aid).\($0.iid)") }
            guard !filtered.isEmpty else { continue }

            let shouldBuffer = session.lock.withLock { () -> Bool in
                if session.isExecutingPut {
                    session.deferredEventItems.append(contentsOf: filtered)
                    return true
                }
                return false
            }
            if shouldBuffer {
                continue
            }

            let sessionFiltered: [(aid: UInt64, iid: UInt64, value: HAPJSONValue)]
            if let writer = suppressingWriterSession, session === writer, !acceptedValues.isEmpty {
                sessionFiltered = filtered.filter { item in
                    let key = "\(item.aid).\(item.iid)"
                    if let accepted = acceptedValues[key], accepted == item.value {
                        return false
                    }
                    return true
                }
            } else {
                sessionFiltered = filtered
            }
            guard !sessionFiltered.isEmpty else { continue }

            let payloadItems: [[String: Any]] = sessionFiltered.map { item in
                ["aid": item.aid, "iid": item.iid, "value": item.value.jsonObject]
            }
            guard let body = try? JSONSerialization.data(
                withJSONObject: ["characteristics": payloadItems],
                options: [.sortedKeys, .withoutEscapingSlashes]
            ) else { continue }

            let packet = HAPHTTPCodec.serializeEvent(body: body)
            sendResponse(packet, encrypted: true, closeAfterSend: false, on: session)
        }
    }

    private func refreshBonjourTXT(explicitConfigNumber: UInt16?) {
        guard let st = try? pairingStore.loadOrCreate() else { return }
        let isRunningNow = lock.withLock { isRunning }
        guard isRunningNow else { return }
        let sh = HAPSetupPayload.setupHash(setupID: st.setupID, bridgeDeviceID: st.bridgeDeviceID)
        advertiser.updateTXT(
            bridgeDeviceID: st.bridgeDeviceID,
            configurationNumber: explicitConfigNumber ?? st.configurationNumber,
            isPaired: st.isPaired,
            setupHash: sh
        )
    }

    private func publishRuntimeInfo() {
        stateObserver?(currentRuntimeInfo())
    }
}
