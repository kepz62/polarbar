// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// UnitHTTPTransport.swift — Hardened Single-Write HTTP/1.1 & TOFU TLS Transport
//
// Communicates with compatible split-AC modules over TCP port 51443 using NWConnection.
//
// Embedded Hardware & Security Controls:
//   1. Single-Packet HTTP Header + Body: Packs HTTP/1.1 headers and JSON body
//      into one contiguous Data buffer for Firmware 025's mbedTLS parser.
//   2. CRLF & Command Injection Guard (``): `buildHTTPRequest` validates
//      `host`, `port`, and `command` through `EndpointSecurityValidator`.
//   3. Strict Response Bounds & Anti-Smuggling (``): Enforces 8 KB header
//      and 64 KB body limits, parses headers once, rejects `Transfer-Encoding`,
//      and rejects conflicting duplicate `Content-Length` headers.
//   4. TOFU Leaf Certificate Pinning & Zero HTTP Downgrade (``): Computes
//      leaf X.509 SHA-256 fingerprint via CryptoKit (`Security` + `CryptoKit`)
//      and validates against `TLSPinStore`. Never silently downgrades HTTPS
//      connections to unencrypted HTTP.
//   5. ConnectionSession ARC Retention & Early Completion: Holds `selfRetain`
//      until finish and completes immediately once `Content-Length` arrives.
//   6. Fast-Fail ECONNREFUSED + Bounded Retry (``): 300 ms backoff before
//      `connectTimeout` retry; 500 ms backoff before `ECONNREFUSED` retry.
// ============================================================================

import CryptoKit
import Foundation
import Network
import Security

/// Result of evaluating a server's leaf certificate SHA-256 against `TLSPinStore`.
public enum TLSPinDecision: Equatable, Sendable {
    case acceptMatch
    case acceptFirstUse
    case rejectMismatch(expectedPrefix: String, actualPrefix: String)
}

/// Abstraction enabling UnitClient & AppModel tests to inject `SimulatedACDevice`.
public protocol UnitHTTPTransportProtocol: Sendable {
    /// Sends a single Beaver JSON POST command and returns `(responseJSONData, usedScheme)`.
    func send(
        host: String,
        port: Int,
        scheme: String,
        command: String,
        body: Data
    ) async throws -> (data: Data, usedScheme: String)

    /// Pin-aware overload supporting explicit `airconId` TOFU keys.
    func send(
        host: String,
        port: Int,
        scheme: String,
        command: String,
        body: Data,
        pinKey: String?,
        recordOnFirstUse: Bool
    ) async throws -> (data: Data, usedScheme: String)

    /// Pin-aware overload also returning the observed leaf TLS certificate SHA-256 (``).
    func sendWithMetadata(
        host: String,
        port: Int,
        scheme: String,
        command: String,
        body: Data,
        pinKey: String?,
        recordOnFirstUse: Bool
    ) async throws -> (data: Data, usedScheme: String, tlsFingerprint: String?)
}

public extension UnitHTTPTransportProtocol {
    func send(
        host: String,
        port: Int,
        scheme: String,
        command: String,
        body: Data,
        pinKey: String?,
        recordOnFirstUse: Bool
    ) async throws -> (data: Data, usedScheme: String) {
        try await send(host: host, port: port, scheme: scheme, command: command, body: body)
    }

    func sendWithMetadata(
        host: String,
        port: Int,
        scheme: String,
        command: String,
        body: Data,
        pinKey: String?,
        recordOnFirstUse: Bool
    ) async throws -> (data: Data, usedScheme: String, tlsFingerprint: String?) {
        let res = try await send(
            host: host,
            port: port,
            scheme: scheme,
            command: command,
            body: body,
            pinKey: pinKey,
            recordOnFirstUse: recordOnFirstUse
        )
        return (res.data, res.usedScheme, nil)
    }
}

/// Parsed HTTP/1.1 response returned by `UnitHTTPTransport.parseHTTPResponse(_:)`.
public struct UnitHTTPResponse: Equatable, Sendable {
    public let statusCode: Int
    public let headers: [String: String]
    public let body: Data

    public init(statusCode: Int, headers: [String: String], body: Data) {
        self.statusCode = statusCode
        self.headers = headers
        self.body = body
    }
}

/// Transport-level errors surfaced by `UnitHTTPTransport`.
public enum UnitHTTPTransportError: Error, LocalizedError, Equatable {
    case invalidEndpoint(String)
    case connectTimeout
    case readTimeout
    case connectionRefused
    case malformedResponse
    case responseTooLarge
    case httpError(statusCode: Int, body: String)
    case tlsError(String)
    case tlsCertificateMismatch(expectedPrefix: String, actualPrefix: String)
    case connectionFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidEndpoint(let details):
            return "Invalid endpoint: \(details)"
        case .connectTimeout:
            return L10n.errorConnectTimeout
        case .readTimeout:
            return L10n.errorReadTimeout
        case .connectionRefused:
            return L10n.errorConnectionRefused
        case .malformedResponse:
            return L10n.errorMalformedResponse
        case .responseTooLarge:
            return "Response exceeded maximum allowed HTTP header/body size."
        case .httpError(let statusCode, let body):
            if body.isEmpty {
                return "HTTP \(statusCode)"
            }
            return "HTTP \(statusCode): \(body)"
        case .tlsError(let details):
            return "TLS error: \(details)"
        case .tlsCertificateMismatch(let expectedPrefix, let actualPrefix):
            return "TLS certificate mismatch (expected \(expectedPrefix)…, got \(actualPrefix)…)."
        case .connectionFailed(let details):
            return "Connection failed: \(details)"
        }
    }

    /// Invariant English CLI error message ignoring process-global `L10n.currentLanguage` (``).
    public var cliMessage: String {
        switch self {
        case .invalidEndpoint(let details):
            return "Invalid endpoint: \(details)"
        case .connectTimeout:
            return L10n.string("error.connect_timeout", language: .en)
        case .readTimeout:
            return L10n.string("error.read_timeout", language: .en)
        case .connectionRefused:
            return L10n.string("error.connection_refused", language: .en)
        case .malformedResponse:
            return L10n.string("error.malformed_response", language: .en)
        case .responseTooLarge:
            return "Response exceeded maximum allowed HTTP header/body size."
        case .httpError(let statusCode, let body):
            if body.isEmpty {
                return "HTTP \(statusCode)"
            }
            return "HTTP \(statusCode): \(body)"
        case .tlsError(let details):
            return "TLS error: \(details)"
        case .tlsCertificateMismatch(let expectedPrefix, let actualPrefix):
            return "TLS certificate mismatch (expected \(expectedPrefix)…, got \(actualPrefix)…)."
        case .connectionFailed(let details):
            return "Connection failed: \(details)"
        }
    }
}

/// Production `NWConnection` transport implementing hardened WF-RAC HTTP/1.1 + TOFU TLS.
public final class UnitHTTPTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
    /// Maximum allowed HTTP header block before rejecting (``).
    public static let maxHeaderBytes = 8_192
    /// Maximum allowed HTTP response body before rejecting (``).
    public static let maxBodyBytes = 65_536
    /// Hard total receive buffer ceiling (`maxHeaderBytes + maxBodyBytes`).
    public static let maxTotalResponseBytes = maxHeaderBytes + maxBodyBytes

    private static let connectionQueuePool: [DispatchQueue] = (0..<4).map { idx in
        DispatchQueue(label: "io.github.kepz62.polarbar.nwconnection.\(idx)")
    }
    private static let queuePoolLock = NSLock()
    private static var queuePoolIndex: Int = 0

    /// Bounded set of `host:port` endpoints that negotiated TLS 1.3 after rejecting TLS 1.2.
    private static let tls13EndpointsLock = NSLock()
    private static var tls13PreferredEndpoints: Set<String> = []

    private static func prefersTLS13(endpointKey: String) -> Bool {
        tls13EndpointsLock.withLock { tls13PreferredEndpoints.contains(endpointKey) }
    }

    private static func recordTLS13Preference(endpointKey: String) {
        tls13EndpointsLock.withLock {
            if tls13PreferredEndpoints.count >= 128 {
                tls13PreferredEndpoints.removeAll(keepingCapacity: true)
            }
            tls13PreferredEndpoints.insert(endpointKey)
        }
    }

    public static func clearTLS13Preference(host: String, port: Int) {
        let key = "\(host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()):\(port)"
        _ = tls13EndpointsLock.withLock {
            tls13PreferredEndpoints.remove(key)
        }
    }

    public static func clearAllTLS13Preferences() {
        tls13EndpointsLock.withLock {
            tls13PreferredEndpoints.removeAll()
        }
    }

    private static let dnsResolutionQueue = DispatchQueue(
        label: "io.github.kepz62.polarbar.dns-resolve",
        qos: .userInitiated,
        attributes: .concurrent
    )

    /// Selects a validated private LAN connect IP from pre-resolved DNS addresses,
    /// preferring RFC-1918 IPv4 first (for dual-stack `.local` compatibility) then RFC-4193 ULA IPv6,
    /// and failing closed before any TCP/TLS handshake if all candidates are restricted (loopback/link-local/WAN).
    internal static func selectPinnedConnectIP(from resolvedIPs: [String]) throws -> String {
        let allowed = resolvedIPs.filter { !EndpointSecurityValidator.isRestrictedDNSRebindingAddress($0) }
        guard !allowed.isEmpty else {
            throw UnitHTTPTransportError.invalidEndpoint("Blocked DNS rebinding to restricted address.")
        }
        if let ipv4 = allowed.first(where: { !$0.contains(":") }) {
            return ipv4
        }
        return allowed[0]
    }

    private static func resolveAndValidateConnectTarget(
        for validHost: String,
        timeoutSeconds: TimeInterval
    ) async throws -> String {
        if EndpointSecurityValidator.isIPAddressLiteral(validHost) {
            return validHost
        }

        final class LookupState: @unchecked Sendable {
            let lock = NSLock()
            var resumed = false
            func tryResume() -> Bool {
                lock.withLock {
                    guard !resumed else { return false }
                    resumed = true
                    return true
                }
            }
        }

        let state = LookupState()
        let resolvedIPs: [String] = try await withCheckedThrowingContinuation { continuation in
            let boundedTimeout = max(0.5, min(timeoutSeconds, 10.0))
            dnsResolutionQueue.asyncAfter(deadline: .now() + boundedTimeout) {
                if state.tryResume() {
                    continuation.resume(throwing: UnitHTTPTransportError.connectTimeout)
                }
            }
            dnsResolutionQueue.async {
                var hints = addrinfo()
                hints.ai_socktype = SOCK_STREAM
                hints.ai_family = AF_UNSPEC
                var res: UnsafeMutablePointer<addrinfo>?
                let status = getaddrinfo(validHost, nil, &hints, &res)
                defer {
                    if let res { freeaddrinfo(res) }
                }
                guard status == 0, let head = res else {
                    if state.tryResume() {
                        continuation.resume(throwing: UnitHTTPTransportError.connectionFailed("DNS lookup failed for \(validHost)."))
                    }
                    return
                }
                var ips: [String] = []
                var seen: Set<String> = []
                var cur: UnsafeMutablePointer<addrinfo>? = head
                while let info = cur {
                    if let addr = info.pointee.ai_addr {
                        if info.pointee.ai_family == AF_INET {
                            var sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                            if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                                let ip = String(cString: buf)
                                if seen.insert(ip).inserted { ips.append(ip) }
                            }
                        } else if info.pointee.ai_family == AF_INET6 {
                            var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                            if inet_ntop(AF_INET6, &sin6.sin6_addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                                let ip = String(cString: buf)
                                if seen.insert(ip).inserted { ips.append(ip) }
                            }
                        }
                    }
                    cur = info.pointee.ai_next
                }
                if state.tryResume() {
                    continuation.resume(returning: ips)
                }
            }
        }
        return try selectPinnedConnectIP(from: resolvedIPs)
    }

    private static func nextConnectionQueue() -> DispatchQueue {
        queuePoolLock.lock()
        let idx = queuePoolIndex % connectionQueuePool.count
        queuePoolIndex &+= 1
        queuePoolLock.unlock()
        return connectionQueuePool[idx]
    }

    public let connectTimeoutSeconds: TimeInterval
    public let readTimeoutSeconds: TimeInterval
    private let logger: DiagnosticLogger
    private let pinStore: TLSPinStore?

    public init(
        connectTimeoutSeconds: TimeInterval = 6.0,
        readTimeoutSeconds: TimeInterval = 10.0,
        pinStore: TLSPinStore? = nil,
        logger: DiagnosticLogger = .shared
    ) {
        self.connectTimeoutSeconds = connectTimeoutSeconds
        self.readTimeoutSeconds = readTimeoutSeconds
        self.pinStore = pinStore
        self.logger = logger
    }

    // MARK: - Request Construction & Response Validation

    /// Validates `host`, `port`, and `command`, then packs HTTP/1.1 POST headers
    /// and raw UTF-8 JSON body into one contiguous `Data` buffer.
    public static func buildHTTPRequest(
        host: String,
        port: Int,
        command: String,
        body: Data
    ) throws -> Data {
        let validCommand = try EndpointSecurityValidator.validateCommand(command)
        let hostHeader = try EndpointSecurityValidator.formatHostHeader(host: host, port: port)

        var header = ""
        header += "POST /beaver/command/\(validCommand) HTTP/1.1\r\n"
        header += "Host: \(hostHeader)\r\n"
        header += "Content-Type: application/json\r\n"
        header += "Content-Length: \(body.count)\r\n"
        header += "Connection: close\r\n"
        header += "\r\n"

        var buffer = Data(header.utf8)
        buffer.append(body)
        return buffer
    }

    /// Cached single-pass HTTP header metadata computed once when `\r\n\r\n` arrives.
    internal struct ParsedHeaderInfo: Equatable, Sendable {
        let statusCode: Int
        let headers: [String: String]
        let bodyStartOffset: Int
        let contentLength: Int?
    }

    /// Parses headers once if `\r\n\r\n` is present; returns `nil` while incomplete and still `<= maxHeaderBytes`.
    internal static func parseHeaderBlock(
        _ raw: Data,
        requireHTTPResponseStatusLine: Bool = true
    ) throws -> ParsedHeaderInfo? {
        let separator = Data([0x0D, 0x0A, 0x0D, 0x0A])
        guard let headerEndRange = raw.range(of: separator) else {
            if raw.count > maxHeaderBytes {
                throw UnitHTTPTransportError.responseTooLarge
            }
            return nil
        }

        let headerByteCount = raw.distance(from: raw.startIndex, to: headerEndRange.lowerBound)
        if headerByteCount > maxHeaderBytes {
            throw UnitHTTPTransportError.responseTooLarge
        }

        let headerData = raw[raw.startIndex ..< headerEndRange.lowerBound]
        guard let headerString = String(data: headerData, encoding: .utf8)
            ?? String(data: headerData, encoding: .ascii) else {
            throw UnitHTTPTransportError.malformedResponse
        }

        let lines = headerString.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else {
            throw UnitHTTPTransportError.malformedResponse
        }

        // Reject bare CR or LF inside any line to block HTTP/1.1 header smuggling (``).
        for line in lines {
            if line.unicodeScalars.contains(where: { $0.value == 0x0D || $0.value == 0x0A }) {
                throw UnitHTTPTransportError.malformedResponse
            }
        }

        let statusCode: Int
        if requireHTTPResponseStatusLine {
            // Strict RFC 9112 status-line: "HTTP/1.0 " or "HTTP/1.1 " + 3 ASCII digits + (EOL or SP + safe reason).
            guard statusLine.hasPrefix("HTTP/1.1 ") || statusLine.hasPrefix("HTTP/1.0 ") else {
                throw UnitHTTPTransportError.malformedResponse
            }
            let afterVersion = statusLine.dropFirst(9)
            let codeSlice = afterVersion.prefix(3)
            guard codeSlice.count == 3,
                  isStrictASCIIDigits(codeSlice),
                  let parsedCode = Int(codeSlice),
                  (100...599).contains(parsedCode) else {
                throw UnitHTTPTransportError.malformedResponse
            }
            let remainder = afterVersion.dropFirst(3)
            if !remainder.isEmpty {
                guard remainder.first == " ",
                      remainder.unicodeScalars.allSatisfy({ ($0.value >= 0x20 || $0.value == 0x09) && $0.value != 0x7F && !(0x80...0x9F).contains($0.value) }) else {
                    throw UnitHTTPTransportError.malformedResponse
                }
            }
            statusCode = parsedCode
        } else {
            // Support request status lines (`POST /beaver/command/... HTTP/1.1`) in loopback test servers
            // while still validating headers, Content-Length, and Transfer-Encoding.
            let statusParts = statusLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
            guard statusParts.count >= 2 else {
                throw UnitHTTPTransportError.malformedResponse
            }
            statusCode = isStrictASCIIDigits(statusParts[1]) ? (Int(statusParts[1]) ?? 0) : 0
        }

        var headers: [String: String] = [:]
        var parsedContentLength: Int?

        for line in lines.dropFirst() {
            guard !line.isEmpty, let colonIndex = line.firstIndex(of: ":") else {
                throw UnitHTTPTransportError.malformedResponse
            }
            // RFC 9110/9112: header field-name must be non-empty `1*tchar` with NO leading/trailing whitespace (``).
            let rawName = line[..<colonIndex]
            guard !rawName.isEmpty,
                  rawName.unicodeScalars.allSatisfy(isRFC9110TokenScalar) else {
                throw UnitHTTPTransportError.malformedResponse
            }
            let name = String(rawName).lowercased()

            let rawValue = line[line.index(after: colonIndex)...]
            guard rawValue.unicodeScalars.allSatisfy({ ($0.value >= 0x20 || $0.value == 0x09) && $0.value != 0x7F && !(0x80...0x9F).contains($0.value) }) else {
                throw UnitHTTPTransportError.malformedResponse
            }
            let value = trimOptionalASCIIWhitespace(rawValue)

            // Reject Transfer-Encoding to prevent HTTP/1.1 CL/TE smuggling (``).
            if name == "transfer-encoding" {
                throw UnitHTTPTransportError.malformedResponse
            }

            if name == "content-length" {
                guard isStrictASCIIDigits(value), let cl = Int(value), cl >= 0 else {
                    throw UnitHTTPTransportError.malformedResponse
                }
                if cl > maxBodyBytes {
                    throw UnitHTTPTransportError.responseTooLarge
                }
                // Reject conflicting duplicate Content-Length headers (``).
                if let existing = parsedContentLength, existing != cl {
                    throw UnitHTTPTransportError.malformedResponse
                }
                parsedContentLength = cl
            }

            headers[name] = value
        }

        let bodyStartOffset = raw.distance(from: raw.startIndex, to: headerEndRange.upperBound)
        return ParsedHeaderInfo(
            statusCode: statusCode,
            headers: headers,
            bodyStartOffset: bodyStartOffset,
            contentLength: parsedContentLength
        )
    }

    private static func isStrictASCIIDigits(_ slice: Substring) -> Bool {
        !slice.isEmpty && slice.unicodeScalars.allSatisfy { $0.value >= 0x30 && $0.value <= 0x39 }
    }

    private static func isStrictASCIIDigits(_ string: String) -> Bool {
        !string.isEmpty && string.unicodeScalars.allSatisfy { $0.value >= 0x30 && $0.value <= 0x39 }
    }

    /// RFC 9110 `tchar`: `"!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA`.
    private static func isRFC9110TokenScalar(_ scalar: UnicodeScalar) -> Bool {
        let v = scalar.value
        if (v >= 0x30 && v <= 0x39) || (v >= 0x41 && v <= 0x5A) || (v >= 0x61 && v <= 0x7A) {
            return true
        }
        switch v {
        case 0x21, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2A, 0x2B, 0x2D, 0x2E, 0x5E, 0x5F, 0x60, 0x7C, 0x7E:
            return true
        default:
            return false
        }
    }

    private static func trimOptionalASCIIWhitespace(_ slice: Substring) -> String {
        var start = slice.startIndex
        var end = slice.endIndex
        while start < end, slice[start] == " " || slice[start] == "\t" {
            start = slice.index(after: start)
        }
        while end > start {
            let prev = slice.index(before: end)
            if slice[prev] == " " || slice[prev] == "\t" {
                end = prev
            } else {
                break
            }
        }
        return String(slice[start..<end])
    }

    /// Returns `true` once valid HTTP headers arrived and received body bytes >= `Content-Length`.
    public static func hasCompleteHTTPBody(_ buffer: Data) -> Bool {
        guard let headerInfo = try? parseHeaderBlock(buffer, requireHTTPResponseStatusLine: false),
              let contentLength = headerInfo.contentLength else {
            return false
        }
        let receivedBodyBytes = buffer.count - headerInfo.bodyStartOffset
        return receivedBodyBytes >= contentLength
    }

    /// Parses raw HTTP/1.1 response bytes into status code, lowercased headers, and exact body slice.
    public static func parseHTTPResponse(_ raw: Data) throws -> UnitHTTPResponse {
        guard let headerInfo = try parseHeaderBlock(raw) else {
            throw UnitHTTPTransportError.malformedResponse
        }

        let bodyStartIndex = raw.index(raw.startIndex, offsetBy: headerInfo.bodyStartOffset)
        var bodySlice = raw[bodyStartIndex ..< raw.endIndex]

        if bodySlice.count > maxBodyBytes {
            throw UnitHTTPTransportError.responseTooLarge
        }

        if let contentLength = headerInfo.contentLength {
            if contentLength > maxBodyBytes {
                throw UnitHTTPTransportError.responseTooLarge
            }
            guard bodySlice.count >= contentLength else {
                throw UnitHTTPTransportError.malformedResponse
            }
            let endIndex = bodySlice.index(bodySlice.startIndex, offsetBy: contentLength)
            bodySlice = bodySlice[bodySlice.startIndex ..< endIndex]
        }

        return UnitHTTPResponse(
            statusCode: headerInfo.statusCode,
            headers: headerInfo.headers,
            body: Data(bodySlice)
        )
    }

    // MARK: - TOFU Leaf Certificate Fingerprinting (``)

    /// Computes lowercase hex SHA-256 digest of a `SecCertificate`'s DER representation.
    public static func sha256Hex(of certificate: SecCertificate) -> String {
        let der = SecCertificateCopyData(certificate) as Data
        let digest = SHA256.hash(data: der)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Returns `true` when `host` is a DNS hostname (not an explicit IP literal), so TOFU
    /// first-use pin recording must be deferred until post-connect DNS-rebinding verification (``).
    public static func shouldDeferTOFUFirstUsePin(forHost host: String) -> Bool {
        !EndpointSecurityValidator.isIPAddressLiteral(host)
    }

    /// Pure TOFU certificate pin evaluation logic usable directly from unit tests and TLS callbacks.
    /// Delegates atomically to `pinStore.evaluateAndRecordPin` to eliminate check-then-store races (``).
    public static func evaluateLeafCertificateFingerprint(
        _ actualFingerprint: String,
        pinKey: String,
        pinStore: TLSPinStore,
        recordOnFirstUse: Bool
    ) -> TLSPinDecision {
        pinStore.evaluateAndRecordPin(actualFingerprint, forKey: pinKey, recordOnFirstUse: recordOnFirstUse)
    }

    // MARK: - Public Send Entrypoints

    public func send(
        host: String,
        port: Int,
        scheme: String,
        command: String,
        body: Data
    ) async throws -> (data: Data, usedScheme: String) {
        try await send(
            host: host,
            port: port,
            scheme: scheme,
            command: command,
            body: body,
            pinKey: "\(host.lowercased()):\(port)",
            recordOnFirstUse: true
        )
    }

    public func send(
        host: String,
        port: Int,
        scheme: String,
        command: String,
        body: Data,
        pinKey: String?,
        recordOnFirstUse: Bool
    ) async throws -> (data: Data, usedScheme: String) {
        let result = try await sendWithMetadata(
            host: host,
            port: port,
            scheme: scheme,
            command: command,
            body: body,
            pinKey: pinKey,
            recordOnFirstUse: recordOnFirstUse
        )
        return (result.data, result.usedScheme)
    }

    /// Sends one POST command and also returns the observed leaf TLS certificate SHA-256 if HTTPS was used.
    ///
    /// Security invariant (``): HTTPS never silently downgrades to plaintext HTTP.
    public func sendWithMetadata(
        host: String,
        port: Int,
        scheme: String,
        command: String,
        body: Data,
        pinKey: String? = nil,
        recordOnFirstUse: Bool = true
    ) async throws -> (data: Data, usedScheme: String, tlsFingerprint: String?) {
        let validHost = try EndpointSecurityValidator.validateHost(host)
        try EndpointSecurityValidator.validatePort(port)
        let normalizedScheme = try EndpointSecurityValidator.validateScheme(scheme)
        let validCommand = try EndpointSecurityValidator.validateCommand(command)
        let requestData = try Self.buildHTTPRequest(host: validHost, port: port, command: validCommand, body: body)

        let effectivePinKey: String? = {
            if let pinKey, !pinKey.isEmpty { return pinKey.lowercased() }
            return "\(validHost.lowercased()):\(port)"
        }()

        let isVerbose = logger.verboseWireLogging
        let requestWire = isVerbose ? String(data: body, encoding: .utf8) : nil
        let roundTripStart = ContinuousClock.now
        logger.debug(
            category: "transport",
            unitHost: validHost,
            message: "Connecting \(normalizedScheme.uppercased()) \(validHost):\(port) POST /beaver/command/\(validCommand) (\(requestData.count)B)",
            wirePayload: requestWire.map { "REQ \(validCommand): \($0)" }
        )

        let endpointKey = "\(validHost.lowercased()):\(port)"
        let connectHost = try await Self.resolveAndValidateConnectTarget(
            for: validHost,
            timeoutSeconds: connectTimeoutSeconds
        )
        let initialAllowTLS13 = (normalizedScheme == "https") && Self.prefersTLS13(endpointKey: endpointKey)
        var effectiveAllowTLS13 = initialAllowTLS13
        var rawResult: (data: Data, tlsFingerprint: String?)
        do {
            rawResult = try await executeOnce(
                host: validHost,
                connectHost: connectHost,
                port: port,
                command: validCommand,
                useTLS: normalizedScheme == "https",
                allowTLS13: initialAllowTLS13,
                requestData: requestData,
                pinKey: effectivePinKey,
                recordOnFirstUse: recordOnFirstUse
            )
        } catch UnitHTTPTransportError.tlsError where normalizedScheme == "https" && !initialAllowTLS13 {
            // Firmware 025 prefers TLS 1.2; if a newer Wi-Fi module enforces TLS 1.3 only,
            // wait 250 ms for the single-socket acceptor to reset and retry with TLS 1.3 enabled.
            // Certificate pin mismatches (.tlsCertificateMismatch) NEVER enter this branch and fail closed.
            logger.info(
                category: "transport",
                unitHost: validHost,
                message: "TLS 1.2 handshake rejected on \(validHost):\(port); retrying with TLS 1.3 enabled..."
            )
            try await Task.sleep(for: .milliseconds(250))
            effectiveAllowTLS13 = true
            rawResult = try await executeOnce(
                host: validHost,
                connectHost: connectHost,
                port: port,
                command: validCommand,
                useTLS: true,
                allowTLS13: true,
                requestData: requestData,
                pinKey: effectivePinKey,
                recordOnFirstUse: recordOnFirstUse
            )
            if self.pinStore != nil {
                Self.recordTLS13Preference(endpointKey: endpointKey)
            }
        } catch UnitHTTPTransportError.tlsError where normalizedScheme == "https" && initialAllowTLS13 {
            // Bidirectional recovery: if an IP previously cached as TLS 1.3 now hosts a TLS-1.2-only
            // module (DHCP lease swap or hardware module replacement), evict cache and fall back to TLS 1.2.
            Self.clearTLS13Preference(host: validHost, port: port)
            logger.info(
                category: "transport",
                unitHost: validHost,
                message: "Cached TLS 1.3 handshake failed on \(validHost):\(port); evicting cache and retrying TLS 1.2..."
            )
            try await Task.sleep(for: .milliseconds(250))
            effectiveAllowTLS13 = false
            rawResult = try await executeOnce(
                host: validHost,
                connectHost: connectHost,
                port: port,
                command: validCommand,
                useTLS: true,
                allowTLS13: false,
                requestData: requestData,
                pinKey: effectivePinKey,
                recordOnFirstUse: recordOnFirstUse
            )
        } catch UnitHTTPTransportError.connectTimeout {
            logger.warning(
                category: "transport",
                unitHost: validHost,
                message: "Connect timeout on \(validCommand) (\(validHost):\(port)); retrying once after 300 ms..."
            )
            try await Task.sleep(for: .milliseconds(300))
            rawResult = try await executeOnce(
                host: validHost,
                connectHost: connectHost,
                port: port,
                command: validCommand,
                useTLS: normalizedScheme == "https",
                allowTLS13: effectiveAllowTLS13,
                requestData: requestData,
                pinKey: effectivePinKey,
                recordOnFirstUse: recordOnFirstUse
            )
        } catch UnitHTTPTransportError.connectionRefused {
            logger.warning(
                category: "transport",
                unitHost: validHost,
                message: "Connection refused (ECONNREFUSED) on \(validCommand) (\(validHost):\(port)); retrying once after 500 ms..."
            )
            try await Task.sleep(for: .milliseconds(500))
            rawResult = try await executeOnce(
                host: validHost,
                connectHost: connectHost,
                port: port,
                command: validCommand,
                useTLS: normalizedScheme == "https",
                allowTLS13: effectiveAllowTLS13,
                requestData: requestData,
                pinKey: effectivePinKey,
                recordOnFirstUse: recordOnFirstUse
            )
        }

        var parsed = try Self.parseHTTPResponse(rawResult.data)
        let elapsedMs = elapsedMilliseconds(since: roundTripStart)
        let wireResp = isVerbose
            ? "RESP \(validCommand) [HTTP \(parsed.statusCode)]: \(String(data: parsed.body, encoding: .utf8) ?? "<binary \(parsed.body.count)B>")"
            : nil

        logger.info(
            category: "transport",
            unitHost: validHost,
            message: "POST /beaver/command/\(validCommand) -> HTTP \(parsed.statusCode) (\(elapsedMs)ms, \(rawResult.data.count)B raw, \(parsed.body.count)B body)",
            wirePayload: wireResp
        )

        // When the Realtek<->RL78 UART bridge stalls on an aborted/busy command, some modules
        // flush bare `HTTP/1.1 200 OK` headers (70 B, 0 B body) or 4-byte binary residual buffers.
        // Retry idempotent commands once after a 1.1 s cooldown, and classify any remaining truncated
        // 2xx body as `malformedResponse` instead of leaking raw Foundation JSONDecoder errors.
        if (200..<300).contains(parsed.statusCode),
           Self.isTruncatedNonJSON2xxBody(parsed.body) {
            let isIdempotentCommand = (validCommand == "getDeviceInfo"
                || validCommand == "getAirconStat"
                || validCommand == "updateAccountInfo")
            if isIdempotentCommand {
                logger.warning(
                    category: "transport",
                    unitHost: validHost,
                    message: "Truncated/empty HTTP \(parsed.statusCode) body (\(parsed.body.count)B) on \(validCommand) (\(validHost):\(port)); retrying once after 1100 ms UART cooldown..."
                )
                try await Task.sleep(for: .milliseconds(1100))
                rawResult = try await executeOnce(
                    host: validHost,
                    connectHost: connectHost,
                    port: port,
                    command: validCommand,
                    useTLS: normalizedScheme == "https",
                    allowTLS13: effectiveAllowTLS13,
                    requestData: requestData,
                    pinKey: effectivePinKey,
                    recordOnFirstUse: recordOnFirstUse
                )
                parsed = try Self.parseHTTPResponse(rawResult.data)
                let retryWireResp = isVerbose
                    ? "RESP \(validCommand) (retry) [HTTP \(parsed.statusCode)]: \(String(data: parsed.body, encoding: .utf8) ?? "<binary \(parsed.body.count)B>")"
                    : nil
                logger.info(
                    category: "transport",
                    unitHost: validHost,
                    message: "POST /beaver/command/\(validCommand) (retry) -> HTTP \(parsed.statusCode) (\(rawResult.data.count)B raw, \(parsed.body.count)B body)",
                    wirePayload: retryWireResp
                )
            }
            if (200..<300).contains(parsed.statusCode),
               Self.isTruncatedNonJSON2xxBody(parsed.body) {
                throw UnitHTTPTransportError.malformedResponse
            }
        }

        guard (200..<300).contains(parsed.statusCode) else {
            // Newer Wi-Fi module firmware answers malformed/rejected command payloads with `HTTP 400`
            // carrying a valid JSON envelope (`{"result": 2}` or `{"result": 20}`). Pass valid JSON
            // command responses up to `UnitClient` so protocol result codes are handled without
            // marking a reachable unit offline.
            if (400..<500).contains(parsed.statusCode),
               !parsed.body.isEmpty,
               (try? JSONDecoder().decode(UnitCommandAckResponse.self, from: parsed.body)) != nil {
                return (parsed.body, normalizedScheme, rawResult.tlsFingerprint)
            }
            // Sanitize and cap HTTP error bodies at 256 chars (``) so rogue servers cannot
            // inject control characters, UUIDs, or 64 KB payloads into UI banners / logs.
            let responseBodyText = String(data: parsed.body, encoding: .utf8) ?? "<binary \(parsed.body.count)B>"
            let sanitized = logger.sanitizedReportText(responseBodyText)
            let capped = sanitized.count > 256 ? String(sanitized.prefix(255)) + "…" : sanitized
            throw UnitHTTPTransportError.httpError(statusCode: parsed.statusCode, body: capped)
        }
        return (parsed.body, normalizedScheme, rawResult.tlsFingerprint)
    }

    private static func isTruncatedNonJSON2xxBody(_ body: Data) -> Bool {
        body.allSatisfy({ $0 <= 0x20 }) || !body.contains(UInt8(ascii: "{"))
    }

    private func executeOnce(
        host: String,
        connectHost: String,
        port: Int,
        command: String,
        useTLS: Bool,
        allowTLS13: Bool = false,
        requestData: Data,
        pinKey: String?,
        recordOnFirstUse: Bool
    ) async throws -> (data: Data, tlsFingerprint: String?) {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)), port > 0, port <= 65535 else {
            throw UnitHTTPTransportError.invalidEndpoint("\(host):\(port)")
        }

        let tlsObserver = TLSHandshakeObserver()
        let queue = Self.nextConnectionQueue()
        let deferFirstUsePin = Self.shouldDeferTOFUFirstUsePin(forHost: host)
        let parameters: NWParameters
        if useTLS {
            let tlsOptions = NWProtocolTLS.Options()
            sec_protocol_options_set_min_tls_protocol_version(
                tlsOptions.securityProtocolOptions,
                .TLSv12
            )
            sec_protocol_options_set_max_tls_protocol_version(
                tlsOptions.securityProtocolOptions,
                allowTLS13 ? .TLSv13 : .TLSv12
            )
            if connectHost != host {
                host.withCString { cName in
                    sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, cName)
                }
            }
            let store = self.pinStore
            sec_protocol_options_set_verify_block(
                tlsOptions.securityProtocolOptions,
                { _, secTrust, complete in
                    let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
                    let chain = (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
                    guard let leafCertificate = chain.first,
                          SecCertificateCopyKey(leafCertificate) != nil else {
                        complete(false)
                        return
                    }
                    let fingerprint = UnitHTTPTransport.sha256Hex(of: leafCertificate)
                    tlsObserver.setObservedFingerprint(fingerprint)

                    guard let store, let pinKey, !pinKey.isEmpty else {
                        // When constructed without a TLSPinStore, accept valid leaf after observing digest.
                        complete(true)
                        return
                    }

                    // Defer TOFU first-use pin writes on DNS hostnames until handleReady verifies
                    // the resolved IP is not a DNS-rebinding target (``).
                    let decision = UnitHTTPTransport.evaluateLeafCertificateFingerprint(
                        fingerprint,
                        pinKey: pinKey,
                        pinStore: store,
                        recordOnFirstUse: deferFirstUsePin ? false : recordOnFirstUse
                    )
                    switch decision {
                    case .acceptFirstUse:
                        if deferFirstUsePin && recordOnFirstUse {
                            tlsObserver.markDeferredPinRecording(pinKey: pinKey, fingerprint: fingerprint)
                        }
                        complete(true)
                    case .acceptMatch:
                        complete(true)
                    case .rejectMismatch(let expectedPrefix, let actualPrefix):
                        tlsObserver.setMismatch(expectedPrefix: expectedPrefix, actualPrefix: actualPrefix)
                        complete(false)
                    }
                },
                queue
            )
            parameters = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
        } else {
            parameters = NWParameters.tcp
        }

        let connection = NWConnection(
            host: NWEndpoint.Host(connectHost),
            port: nwPort,
            using: parameters
        )
        let session = ConnectionSession(
            connection: connection,
            queue: queue,
            host: host,
            command: command,
            requestData: requestData,
            connectTimeout: connectTimeoutSeconds,
            readTimeout: readTimeoutSeconds,
            tlsObserver: tlsObserver,
            pinStore: pinStore,
            logger: logger
        )

        let raw = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                session.start(continuation: continuation)
            }
        } onCancel: {
            session.cancel()
        }
        return (raw, tlsObserver.observedFingerprint)
    }

    private func elapsedMilliseconds(since start: ContinuousClock.Instant) -> Int {
        let elapsed = ContinuousClock.now - start
        let components = elapsed.components
        return Int(components.seconds * 1000 + components.attoseconds / 1_000_000_000_000_000)
    }
}

/// Captures observed leaf TLS SHA-256 fingerprint and pin-mismatch state across the handshake queue.
private final class TLSHandshakeObserver: @unchecked Sendable {
    private let lock = NSLock()
    private var _observedFingerprint: String?
    private var _mismatch: (expectedPrefix: String, actualPrefix: String)?
    private var _deferredPin: (pinKey: String, fingerprint: String)?

    var observedFingerprint: String? {
        lock.withLock { _observedFingerprint }
    }

    var mismatch: (expectedPrefix: String, actualPrefix: String)? {
        lock.withLock { _mismatch }
    }

    func setObservedFingerprint(_ value: String) {
        lock.withLock { _observedFingerprint = value }
    }

    func setMismatch(expectedPrefix: String, actualPrefix: String) {
        lock.withLock { _mismatch = (expectedPrefix, actualPrefix) }
    }

    func markDeferredPinRecording(pinKey: String, fingerprint: String) {
        lock.withLock { _deferredPin = (pinKey, fingerprint) }
    }

    func consumeDeferredPinRecording() -> (pinKey: String, fingerprint: String)? {
        lock.withLock {
            let value = _deferredPin
            _deferredPin = nil
            return value
        }
    }
}

/// Manages one single-shot `NWConnection` lifecycle with lock-synchronized cancellation safety.
private final class ConnectionSession: @unchecked Sendable {
    private let connection: NWConnection
    private let queue: DispatchQueue
    private let host: String
    private let command: String
    private let requestData: Data
    private let connectTimeout: TimeInterval
    private let readTimeout: TimeInterval
    private let tlsObserver: TLSHandshakeObserver
    private let pinStore: TLSPinStore?
    private let logger: DiagnosticLogger
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data, Error>?

    // Critical ARC lifetime retention: keeps ConnectionSession alive across weak closures until finish.
    private var selfRetain: ConnectionSession?
    private var startedAt: ContinuousClock.Instant = ContinuousClock.now
    private var finished = false
    private var hasCancelled = false
    private var hasSent = false
    private var buffer = Data()
    private var parsedHeaderInfo: UnitHTTPTransport.ParsedHeaderInfo?
    private var connectTimeoutItem: DispatchWorkItem?
    private var readTimeoutItem: DispatchWorkItem?

    init(
        connection: NWConnection,
        queue: DispatchQueue,
        host: String,
        command: String,
        requestData: Data,
        connectTimeout: TimeInterval,
        readTimeout: TimeInterval,
        tlsObserver: TLSHandshakeObserver,
        pinStore: TLSPinStore?,
        logger: DiagnosticLogger
    ) {
        self.connection = connection
        self.queue = queue
        self.host = host
        self.command = command
        self.requestData = requestData
        self.connectTimeout = connectTimeout
        self.readTimeout = readTimeout
        self.tlsObserver = tlsObserver
        self.pinStore = pinStore
        self.logger = logger
    }

    func start(continuation: CheckedContinuation<Data, Error>) {
        lock.lock()
        if hasCancelled || finished || Task.isCancelled {
            finished = true
            lock.unlock()
            connection.cancel()
            continuation.resume(throwing: CancellationError())
            return
        }
        self.continuation = continuation
        self.selfRetain = self
        self.startedAt = ContinuousClock.now

        let connectItem = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.logger.error(
                category: "transport",
                unitHost: self.host,
                message: "Connect timeout after \(self.connectTimeout)s for \(self.command)"
            )
            self.finish(with: .failure(UnitHTTPTransportError.connectTimeout))
        }
        self.connectTimeoutItem = connectItem
        lock.unlock()

        queue.asyncAfter(deadline: .now() + connectTimeout, execute: connectItem)

        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                let handshakeMs = self.elapsedMilliseconds(since: self.startedAt)
                self.logger.debug(
                    category: "transport",
                    unitHost: self.host,
                    message: "NWConnection .ready in \(handshakeMs)ms for \(self.command)"
                )
                self.handleReady()
            case .failed(let error):
                self.logger.error(
                    category: "transport",
                    unitHost: self.host,
                    message: "NWConnection .failed(\(error)) for \(self.command)"
                )
                self.finish(with: .failure(self.mapErrorCheckingPin(error)))
            case .waiting(let error):
                self.logger.warning(
                    category: "transport",
                    unitHost: self.host,
                    message: "NWConnection .waiting(\(error)) for \(self.command)"
                )
                // Fast-fail on TLS errors and ECONNREFUSED instead of waiting out the 6s connect timer.
                switch error {
                case .tls:
                    self.finish(with: .failure(self.mapErrorCheckingPin(error)))
                case .posix(let code) where code == .ECONNREFUSED:
                    self.finish(with: .failure(UnitHTTPTransportError.connectionRefused))
                default:
                    break
                }
            case .cancelled:
                self.logger.debug(
                    category: "transport",
                    unitHost: self.host,
                    message: "NWConnection .cancelled for \(self.command)"
                )
                self.finish(with: .failure(UnitHTTPTransportError.connectionFailed("Connection cancelled.")))
            default:
                break
            }
        }

        // Pre-start cancel fence (``): avoid calling connection.start after onCancel raced.
        let abortStart = lock.withLock { hasCancelled || finished || Task.isCancelled }
        if abortStart {
            finish(with: .failure(CancellationError()))
            return
        }
        connection.start(queue: queue)
    }

    private var isFinished: Bool {
        lock.withLock { finished }
    }

    func cancel() {
        lock.lock()
        hasCancelled = true
        lock.unlock()
        finish(with: .failure(CancellationError()))
    }

    private func handleReady() {
        let shouldProceed = lock.withLock { () -> Bool in
            guard !finished, !hasSent else { return false }
            hasSent = true
            connectTimeoutItem?.cancel()
            connectTimeoutItem = nil
            return true
        }
        guard shouldProceed else { return }

        // DNS-rebinding guard (``, ``): when `host` is a DNS hostname rather than an
        // explicit IP literal, require a verifiable `.hostPort` remote endpoint before sending.
        if !EndpointSecurityValidator.isIPAddressLiteral(host) {
            guard let remote = connection.currentPath?.remoteEndpoint,
                  case .hostPort(let resolvedHost, _) = remote else {
                logger.error(
                    category: "transport",
                    unitHost: host,
                    message: "Blocked DNS request to '\(host)': unable to inspect resolved remote IP endpoint"
                )
                finish(with: .failure(UnitHTTPTransportError.invalidEndpoint("Unable to verify resolved endpoint address.")))
                return
            }
            let resolvedIP = "\(resolvedHost)"
            if EndpointSecurityValidator.isRestrictedDNSRebindingAddress(resolvedIP) {
                logger.error(
                    category: "transport",
                    unitHost: host,
                    message: "Blocked DNS rebinding from '\(host)' to restricted address '\(resolvedIP)'"
                )
                finish(with: .failure(UnitHTTPTransportError.invalidEndpoint("Blocked DNS rebinding to restricted address.")))
                return
            }

            // Now that DNS-rebinding validation passed, commit any deferred first-use TOFU pin (``).
            if let deferred = tlsObserver.consumeDeferredPinRecording(), let pinStore {
                if case .rejectMismatch(let expectedPrefix, let actualPrefix) = pinStore.evaluateAndRecordPin(
                    deferred.fingerprint,
                    forKey: deferred.pinKey,
                    recordOnFirstUse: true
                ) {
                    finish(with: .failure(UnitHTTPTransportError.tlsCertificateMismatch(
                        expectedPrefix: expectedPrefix,
                        actualPrefix: actualPrefix
                    )))
                    return
                }
            }
        }

        let readItem = DispatchWorkItem { [weak self] in
            guard let self else { return }
            let buffered = self.lock.withLock { self.buffer.count }
            self.logger.error(
                category: "transport",
                unitHost: self.host,
                message: "Read timeout after \(self.readTimeout)s for \(self.command) (buffered \(buffered)B)"
            )
            self.finish(with: .failure(UnitHTTPTransportError.readTimeout))
        }
        lock.withLock {
            if !finished {
                self.readTimeoutItem = readItem
            }
        }
        queue.asyncAfter(deadline: .now() + readTimeout, execute: readItem)

        connection.send(content: requestData, completion: .contentProcessed { [weak self] error in
            guard let self, !self.isFinished else { return }
            if let error {
                self.logger.error(
                    category: "transport",
                    unitHost: self.host,
                    message: "Send failed for \(self.command): \(error)"
                )
                self.finish(with: .failure(self.mapErrorCheckingPin(error)))
                return
            }
            self.logger.debug(
                category: "transport",
                unitHost: self.host,
                message: "Sent \(self.requestData.count)B for \(self.command)"
            )
            self.receiveLoop()
        })
    }

    private func receiveLoop() {
        guard !isFinished else { return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [weak self] data, _, isComplete, error in
            guard let self, !self.isFinished else { return }

            let chunkCount = data?.count ?? 0
            if let data, !data.isEmpty {
                // Hard upper bound before appending unbounded data into memory (``).
                if self.buffer.count + data.count > UnitHTTPTransport.maxTotalResponseBytes {
                    self.logger.error(
                        category: "transport",
                        unitHost: self.host,
                        message: "Aborted \(self.command): HTTP payload exceeded \(UnitHTTPTransport.maxTotalResponseBytes)B cap"
                    )
                    self.finish(with: .failure(UnitHTTPTransportError.responseTooLarge))
                    return
                }
                self.buffer.append(data)
            }

            self.logger.debug(
                category: "transport",
                unitHost: self.host,
                message: "Received chunk \(chunkCount)B (total \(self.buffer.count)B, isComplete=\(isComplete)) for \(self.command)"
            )

            // Parse headers at most once as soon as `\r\n\r\n` arrives.
            if self.parsedHeaderInfo == nil {
                do {
                    self.parsedHeaderInfo = try UnitHTTPTransport.parseHeaderBlock(self.buffer)
                } catch {
                    self.finish(with: .failure(error))
                    return
                }
            }

            if let headerInfo = self.parsedHeaderInfo {
                let receivedBodyBytes = self.buffer.count - headerInfo.bodyStartOffset
                if receivedBodyBytes > UnitHTTPTransport.maxBodyBytes {
                    self.finish(with: .failure(UnitHTTPTransportError.responseTooLarge))
                    return
                }
                if let expectedLen = headerInfo.contentLength, receivedBodyBytes >= expectedLen {
                    self.logger.debug(
                        category: "transport",
                        unitHost: self.host,
                        message: "Early Content-Length completion triggered for \(self.command) (\(self.buffer.count)B)"
                    )
                    self.finish(with: .success(self.buffer))
                    return
                }
            }

            if let error {
                if let headerInfo = self.parsedHeaderInfo,
                   let expectedLen = headerInfo.contentLength,
                   (self.buffer.count - headerInfo.bodyStartOffset) >= expectedLen {
                    self.finish(with: .success(self.buffer))
                } else {
                    self.logger.error(
                        category: "transport",
                        unitHost: self.host,
                        message: "Receive error for \(self.command): \(error)"
                    )
                    self.finish(with: .failure(self.mapErrorCheckingPin(error)))
                }
                return
            }

            if isComplete {
                self.finish(with: .success(self.buffer))
                return
            }

            self.receiveLoop()
        }
    }

    private func finish(with result: Result<Data, Error>) {
        let (cont, connectItem, readItem) = lock.withLock { () -> (CheckedContinuation<Data, Error>?, DispatchWorkItem?, DispatchWorkItem?) in
            guard !finished else { return (nil, nil, nil) }
            finished = true
            let c = continuation
            continuation = nil
            let ci = connectTimeoutItem
            connectTimeoutItem = nil
            let ri = readTimeoutItem
            readTimeoutItem = nil
            selfRetain = nil
            return (c, ci, ri)
        }
        guard let cont else { return }

        connectItem?.cancel()
        readItem?.cancel()
        connection.cancel()
        cont.resume(with: result)
    }

    private func mapErrorCheckingPin(_ error: NWError) -> UnitHTTPTransportError {
        if let mismatch = tlsObserver.mismatch {
            return .tlsCertificateMismatch(
                expectedPrefix: mismatch.expectedPrefix,
                actualPrefix: mismatch.actualPrefix
            )
        }
        return Self.mapNWError(error)
    }

    private func elapsedMilliseconds(since start: ContinuousClock.Instant) -> Int {
        let elapsed = ContinuousClock.now - start
        let components = elapsed.components
        return Int(components.seconds * 1000 + components.attoseconds / 1_000_000_000_000_000)
    }

    private static func mapNWError(_ error: NWError) -> UnitHTTPTransportError {
        switch error {
        case .tls(let status):
            return .tlsError("OSStatus \(status)")
        case .posix(let code):
            if code == .ECONNREFUSED {
                return .connectionRefused
            }
            return .connectionFailed("POSIX \(code.rawValue): \(code)")
        case .dns(let dnsError):
            return .connectionFailed("DNS error \(dnsError)")
        default:
            return .connectionFailed(error.localizedDescription)
        }
    }
}
