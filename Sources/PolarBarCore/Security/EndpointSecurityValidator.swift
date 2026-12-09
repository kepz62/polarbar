// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// EndpointSecurityValidator.swift — Host, Port, Scheme & Command Validation
//
// Prevents HTTP/1.1 request splitting (CRLF injection), SSRF to non-LAN or
// public endpoints during mDNS/subnet discovery, and malformed JSON endpoints:
//   - Rejects ASCII control characters (<= 0x20, 0x7F) and URL structural
//     delimiters (`/`, `\`, `?`, `#`, `@`, `%`) in hostnames/IPs.
//   - Validates IPv4 dotted quads, non-zone IPv6 literals, and RFC 1123 names.
//   - Brackets IPv6 literals (`[addr]:port`) per RFC 9110 for HTTP `Host`.
//   - Restricts LAN auto-discovery to unicast RFC 1918 IPv4 space (`10/8`,
//     `172.16/12`, Class-C private `/16`).
//   - Enforces a strict allowlist of WF-RAC `/beaver/command/<cmd>` endpoints.
// ============================================================================

import Darwin
import Foundation

/// Central validator for all network endpoints, schemes, and WF-RAC commands.
public enum EndpointSecurityValidator {
    /// Complete allowlist of supported compatible split-AC Beaver command paths.
    public static let allowedCommands: Set<String> = [
        "getDeviceInfo",
        "getAirconStat",
        "updateAccountInfo",
        "deleteAccountInfo",
        "setAirconStat"
    ]

    private static let forbiddenHostScalars: CharacterSet = CharacterSet(
        charactersIn: "/\\?#@% \t\r\n"
    ).union(.controlCharacters)

    /// Sanitizes an untrusted LAN/JSON/user display label (unit name, Bonjour service name,
    /// or condenser group ID) by stripping ANSI escapes and C0/C1/DEL control scalars,
    /// collapsing whitespace runs, trimming edges, and bounding length (``).
    public static func sanitizeDisplayLabel(_ raw: String, maxLength: Int = 64) -> String {
        let stripped = DiagnosticLogger.sanitizeAndRedact(
            raw,
            allowNewlines: false,
            redactSecrets: false
        )
        let components = stripped
            .split(whereSeparator: { $0.isWhitespace })
        let collapsed = components.joined(separator: " ")
        guard maxLength > 0, collapsed.count > maxLength else {
            return collapsed
        }
        return String(collapsed.prefix(maxLength)).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Validates a manually configured or discovered host/IP string for HTTP use.
    ///
    /// Security invariant (`§6.1 #1`, `§7.1 #1`, ``):
    /// - Continues accepting explicit `"127.0.0.1"`, `"::1"`, RFC 5737 `"192.0.2.x"` test
    ///   fixtures, RFC 1918 LAN IPs, and valid `.local` / RFC 1123 hostnames.
    /// - Rejects the entire Darwin/BSD localhost-routing `0.0.0.0/8` block (`b1 == 0`),
    ///   CGNAT (`100.64.0.0/10`), benchmarking (`198.18.0.0/15`), link-local/metadata
    ///   (`169.254.0.0/16`, `fe80::/10`), multicast/reserved (`224.0.0.0/4`, `ff00::/8`),
    ///   unspecified (`::`), and IPv6 IPv4-translation prefixes (`::ffff:0:0/96`, `::/96`,
    ///   SIIT `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, 6to4 `2002::/16`,
    ///   Teredo `2001::/32`, benchmarking `2001:2::/48`, and documentation `2001:db8::/32`).
    @discardableResult
    public static func validateHost(_ rawHost: String) throws -> String {
        guard !rawHost.isEmpty,
              rawHost.unicodeScalars.first(where: { CharacterSet.whitespacesAndNewlines.contains($0) }) == nil,
              rawHost.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value != 0x7F }),
              rawHost.rangeOfCharacter(from: forbiddenHostScalars) == nil else {
            throw UnitHTTPTransportError.invalidEndpoint("Host contains forbidden whitespace, control, or delimiter characters.")
        }

        if let (b1, b2, b3, b4) = parseIPv4Octets(rawHost) {
            guard !isRestrictedIPv4(b1: b1, b2: b2, b3: b3, b4: b4, blockLoopback: false, blockDocumentation: false) else {
                throw UnitHTTPTransportError.invalidEndpoint("Host IPv4 address '\(rawHost)' is in a restricted range.")
            }
            let isLoopback = (b1 == 127)
            let isRFC1918 = (b1 == 10)
                || (b1 == 172 && (16...31).contains(b2))
                || (b1 == 192 && b2 == 168)
            let isRFC5737 = (b1 == 192 && b2 == 0 && b3 == 2)
                || (b1 == 198 && b2 == 51 && b3 == 100)
                || (b1 == 203 && b2 == 0 && b3 == 113)
            guard isLoopback || isRFC1918 || isRFC5737 else {
                throw UnitHTTPTransportError.invalidEndpoint("Host IPv4 address '\(rawHost)' is outside allowed private LAN, loopback, or RFC 5737 test ranges.")
            }
            if NetworkDiscoveryService.isActiveLocalSubnetBoundaryAddress(rawHost) {
                throw UnitHTTPTransportError.invalidEndpoint("Host IPv4 address '\(rawHost)' is a local subnet network or broadcast boundary.")
            }
            if b1 == 192 && b2 == 168 && (b4 == 0 || b4 == 255)
                && !NetworkDiscoveryService.isInteriorOfActiveWiderSubnet(rawHost) {
                throw UnitHTTPTransportError.invalidEndpoint("Host IPv4 address '\(rawHost)' is a Class-C network or broadcast boundary.")
            }
            return rawHost
        }

        if let v6Bytes = parseIPv6Bytes(rawHost) {
            guard !isRestrictedIPv6TransitionOrSpecial(v6Bytes, blockLoopback: false) else {
                throw UnitHTTPTransportError.invalidEndpoint("Host IPv6 address '\(rawHost)' is in a restricted range.")
            }
            let isLoopbackV6 = v6Bytes.dropLast().allSatisfy({ $0 == 0 }) && v6Bytes.last == 1
            let isULAV6 = (v6Bytes[0] & 0xFE) == 0xFC
            guard isLoopbackV6 || isULAV6 else {
                throw UnitHTTPTransportError.invalidEndpoint("Host IPv6 address '\(rawHost)' is outside allowed loopback or RFC 4193 ULA ranges.")
            }
            return rawHost
        }

        // Validate RFC 1123 hostname (<= 253 bytes, alphanumeric + '-' labels separated by '.').
        let utf8Count = rawHost.utf8.count
        guard utf8Count >= 1, utf8Count <= 253 else {
            throw UnitHTTPTransportError.invalidEndpoint("Hostname length out of bounds.")
        }
        let labels = rawHost.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else {
            throw UnitHTTPTransportError.invalidEndpoint("Empty hostname.")
        }
        for (idx, label) in labels.enumerated() {
            // Permit single trailing dot for FQDN if non-empty labels preceded it.
            if label.isEmpty {
                if idx == labels.count - 1 && labels.count > 1 { continue }
                throw UnitHTTPTransportError.invalidEndpoint("Empty DNS label in host '\(rawHost)'.")
            }
            guard label.count <= 63 else {
                throw UnitHTTPTransportError.invalidEndpoint("DNS label exceeds 63 characters.")
            }
            let scalars = Array(label.unicodeScalars)
            let isValidEdge: (UnicodeScalar) -> Bool = { s in
                (s.value >= 0x30 && s.value <= 0x39)
                    || (s.value >= 0x41 && s.value <= 0x5A)
                    || (s.value >= 0x61 && s.value <= 0x7A)
            }
            guard let first = scalars.first, let last = scalars.last,
                  isValidEdge(first), isValidEdge(last) else {
                throw UnitHTTPTransportError.invalidEndpoint("Invalid DNS label boundary in '\(rawHost)'.")
            }
            let isValidInterior: (UnicodeScalar) -> Bool = { s in
                isValidEdge(s) || s.value == 0x2D
            }
            guard scalars.allSatisfy(isValidInterior) else {
                throw UnitHTTPTransportError.invalidEndpoint("Invalid character in hostname '\(rawHost)'.")
            }
        }

        // Reject malformed numeric-TLD lookalikes (e.g., "999.999.999.999", "0177.0.0.1", "127.1")
        // AND hex IPv4 lookalike labels (e.g., "0x7f000001", "127.0.0.0x1", "0X7F.0.0.1") (``)
        // so they cannot fall through as DNS names.
        let nonEmptyLabels = labels.filter { !$0.isEmpty }
        for label in nonEmptyLabels {
            if isHexIPv4Label(label) {
                throw UnitHTTPTransportError.invalidEndpoint("Host '\(rawHost)' contains a forbidden hex IPv4 label.")
            }
        }
        if let lastLabel = nonEmptyLabels.last,
           lastLabel.unicodeScalars.allSatisfy({ $0.value >= 0x30 && $0.value <= 0x39 }) {
            throw UnitHTTPTransportError.invalidEndpoint("Host '\(rawHost)' has an invalid numeric top-level label.")
        }

        return rawHost
    }

    private static func isHexIPv4Label(_ label: Substring) -> Bool {
        guard label.count >= 3 else { return false }
        let lower = label.lowercased()
        guard lower.hasPrefix("0x") else { return false }
        return lower.dropFirst(2).unicodeScalars.allSatisfy { s in
            (s.value >= 0x30 && s.value <= 0x39) || (s.value >= 0x61 && s.value <= 0x66)
        }
    }

    /// Returns `true` when `host` parses cleanly as a non-zone IPv6 address literal.
    public static func isIPv6Literal(_ host: String) -> Bool {
        parseIPv6Bytes(host) != nil
    }

    /// Returns `true` when `host` is an explicit IPv4 or IPv6 literal (not a DNS hostname).
    public static func isIPAddressLiteral(_ host: String) -> Bool {
        parseIPv4Octets(host) != nil || parseIPv6Bytes(host) != nil
    }

    /// Returns `true` if a DNS-resolved IP address falls outside private LAN space (``):
    /// permits ONLY RFC 1918 IPv4 (`10/8`, `172.16/12`, `192.168/16`) and RFC 4193 ULA IPv6 (`fc00::/7`),
    /// blocking loopback, BSD `0.0.0.0/8`, link-local/metadata, CGNAT, documentation/benchmarking,
    /// multicast/reserved, public internet IPs, IPv6 translation prefixes, and unparseable values (``, ``).
    public static func isRestrictedDNSRebindingAddress(_ rawAddress: String) -> Bool {
        let trimmed = rawAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        // Strip optional BSD/Network.framework `%<interface>` scope ID (e.g. `127.0.0.1%lo0`,
        // `::1%lo0`, `fe80::1%en0`) before parsing so `inet_pton` never fails open (``).
        let base = trimmed.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
        guard !base.isEmpty else {
            return true
        }
        if let (b1, b2, b3, b4) = parseIPv4Octets(base) {
            if isRestrictedIPv4(b1: b1, b2: b2, b3: b3, b4: b4, blockLoopback: true, blockDocumentation: true) {
                return true
            }
            if NetworkDiscoveryService.isActiveLocalSubnetBoundaryAddress(base) {
                return true
            }
            let isRFC1918 = (b1 == 10)
                || (b1 == 172 && (16...31).contains(b2))
                || (b1 == 192 && b2 == 168)
            return !isRFC1918
        }
        if let v6Bytes = parseIPv6Bytes(base) {
            if isRestrictedIPv6TransitionOrSpecial(v6Bytes, blockLoopback: true) {
                return true
            }
            // Permit only RFC 4193 Unique Local Addresses (`fc00::/7`).
            let isULA = (v6Bytes[0] & 0xFE) == 0xFC
            return !isULA
        }
        // Fail closed on unparseable/unexpected endpoint strings (``).
        return true
    }

    /// Validates a split-AC `airconId` (`1...36` ASCII `[A-Za-z0-9_-]`, matching the bridge MCU's
    /// hard 37-byte NUL-terminated identifier buffer), forbidding `:` so hardware pin keys can never
    /// collide with `"host:port"` keys in `IdentityStore`.
    @discardableResult
    public static func validateAirconId(_ raw: String) throws -> String {
        let utf8 = Array(raw.utf8)
        guard (1...36).contains(utf8.count) else {
            throw UnitHTTPTransportError.invalidEndpoint("Invalid airconId length.")
        }
        let allowed = utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39)       // 0-9
                || (byte >= 0x41 && byte <= 0x5A) // A-Z
                || (byte >= 0x61 && byte <= 0x7A) // a-z
                || byte == 0x5F                   // _
                || byte == 0x2D                   // -
        }
        guard allowed else {
            throw UnitHTTPTransportError.invalidEndpoint("airconId contains forbidden characters.")
        }
        return raw
    }

    /// Validates an IANA timezone string (`1...64` ASCII `[A-Za-z0-9_/+.-]`) (``).
    @discardableResult
    public static func validateTimezone(_ raw: String) throws -> String {
        let utf8 = Array(raw.utf8)
        guard (1...64).contains(utf8.count) else {
            throw UnitHTTPTransportError.invalidEndpoint("Invalid timezone length.")
        }
        let allowed = utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39)       // 0-9
                || (byte >= 0x41 && byte <= 0x5A) // A-Z
                || (byte >= 0x61 && byte <= 0x7A) // a-z
                || byte == 0x5F                   // _
                || byte == 0x2F                   // /
                || byte == 0x2B                   // +
                || byte == 0x2E                   // .
                || byte == 0x2D                   // -
        }
        guard allowed else {
            throw UnitHTTPTransportError.invalidEndpoint("Timezone contains forbidden characters.")
        }
        return raw
    }

    /// Formats an HTTP/1.1 `Host:` header value, bracketing IPv6 literals per RFC 9110.
    public static func formatHostHeader(host: String, port: Int) throws -> String {
        let validHost = try validateHost(host)
        try validatePort(port)
        if isIPv6Literal(validHost) {
            return "[\(validHost)]:\(port)"
        }
        return "\(validHost):\(port)"
    }

    /// Validates that `port` is a legal non-zero 16-bit TCP port (`1...65535`).
    public static func validatePort(_ port: Int) throws {
        guard (1...65535).contains(port) else {
            throw UnitHTTPTransportError.invalidEndpoint("TCP port \(port) is outside 1...65535.")
        }
    }

    /// Validates normalized URL transport scheme (`"https"` or `"http"`).
    @discardableResult
    public static func validateScheme(_ scheme: String) throws -> String {
        let normalized = scheme.lowercased()
        guard normalized == "https" || normalized == "http" else {
            throw UnitHTTPTransportError.invalidEndpoint("Unsupported transport scheme '\(scheme)'.")
        }
        return normalized
    }

    /// Validates that `command` matches the strict WF-RAC command allowlist.
    @discardableResult
    public static func validateCommand(_ command: String) throws -> String {
        guard allowedCommands.contains(command) else {
            throw UnitHTTPTransportError.invalidEndpoint("Disallowed unit command '\(command)'.")
        }
        return command
    }

    /// Returns `true` ONLY for unicast RFC 1918 private IPv4 addresses suitable for
    /// automatic LAN discovery & DHCP reconciliation (rejecting loopback, link-local,
    /// unspecified, multicast/broadcast `.0`/`.255`, hostnames, and public IPs).
    public static func isValidDiscoveryLANHost(_ host: String) -> Bool {
        guard let (b1, b2, _, b4) = parseIPv4Octets(host) else {
            return false
        }
        // Reject network base `.0` and directed broadcast `.255` host bytes.
        guard b4 != 0 && b4 != 255 else {
            return false
        }
        // 10.0.0.0/8
        if b1 == 10 {
            return true
        }
        // 172.16.0.0/12 (172.16.x.x - 172.31.x.x)
        if b1 == 172 && (16...31).contains(b2) {
            return true
        }
        // RFC 1918 Class-C private /16 range (second octet == 168)
        if b1 == 192 && b2 == 168 {
            return true
        }
        return false
    }

    /// Parses a non-zone IPv6 literal into its 16 raw network-order bytes.
    private static func parseIPv6Bytes(_ host: String) -> [UInt8]? {
        guard !host.contains("%"), !host.isEmpty else { return nil }
        var addr = in6_addr()
        guard host.withCString({ inet_pton(AF_INET6, $0, &addr) == 1 }) else {
            return nil
        }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    private static func isRestrictedIPv4(
        b1: UInt8,
        b2: UInt8,
        b3: UInt8,
        b4: UInt8,
        blockLoopback: Bool,
        blockDocumentation: Bool
    ) -> Bool {
        if blockLoopback && b1 == 127 { return true }
        // Darwin/BSD sockets route all `0.0.0.0/8` destinations straight to localhost (``).
        if b1 == 0 { return true }
        // Link-local & cloud metadata `169.254.0.0/16`
        if b1 == 169 && b2 == 254 { return true }
        // Shared CGNAT `100.64.0.0/10`
        if b1 == 100 && (b2 & 0xC0) == 64 { return true }
        // Benchmarking `198.18.0.0/15`
        if b1 == 198 && (b2 == 18 || b2 == 19) { return true }
        // Multicast (`224.0.0.0/4`) & reserved/future-use/broadcast (`240.0.0.0/4`, `255.255.255.255`)
        if b1 >= 224 { return true }
        if blockDocumentation {
            if b1 == 192 && b2 == 0 && (b3 == 0 || b3 == 2) { return true }
            if b1 == 198 && b2 == 51 && b3 == 100 { return true }
            if b1 == 203 && b2 == 0 && b3 == 113 { return true }
        }
        return false
    }

    private static func isRestrictedIPv6TransitionOrSpecial(_ v6Bytes: [UInt8], blockLoopback: Bool) -> Bool {
        let isUnspecified = v6Bytes.allSatisfy { $0 == 0 }
        let isLoopback = v6Bytes[0..<15].allSatisfy { $0 == 0 } && v6Bytes[15] == 0x01
        if isUnspecified || (blockLoopback && isLoopback) { return true }
        if v6Bytes[0] == 0xFF { return true } // multicast ff00::/8
        if v6Bytes[0] == 0xFE && (v6Bytes[1] & 0xC0) == 0x80 { return true } // link-local fe80::/10

        // IPv4-mapped `::ffff:0:0/96`
        if v6Bytes[0..<10].allSatisfy({ $0 == 0 }) && v6Bytes[10] == 0xFF && v6Bytes[11] == 0xFF {
            return true
        }
        // IPv4-compatible `::/96` (other than `::1`)
        if v6Bytes[0..<12].allSatisfy({ $0 == 0 }) && !isLoopback {
            return true
        }
        // SIIT stateless IP/ICMP translation `::ffff:0:0:0/96`
        if v6Bytes[0..<8].allSatisfy({ $0 == 0 })
            && v6Bytes[8] == 0xFF && v6Bytes[9] == 0xFF
            && v6Bytes[10] == 0x00 && v6Bytes[11] == 0x00 {
            return true
        }
        // RFC 6052 well-known NAT64 `64:ff9b::/96`
        if v6Bytes[0] == 0x00 && v6Bytes[1] == 0x64
            && v6Bytes[2] == 0xFF && v6Bytes[3] == 0x9B
            && v6Bytes[4..<12].allSatisfy({ $0 == 0 }) {
            return true
        }
        // RFC 8215 local-use NAT64 `64:ff9b:1::/48`
        if v6Bytes[0] == 0x00 && v6Bytes[1] == 0x64
            && v6Bytes[2] == 0xFF && v6Bytes[3] == 0x9B
            && v6Bytes[4] == 0x00 && v6Bytes[5] == 0x01 {
            return true
        }
        // 6to4 `2002::/16`
        if v6Bytes[0] == 0x20 && v6Bytes[1] == 0x02 {
            return true
        }
        // Teredo `2001:0000::/32`
        if v6Bytes[0] == 0x20 && v6Bytes[1] == 0x01 && v6Bytes[2] == 0x00 && v6Bytes[3] == 0x00 {
            return true
        }
        // Benchmarking `2001:0002:0000::/48`
        if v6Bytes[0] == 0x20 && v6Bytes[1] == 0x01
            && v6Bytes[2] == 0x00 && v6Bytes[3] == 0x02
            && v6Bytes[4] == 0x00 && v6Bytes[5] == 0x00 {
            return true
        }
        // Documentation `2001:0db8::/32`
        if v6Bytes[0] == 0x20 && v6Bytes[1] == 0x01 && v6Bytes[2] == 0x0D && v6Bytes[3] == 0xB8 {
            return true
        }
        return false
    }

    /// Parses strict dotted-quad decimal IPv4 octets (no leading zeros / hex shortcuts).
    private static func parseIPv4Octets(_ host: String) -> (UInt8, UInt8, UInt8, UInt8)? {
        var addr = in_addr()
        guard host.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) else {
            return nil
        }
        let raw = UInt32(bigEndian: addr.s_addr)
        let b1 = UInt8((raw >> 24) & 0xFF)
        let b2 = UInt8((raw >> 16) & 0xFF)
        let b3 = UInt8((raw >> 8) & 0xFF)
        let b4 = UInt8(raw & 0xFF)
        // Reject leading-zero octal lookalikes (e.g. "0177.0.0.1") accepted by some libc resolvers.
        guard "\(b1).\(b2).\(b3).\(b4)" == host else {
            return nil
        }
        return (b1, b2, b3, b4)
    }
}
