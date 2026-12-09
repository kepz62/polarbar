// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HAPHTTPCodec.swift — Incremental HAP-IP HTTP/1.1 & EVENT/1.0 Codec (``)
//
// Parses and serializes HAP-IP HTTP/1.1 messages over plaintext (Pair-Setup /
// Pair-Verify) and ChaCha20-Poly1305 AEAD encrypted streams:
//   - Header block capped at `16 KiB` (`16_384` B); body capped at `64 KiB`
//     (`65_536` B); rejects `Transfer-Encoding` and conflicting `Content-Length`.
//   - Exposes `leftoverBytes` after `Content-Length` so `HAPBridgeServer`
//     rejects any pipelined plaintext trailing bytes prior to `Pair-Verify M4`.
//   - Emits `HTTP/1.1` responses (`200`, `204`, `207`, `400`, `470`) and
//     `EVENT/1.0 200 OK` notifications without `Connection: close` on normal
//     keep-alive `200`/`204`/`207` HAP responses (``).
// ============================================================================

import Foundation

/// Errors thrown while parsing malformed or oversized HAP HTTP requests.
public enum HAPHTTPParseError: Error, LocalizedError, Equatable, Sendable {
    case headerTooLarge
    case bodyTooLarge
    case malformedRequestLine
    case malformedHeader
    case unsupportedTransferEncoding
    case conflictingContentLength

    public var errorDescription: String? {
        switch self {
        case .headerTooLarge: return "HAP HTTP header exceeded 16 KiB limit."
        case .bodyTooLarge: return "HAP HTTP body exceeded 64 KiB limit."
        case .malformedRequestLine: return "Malformed HAP HTTP request line."
        case .malformedHeader: return "Malformed HAP HTTP header."
        case .unsupportedTransferEncoding: return "Transfer-Encoding is not permitted in HAP-IP."
        case .conflictingContentLength: return "Conflicting Content-Length headers."
        }
    }
}

/// Parsed HAP HTTP/1.1 request message.
public struct HAPHTTPRequest: Equatable, Sendable {
    public let method: String
    public let rawTarget: String
    public let path: String
    public let queryItems: [String: String]
    public let headers: [String: String]
    public let body: Data
}

/// Incremental parser + serializer for HAP-IP HTTP/1.1 and `EVENT/1.0`.
public enum HAPHTTPCodec {
    public static let maxHeaderBytes = 16_384
    public static let maxBodyBytes = 65_536
    public static let maxTotalBufferBytes = maxHeaderBytes + maxBodyBytes

    private static let tcharExtraBytes: Set<UInt32> = Set("!#$%&'*+-.^_`|~".unicodeScalars.map(\.value))

    private static func isTchar(_ scalar: UnicodeScalar) -> Bool {
        let v = scalar.value
        return (0x30...0x39).contains(v)
            || (0x41...0x5A).contains(v)
            || (0x61...0x7A).contains(v)
            || tcharExtraBytes.contains(v)
    }

    /// Attempts to pop one complete RFC 9110/9112-compliant HTTP/1.1 request from `buffer` (``).
    /// Returns `nil` when more bytes are needed, or throws `HAPHTTPParseError`.
    public static func popRequest(from buffer: inout Data) throws -> HAPHTTPRequest? {
        let separator = Data([0x0D, 0x0A, 0x0D, 0x0A])
        guard let headerRange = buffer.range(of: separator) else {
            if buffer.count > maxHeaderBytes {
                throw HAPHTTPParseError.headerTooLarge
            }
            return nil
        }

        let headerByteCount = buffer.distance(from: buffer.startIndex, to: headerRange.lowerBound)
        guard headerByteCount <= maxHeaderBytes else {
            throw HAPHTTPParseError.headerTooLarge
        }

        let headerData = buffer[buffer.startIndex..<headerRange.lowerBound]
        guard let headerString = String(data: headerData, encoding: .utf8)
            ?? String(data: headerData, encoding: .ascii) else {
            throw HAPHTTPParseError.malformedHeader
        }

        let lines = headerString.components(separatedBy: "\r\n")
        guard let requestLine = lines.first,
              !requestLine.isEmpty,
              !requestLine.contains("\r"),
              !requestLine.contains("\n") else {
            throw HAPHTTPParseError.malformedRequestLine
        }

        let reqParts = requestLine.split(separator: " ", omittingEmptySubsequences: false)
        guard reqParts.count == 3,
              reqParts[2] == "HTTP/1.1" else {
            throw HAPHTTPParseError.malformedRequestLine
        }

        let methodRaw = String(reqParts[0])
        let rawTarget = String(reqParts[1])
        guard !methodRaw.isEmpty,
              methodRaw.unicodeScalars.allSatisfy({ isTchar($0) }),
              rawTarget.hasPrefix("/"),
              rawTarget.unicodeScalars.allSatisfy({ (0x21...0x7E).contains($0.value) }) else {
            throw HAPHTTPParseError.malformedRequestLine
        }
        let method = methodRaw.uppercased()

        var headers: [String: String] = [:]
        var contentLength: Int?

        for line in lines.dropFirst() {
            guard !line.isEmpty,
                  !line.contains("\r"),
                  !line.contains("\n") else {
                throw HAPHTTPParseError.malformedHeader
            }
            // Reject obs-fold continuation lines (RFC 9112 §5.2).
            if line.first == " " || line.first == "\t" {
                throw HAPHTTPParseError.malformedHeader
            }
            guard let colon = line.firstIndex(of: ":") else {
                throw HAPHTTPParseError.malformedHeader
            }
            let rawName = line[..<colon]
            guard !rawName.isEmpty,
                  rawName.unicodeScalars.allSatisfy({ isTchar($0) }) else {
                throw HAPHTTPParseError.malformedHeader
            }
            let name = rawName.lowercased()
            let rawValue = line[line.index(after: colon)...]
            let value = rawValue.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
            let validValueScalars = value.unicodeScalars.allSatisfy { s in
                let v = s.value
                if v == 0x09 { return true }
                if v < 0x20 || v == 0x7F || (0x80...0x9F).contains(v) { return false }
                return true
            }
            guard validValueScalars else {
                throw HAPHTTPParseError.malformedHeader
            }
            if name == "transfer-encoding" {
                throw HAPHTTPParseError.unsupportedTransferEncoding
            }
            if name == "content-length" {
                guard !value.isEmpty,
                      value.unicodeScalars.allSatisfy({ (0x30...0x39).contains($0.value) }),
                      let parsedLen = Int(value),
                      parsedLen >= 0 else {
                    throw HAPHTTPParseError.malformedHeader
                }
                guard parsedLen <= maxBodyBytes else {
                    throw HAPHTTPParseError.bodyTooLarge
                }
                if let existing = contentLength, existing != parsedLen {
                    throw HAPHTTPParseError.conflictingContentLength
                }
                contentLength = parsedLen
            }
            headers[name] = value
        }

        let expectedBodyLen = contentLength ?? 0
        let bodyStart = headerRange.upperBound
        let availableBody = buffer.distance(from: bodyStart, to: buffer.endIndex)
        guard availableBody >= expectedBodyLen else {
            return nil
        }

        let bodyEnd = buffer.index(bodyStart, offsetBy: expectedBodyLen)
        let body = Data(buffer[bodyStart..<bodyEnd])
        buffer.removeSubrange(buffer.startIndex..<bodyEnd)

        let (path, queryItems) = splitTarget(rawTarget)
        return HAPHTTPRequest(
            method: method,
            rawTarget: rawTarget,
            path: path,
            queryItems: queryItems,
            headers: headers,
            body: body
        )
    }

    private static func splitTarget(_ target: String) -> (path: String, query: [String: String]) {
        guard let qIdx = target.firstIndex(of: "?") else {
            return (target, [:])
        }
        let path = String(target[..<qIdx])
        let queryStr = String(target[target.index(after: qIdx)...])
        var query: [String: String] = [:]
        for pair in queryStr.split(separator: "&", omittingEmptySubsequences: true) {
            if let eq = pair.firstIndex(of: "=") {
                let k = String(pair[..<eq]).removingPercentEncoding ?? String(pair[..<eq])
                let v = String(pair[pair.index(after: eq)...]).removingPercentEncoding ?? String(pair[pair.index(after: eq)...])
                query[k] = v
            } else {
                let k = String(pair).removingPercentEncoding ?? String(pair)
                query[k] = ""
            }
        }
        return (path, query)
    }

    /// Serializes an HTTP/1.1 HAP response (omitting `Connection: close` on normal `200`/`204`/`207`, ``).
    public static func serializeResponse(
        statusCode: Int,
        reasonPhrase: String,
        contentType: String? = nil,
        body: Data = Data(),
        closeConnection: Bool = false
    ) -> Data {
        var header = "HTTP/1.1 \(statusCode) \(reasonPhrase)\r\n"
        if let contentType, !body.isEmpty {
            header += "Content-Type: \(contentType)\r\n"
        }
        if statusCode != 204 {
            header += "Content-Length: \(body.count)\r\n"
        }
        if closeConnection {
            header += "Connection: close\r\n"
        }
        header += "\r\n"
        var out = Data(header.utf8)
        out.append(body)
        return out
    }

    /// Serializes an unsolicited `EVENT/1.0 200 OK` push notification.
    public static func serializeEvent(body: Data) -> Data {
        var header = "EVENT/1.0 200 OK\r\n"
        header += "Content-Type: application/hap+json\r\n"
        header += "Content-Length: \(body.count)\r\n"
        header += "\r\n"
        var out = Data(header.utf8)
        out.append(body)
        return out
    }
}
