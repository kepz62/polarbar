// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HAPTLV8.swift — HAP-IP R2 TLV8 Encoder & Decoder
//
// Implements Type-Length-Value (8-bit tag, 8-bit length) serialization per
// HomeKit Accessory Protocol Specification R2:
//   - Values > 255 bytes fragment across consecutive items of the same tag.
//   - Adjacent same-tag items coalesce upon decode unless separated by
//     `kTLVType_Separator (0xFF)`.
//   - Decoded payload buffer is strictly capped at 16 KiB (`16_384` bytes)
//     to prevent unbounded memory growth on malicious requests (``).
// ============================================================================

import Foundation

/// Standard HAP-IP TLV8 item tags (`HAP R2 Table 4-4 / 4-6`).
public enum HAPTLV8Tag: UInt8, Sendable {
    case method = 0x00
    case identifier = 0x01
    case salt = 0x02
    case publicKey = 0x03
    case proof = 0x04
    case encryptedData = 0x05
    case state = 0x06
    case error = 0x07
    case retryDelay = 0x08
    case certificate = 0x09
    case signature = 0x0A
    case permissions = 0x0B
    case fragmentData = 0x0C
    case fragmentLast = 0x0D
    case flags = 0x13
    case separator = 0xFF
}

/// Standard HAP TLV8 error codes (`kTLVError_*`, `HAP R2 Table 4-5`).
public enum HAPTLV8Error: UInt8, Sendable {
    case unknown = 0x01
    case authentication = 0x02
    case backoff = 0x03
    case maxPeers = 0x04
    case maxTries = 0x05
    case unavailable = 0x06
    case busy = 0x07
}

/// Errors thrown while decoding malformed or oversized TLV8 payloads.
public enum HAPTLV8CodecError: Error, LocalizedError, Equatable, Sendable {
    case payloadTooLarge(bytes: Int)
    case truncatedItem

    public var errorDescription: String? {
        switch self {
        case .payloadTooLarge(let bytes):
            return "TLV8 payload (\(bytes) B) exceeds 16 KiB limit."
        case .truncatedItem:
            return "Truncated TLV8 item."
        }
    }
}

/// One logical HAP TLV8 item (with `> 255 B` values already coalesced/ready to fragment).
public struct HAPTLV8Item: Equatable, Sendable {
    public let tag: UInt8
    public let value: Data

    public init(tag: UInt8, value: Data = Data()) {
        self.tag = tag
        self.value = value
    }

    public init(_ tag: HAPTLV8Tag, value: Data = Data()) {
        self.tag = tag.rawValue
        self.value = value
    }

    public init(_ tag: HAPTLV8Tag, byte: UInt8) {
        self.tag = tag.rawValue
        self.value = Data([byte])
    }
}

/// Pure-Swift HAP TLV8 encoder & decoder.
public enum HAPTLV8 {
    /// Hard cap on incoming TLV8 payload bytes (`16 KiB`, ``).
    public static let maxDecodedBytes = 16_384

    /// Encodes `items` into wire TLV8 bytes, fragmenting values `> 255` bytes cleanly.
    public static func encode(_ items: [HAPTLV8Item]) -> Data {
        var out = Data()
        for item in items {
            if item.tag == HAPTLV8Tag.separator.rawValue {
                out.append(HAPTLV8Tag.separator.rawValue)
                out.append(0x00)
                continue
            }
            if item.value.isEmpty {
                out.append(item.tag)
                out.append(0x00)
                continue
            }
            var offset = item.value.startIndex
            while offset < item.value.endIndex {
                let remaining = item.value.distance(from: offset, to: item.value.endIndex)
                let chunkLen = min(255, remaining)
                let nextOffset = item.value.index(offset, offsetBy: chunkLen)
                out.append(item.tag)
                out.append(UInt8(chunkLen))
                out.append(item.value[offset..<nextOffset])
                offset = nextOffset
            }
        }
        return out
    }

    /// Decodes wire TLV8 bytes into logical coalesced items, preserving `0xFF` separators.
    public static func decode(_ data: Data) throws -> [HAPTLV8Item] {
        guard data.count <= maxDecodedBytes else {
            throw HAPTLV8CodecError.payloadTooLarge(bytes: data.count)
        }
        var items: [HAPTLV8Item] = []
        var idx = data.startIndex

        while idx < data.endIndex {
            let tag = data[idx]
            idx = data.index(after: idx)
            guard idx < data.endIndex else {
                throw HAPTLV8CodecError.truncatedItem
            }
            let length = Int(data[idx])
            idx = data.index(after: idx)
            guard data.distance(from: idx, to: data.endIndex) >= length else {
                throw HAPTLV8CodecError.truncatedItem
            }
            let endIdx = data.index(idx, offsetBy: length)
            let chunk = Data(data[idx..<endIdx])
            idx = endIdx

            if tag == HAPTLV8Tag.separator.rawValue {
                items.append(HAPTLV8Item(tag: tag, value: Data()))
                continue
            }

            if let last = items.last, last.tag == tag {
                var merged = last.value
                merged.append(chunk)
                items[items.count - 1] = HAPTLV8Item(tag: tag, value: merged)
            } else {
                items.append(HAPTLV8Item(tag: tag, value: chunk))
            }
        }
        return items
    }
}

public extension Array where Element == HAPTLV8Item {
    func firstValue(forTag tag: UInt8) -> Data? {
        first(where: { $0.tag == tag })?.value
    }

    func uInt8(forTag tag: UInt8) -> UInt8? {
        guard let val = firstValue(forTag: tag), val.count == 1 else { return nil }
        return val[val.startIndex]
    }

    func uInt32LE(forTag tag: UInt8) -> UInt32? {
        guard let val = firstValue(forTag: tag), val.count == 4 else { return nil }
        var result: UInt32 = 0
        for (shiftIndex, byte) in val.enumerated() {
            result |= UInt32(byte) << (shiftIndex * 8)
        }
        return result
    }

    /// Splits TLV items around `0xFF` separator items (used by `List Pairings`).
    func splitBySeparator() -> [[HAPTLV8Item]] {
        var groups: [[HAPTLV8Item]] = []
        var current: [HAPTLV8Item] = []
        for item in self {
            if item.tag == HAPTLV8Tag.separator.rawValue {
                if !current.isEmpty {
                    groups.append(current)
                    current = []
                }
            } else {
                current.append(item)
            }
        }
        if !current.isEmpty {
            groups.append(current)
        }
        return groups
    }
}
