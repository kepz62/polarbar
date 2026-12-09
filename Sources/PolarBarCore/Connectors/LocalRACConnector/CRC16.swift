// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// CRC16.swift — CRC-16/CCITT-FALSE Checksum for WF-RAC Binary Frames
//
// Implements the exact 16-bit cyclic redundancy check required by compatible split-AC frames:
//   - Polynomial: 0x1021 (x^16 + x^12 + x^5 + 1)
//   - Initial Seed: 0xFFFF
//   - Reflection: None (MSB-first), xorOut: 0x0000
//   - Wire Byte Order: Little-endian [lowByte, highByte] appended to each block.
// ============================================================================

import Foundation

/// CRC-16/CCITT-FALSE utility used when framing WF-RAC `airconStat` blocks.
public enum CRC16 {
    /// Computes the 16-bit CRC-16/CCITT-FALSE checksum over `bytes`.
    public static func ccitt(_ bytes: [UInt8]) -> UInt16 {
        var crc: UInt16 = 0xFFFF
        for b in bytes {
            crc ^= UInt16(b) << 8
            for _ in 0..<8 {
                if (crc & 0x8000) != 0 {
                    crc = (crc << 1) ^ 0x1021
                } else {
                    crc = crc << 1
                }
            }
        }
        return crc
    }

    /// Returns a copy of `bytes` with its 2-byte little-endian CRC16 trailer appended.
    public static func appendingCRC(_ bytes: [UInt8]) -> [UInt8] {
        let crc = ccitt(bytes)
        return bytes + [UInt8(crc & 0xFF), UInt8((crc >> 8) & 0xFF)]
    }
}
