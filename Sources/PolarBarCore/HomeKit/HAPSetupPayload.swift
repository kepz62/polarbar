// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HAPSetupPayload.swift — CSPRNG Setup Codes, X-HM:// URI & Setup Hash
//
// Implements HomeKit Accessory Protocol R2 onboarding payload primitives:
//   - Unbiased CSPRNG `setupCode` (`XXX-XX-XXX`) rejecting trivial sequences
//     (`000-00-000`..`999-99-999`, `123-45-678`, `876-54-321`) (``).
//   - CSPRNG 4-char `[0-9A-Z]{4}` `setupID`.
//   - 45-bit Base36 `X-HM://<9-char><4-char>` QR URI.
//   - 4-byte SHA-512 Base64 Bonjour `sh` Setup Hash TXT value.
// ============================================================================

import CryptoKit
import Foundation
import Security

/// Generates and validates HomeKit setup codes, `X-HM://` QR URIs, and `sh` TXT hashes.
public enum HAPSetupPayload {
    private static let base36Alphabet = Array("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    private static let disallowedCodes: Set<String> = [
        "000-00-000", "111-11-111", "222-22-222", "333-33-333", "444-44-444",
        "555-55-555", "666-66-666", "777-77-777", "888-88-888", "999-99-999",
        "123-45-678", "876-54-321"
    ]

    /// Returns `true` if `code` matches `XXX-XX-XXX` and is not a disallowed trivial PIN (``).
    public static func isValidSetupCode(_ code: String) -> Bool {
        let scalars = Array(code.unicodeScalars)
        guard scalars.count == 10,
              scalars[3].value == 0x2D,
              scalars[6].value == 0x2D else {
            return false
        }
        let digitIndices = [0, 1, 2, 4, 5, 7, 8, 9]
        guard digitIndices.allSatisfy({ (0x30...0x39).contains(scalars[$0].value) }) else {
            return false
        }
        return !disallowedCodes.contains(code)
    }

    /// Generates an unbiased CSPRNG 8-digit HomeKit setup code (`XXX-XX-XXX`) (``).
    public static func generateSetupCode() -> String {
        while true {
            var digits: [Int] = []
            digits.reserveCapacity(8)
            while digits.count < 8 {
                var byte: UInt8 = 0
                guard SecRandomCopyBytes(kSecRandomDefault, 1, &byte) == errSecSuccess else { continue }
                // Unbiased rejection sampling: 250 = 25 * 10
                if byte < 250 {
                    digits.append(Int(byte % 10))
                }
            }
            let code = "\(digits[0])\(digits[1])\(digits[2])-\(digits[3])\(digits[4])-\(digits[5])\(digits[6])\(digits[7])"
            if isValidSetupCode(code) {
                return code
            }
        }
    }

    /// Generates a 4-character CSPRNG alphanumeric `[0-9A-Z]{4}` Setup ID.
    public static func generateSetupID() -> String {
        var chars: [Character] = []
        chars.reserveCapacity(4)
        while chars.count < 4 {
            var byte: UInt8 = 0
            guard SecRandomCopyBytes(kSecRandomDefault, 1, &byte) == errSecSuccess else { continue }
            // Unbiased rejection sampling: 252 = 7 * 36
            if byte < 252 {
                chars.append(base36Alphabet[Int(byte % 36)])
            }
        }
        return String(chars)
    }

    /// Validates a 4-character `[0-9A-Z]{4}` Setup ID.
    public static func isValidSetupID(_ setupID: String) -> Bool {
        let scalars = Array(setupID.unicodeScalars)
        guard scalars.count == 4 else { return false }
        return scalars.allSatisfy { s in
            (0x30...0x39).contains(s.value) || (0x41...0x5A).contains(s.value)
        }
    }

    /// Encodes `X-HM://<9-char-Base36><4-char-SetupID>` per specification #1` (Bridge category = `2`, IP = `1`).
    public static func setupURI(setupCode: String, setupID: String, category: UInt8 = 2) -> String {
        let digitsOnly = setupCode.filter(\.isNumber)
        let pinInt = UInt64(digitsOnly) ?? 0
        let payload45: UInt64 = (UInt64(category) << 31) | (UInt64(1) << 28) | pinInt
        var value = payload45
        var encodedChars = [Character](repeating: "0", count: 9)
        for i in stride(from: 8, through: 0, by: -1) {
            encodedChars[i] = base36Alphabet[Int(value % 36)]
            value /= 36
        }
        return "X-HM://" + String(encodedChars) + setupID.uppercased()
    }

    /// Computes Bonjour TXT `sh` Setup Hash: first 4 bytes of `SHA512(setupID + bridgeDeviceID)` in Base64.
    public static func setupHash(setupID: String, bridgeDeviceID: String) -> String {
        let input = Data((setupID + bridgeDeviceID).utf8)
        let digest = Data(SHA512.hash(data: input).prefix(4))
        return digest.base64EncodedString()
    }
}
