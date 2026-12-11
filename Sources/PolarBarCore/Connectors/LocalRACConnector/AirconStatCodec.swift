// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// AirconStatCodec.swift — Fail-Closed WF-RAC Binary Frame Decoder & 50B Encoder
//
// Translates between Base64-encoded split-AC `airconStat` frames and typed `ACState`.
//
// Wire Frame Layout (Two Concatenated Blocks):
//   1. COMMAND block: 18 payload bytes + TLV segment count/payload + 2B LE CRC16.
//      In outgoing `setAirconStat` writes (50 bytes total), `noSegments` is 5 bytes.
//   2. RECEIVE block: 18 payload bytes + TLV sensors + 2B LE CRC16.
//      In incoming `getAirconStat` responses (typically 58 bytes), TLV sensors
//      carry indoor temp (0x80 0x20), outdoor temp (0x80 0x10), and kWh (0x94 0x10).
//
// Hardware Integrity Rules (``):
//   - Verify COMMAND-block CRC-16/CCITT when non-zero before reading payload.
//   - Bound TLV segments strictly via `segCount` (`d[start + 18]`).
//   - Fail closed (`corruptedFrame`) on unknown `ACMode` / `FanSpeed` nibbles,
//     invalid fixed louver nibbles, or out-of-range temperatures instead of
//     silently coercing corruption into `.auto` or motorized `Swing (0)`.
//   - Preserve firmware 025 RECEIVE-block CRC exception (firmware 025 computes
//     the incoming RECEIVE trailer starting 2 bytes early on `getAirconStat`).
//
// Clean-Room Interoperability References (see ACKNOWLEDGMENTS.md):
//   - Wire frame structure, TLV tags, and CRC-16/CCITT-FALSE cross-checked
//     against `Mitsubishi-WF-RAC-Integration` (`jeatheak`, `blues-sechseck`)
//     and `MHI-AC-Ctrl` (`absalom-muc`), plus SRK-T / RKW502A200* manuals.
// ============================================================================

import Foundation

/// Errors thrown when decoding malformed, truncated, or corrupted `airconStat` Base64 frames.
public enum AirconStatCodecError: Error, LocalizedError, Equatable {
    case invalidBase64
    case truncatedFrame
    case corruptedFrame(String)

    public var errorDescription: String? {
        switch self {
        case .invalidBase64:
            return "Invalid Base64 airconStat string."
        case .truncatedFrame:
            return "Truncated airconStat binary frame."
        case .corruptedFrame(let reason):
            return "Corrupted airconStat binary frame: \(reason)"
        }
    }
}

/// Stateless binary codec for compatible split-AC `airconStat` frames.
public enum AirconStatCodec {
    private static let cmdMode: [UInt8] = [0x20, 0x28, 0x30, 0x2C, 0x24]
    private static let rcvMode: [UInt8] = [0x00, 0x08, 0x10, 0x0C, 0x04]

    private static let cmdAirflow: [UInt8] = [0x0F, 0x08, 0x09, 0x0A, 0x0E]
    private static let rcvAirflow: [UInt8] = [0x07, 0x00, 0x01, 0x02, 0x06]

    private static let cmdWindUD: [[UInt8]] = [
        [192, 128],
        [128, 128],
        [128, 144],
        [128, 160],
        [128, 176]
    ]

    private static let cmdWindLR: [[UInt8]] = [
        [3, 16],
        [2, 16],
        [2, 17],
        [2, 18],
        [2, 19],
        [2, 20],
        [2, 21],
        [2, 22]
    ]

    private static let noSegments: [UInt8] = [1, 255, 255, 255, 255]
    private static let emptyBlock: [UInt8] = [
        0, 0, 0, 0, 0, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    ]

    /// Decodes and validates a Base64-encoded `airconStat` frame into `ACState`.
    ///
    /// Note: Firmware 025 computes the trailing RECEIVE block CRC starting 2 bytes
    /// early on `getAirconStat`, so RECEIVE CRC is intentionally skipped while
    /// COMMAND CRC16, TLV length bounds, and enum/temperature ranges fail closed.
    public static func decode(base64: String) throws -> ACState {
        guard let data = Data(base64Encoded: base64) else {
            throw AirconStatCodecError.invalidBase64
        }
        let d = [UInt8](data)
        guard d.count >= 21 else {
            throw AirconStatCodecError.truncatedFrame
        }

        let start = Int(d[18]) * 4 + 21
        guard d.count >= start + 21 else {
            throw AirconStatCodecError.truncatedFrame
        }

        // Verify COMMAND block little-endian CRC16 when command half is populated (``).
        // Start >= 21 covers valid zero-segment command blocks (`d[18] == 0`) too.
        if start >= 21 {
            let cmdPayload = Array(d[0 ..< (start - 2)])
            if cmdPayload.contains(where: { $0 != 0 }) {
                let expectedCRC = CRC16.ccitt(cmdPayload)
                let storedCRC = UInt16(d[start - 2]) | (UInt16(d[start - 1]) << 8)
                guard expectedCRC == storedCRC else {
                    throw AirconStatCodecError.corruptedFrame("Command block CRC16 mismatch.")
                }
            }
        }

        // Validate TLV segment count bounds cleanly (`start + 19 + segCount*4 + 2 <= d.count`).
        let segCount = Int(d[start + 18])
        let requiredTotalCount = start + 19 + segCount * 4 + 2
        guard requiredTotalCount <= d.count else {
            throw AirconStatCodecError.corruptedFrame("TLV segment count \(segCount) exceeds frame bounds.")
        }

        let c = Array(d[start ..< (start + 18)])
        let segments: [UInt8] = segCount > 0
            ? Array(d[(start + 19) ..< (start + 19 + segCount * 4)])
            : []

        let modelNrRaw: UInt8 = c[0] & 0x7F
        let baseModel = Int(modelNrRaw & 0x3F)
        let isSingleAxisFlag = (modelNrRaw & 0x40) != 0
        let modelNr: Int
        switch baseModel {
        case 0:
            modelNr = 0
        case 1:
            modelNr = isSingleAxisFlag ? 2 : 1
        case 2:
            modelNr = 2
        case 3:
            modelNr = 3
        default:
            modelNr = 2
        }
        let hasLeftRightVane = (modelNr != 0) && !isSingleAxisFlag
        let power: Bool = (c[2] & 0x03) == 1

        guard let modeIndex = rcvMode.firstIndex(of: c[2] & 0x3C),
              let mode = ACMode(rawValue: modeIndex) else {
            throw AirconStatCodecError.corruptedFrame("Unknown mode nibble \(c[2] & 0x3C).")
        }

        // Preserve Smart M-Air Vacant Property (10.0...33.0 °C, `c[4] = 20...66`) and split-AC exceptions (``, ``, ``)
        // without weakening `` (`< 10.0` or `> 33.0` still fails closed `.corruptedFrame` except `.fan`).
        let rawTemp = Double(c[4]) / 2.0
        let presetTemp: Double
        if (10.0...17.5).contains(rawTemp) {
            if mode == .heat {
                presetTemp = rawTemp
            } else if mode == .fan {
                presetTemp = 24.0
            } else {
                presetTemp = 18.0
            }
        } else if (18.0...33.0).contains(rawTemp) {
            presetTemp = (rawTemp > 30.0 && mode != .cool) ? 30.0 : rawTemp
        } else if mode == .fan {
            presetTemp = 24.0
        } else {
            throw AirconStatCodecError.corruptedFrame("Setpoint \(rawTemp) °C outside 10.0...33.0 °C.")
        }

        guard let airFlowIndex = rcvAirflow.firstIndex(of: c[3] & 0x0F),
              let airFlow = FanSpeed(rawValue: airFlowIndex) else {
            throw AirconStatCodecError.corruptedFrame("Unknown fan speed nibble \(c[3] & 0x0F).")
        }

        let windUD: Int
        if (c[2] & 0xC0) == 0x40 {
            windUD = 0
        } else if let udIndex = [UInt8(0x00), 0x10, 0x20, 0x30].firstIndex(of: c[3] & 0xF0) {
            windUD = udIndex + 1
        } else {
            throw AirconStatCodecError.corruptedFrame("Invalid vertical louver nibble \(c[3] & 0xF0).")
        }

        let windLR: Int
        if !hasLeftRightVane {
            // Single-axis models (`modelNrRaw == 64`) may carry unused bits in `c[11]` (``).
            windLR = 0
        } else if (c[12] & 0x03) == 1 {
            windLR = 0
        } else if let lrIndex = [0, 1, 2, 3, 4, 5, 6].firstIndex(of: Int(c[11] & 0x1F)) {
            windLR = lrIndex + 1
        } else {
            throw AirconStatCodecError.corruptedFrame("Invalid horizontal louver value \(c[11] & 0x1F).")
        }

        let entrust = hasLeftRightVane ? ((c[12] & 0x0C) == 4) : false
        let coolHotJudge = (c[8] & 0x08) == 0
        let vacant = (modelNr == 1 && (modelNrRaw & 0x40) == 0) ? ((c[10] & 0x01) != 0) : false
        let selfClean = ((modelNr == 1 || modelNr == 2) && (modelNrRaw & 0x40) == 0) ? ((c[15] & 0x01) != 0) : false
        let compressorRunning = (c[9] & 0x02) != 0
        let isHeatingOrAuto = (mode == .heat || mode == .auto)
        let preheatActive = power && isHeatingOrAuto && ((c[8] & 0x01) != 0)
        let defrostActive = power && isHeatingOrAuto && ((c[9] & 0x01) != 0)

        let errorCode: String?
        if (c[6] & 0x80) != 0 {
            errorCode = String(format: "M%02d", c[6] & 0x7F)
        } else if (c[6] & 0x7F) == 0 {
            errorCode = nil
        } else {
            errorCode = "E\(c[6] & 0x7F)"
        }

        var indoorTemp: Double?
        var outdoorTemp: Double?
        var runCycleKWh: Double?

        var i = 0
        while i + 3 < segments.count {
            let tag0 = segments[i]
            let tag1 = segments[i + 1]
            let val0 = segments[i + 2]
            let val1 = segments[i + 3]

            if tag0 == 0x80 && tag1 == 0x20 {
                indoorTemp = TempTables.indoor[Int(val0)]
            } else if tag0 == 0x80 && tag1 == 0x10 {
                outdoorTemp = TempTables.outdoor[Int(val0)]
            } else if tag0 == 0x94 && tag1 == 0x10 {
                let rawKWh = UInt16(val0) | (UInt16(val1) << 8)
                runCycleKWh = Double(rawKWh) * 0.25
            }

            i += 4
        }

        // Reduced-trailer fallback (`WCBN4612L` / ZT frames omitting `0x80 0x20` TLV):
        // `c[5]` (`DB3`) carries the identical indoor thermistor table index when non-zero and != 0xFF.
        if indoorTemp == nil && c[5] != 0x00 && c[5] != 0xFF {
            indoorTemp = TempTables.indoor[Int(c[5])]
        }

        return ACState(
            power: power,
            mode: mode,
            presetTemp: presetTemp,
            airFlow: airFlow,
            windUD: windUD,
            windLR: windLR,
            entrust: entrust,
            coolHotJudge: coolHotJudge,
            modelNrRaw: modelNrRaw,
            modelNr: modelNr,
            vacant: vacant,
            selfClean: selfClean,
            compressorRunning: compressorRunning,
            preheatActive: preheatActive,
            defrostActive: defrostActive,
            hasLeftRightVane: hasLeftRightVane,
            errorCode: errorCode,
            indoorTemp: indoorTemp,
            outdoorTemp: outdoorTemp,
            runCycleKWh: runCycleKWh
        )
    }

    public static func encode(_ state: ACState, previousState: ACState? = nil) -> String {
        let cmdPart = CRC16.appendingCRC(commandBlock(state, previousState: previousState) + noSegments)
        let rcvPart = CRC16.appendingCRC(receiveBlock(state) + noSegments)
        return Data(cmdPart + rcvPart).base64EncodedString()
    }

    public static func commandBlock(_ s: ACState, previousState: ACState? = nil) -> [UInt8] {
        let supportsLR = s.hasLeftRightVane && (s.modelNr != 0) && (s.modelNrRaw & 0x40) == 0
        let effectiveAirFlow: FanSpeed = (s.mode == .dry) ? .auto : s.airFlow
        let effectiveWindLR = supportsLR ? clamped(s.windLR, 0...7) : 0
        let effectiveEntrust = (s.mode.supports3DAuto && supportsLR) ? s.entrust : false
        let safeTemp: Double = {
            if s.mode == .heat && (10.0...17.5).contains(s.presetTemp) {
                return (s.presetTemp * 2.0).rounded() / 2.0
            }
            if s.mode == .cool && (30.5...33.0).contains(s.presetTemp) {
                return (s.presetTemp * 2.0).rounded() / 2.0
            }
            guard s.presetTemp.isFinite else { return 24.0 }
            return min(30.0, max(18.0, (s.presetTemp * 2.0).rounded() / 2.0))
        }()

        var b = emptyBlock
        b[2] |= s.power ? 3 : 2
        b[2] |= cmdMode[clamped(s.mode.rawValue, 0...4)]
        b[3] |= cmdAirflow[clamped(effectiveAirFlow.rawValue, 0...4)]

        let ud = cmdWindUD[clamped(s.windUD, 0...4)]
        b[2] |= ud[0]
        b[3] |= ud[1]

        // Selective `state[12]` set-bits when `previousState` is supplied:
        //   - Prevents unrelated comfort writes from forcing horizontal-louver swing on legacy `0x6C` CNS bus units.
        //   - Prevents unrelated comfort writes from clobbering the unit's Smart M-Air Auto-Self-Clean Option Setting (`0x80`).
        let shouldWriteWindLR = supportsLR && (previousState == nil || s.windLR != previousState?.windLR)
        if shouldWriteWindLR {
            let lr = cmdWindLR[effectiveWindLR]
            b[12] |= lr[0]
            b[11] |= lr[1]
        }

        b[4] |= UInt8(Int((safeTemp / 0.5).rounded()) + 128)

        let shouldWriteEntrust = (previousState == nil) || (s.entrust != previousState?.entrust)
        if shouldWriteEntrust {
            b[12] |= effectiveEntrust ? 12 : 8
        }

        if !s.coolHotJudge {
            b[8] |= 8
        }
        if s.modelNr == 1 && (s.modelNrRaw & 0x40) == 0 && s.vacant {
            b[10] |= 1
        }
        if (s.modelNr == 1 || s.modelNr == 2) && (s.modelNrRaw & 0x40) == 0 {
            let shouldWriteSelfClean = (previousState == nil) || (s.selfClean != previousState?.selfClean)
            if shouldWriteSelfClean {
                b[12] |= s.selfClean ? 144 : 128
                if previousState?.selfClean == true && !s.selfClean {
                    // Emit RL78 self-clean reset/cancel command bit (`command[10] |= 0x04`).
                    b[10] |= 0x04
                }
            }
        }
        return b
    }

    public static func receiveBlock(_ s: ACState) -> [UInt8] {
        let supportsLR = s.hasLeftRightVane && (s.modelNr != 0) && (s.modelNrRaw & 0x40) == 0
        let effectiveAirFlow: FanSpeed = (s.mode == .dry) ? .auto : s.airFlow
        let effectiveWindLR = supportsLR ? clamped(s.windLR, 0...7) : 0
        let effectiveEntrust = (s.mode.supports3DAuto && supportsLR) ? s.entrust : false
        let safeTemp: Double = {
            if s.mode == .heat && (10.0...17.5).contains(s.presetTemp) {
                return (s.presetTemp * 2.0).rounded() / 2.0
            }
            if s.mode == .cool && (30.5...33.0).contains(s.presetTemp) {
                return (s.presetTemp * 2.0).rounded() / 2.0
            }
            guard s.presetTemp.isFinite else { return 24.0 }
            return min(30.0, max(18.0, (s.presetTemp * 2.0).rounded() / 2.0))
        }()

        var b = emptyBlock
        if s.power {
            b[2] |= 1
        }
        b[2] |= rcvMode[clamped(s.mode.rawValue, 0...4)]
        b[3] |= rcvAirflow[clamped(effectiveAirFlow.rawValue, 0...4)]

        let safeWindUD = clamped(s.windUD, 0...4)
        if safeWindUD == 0 {
            b[2] |= 64
        } else if (2...4).contains(safeWindUD) {
            b[3] |= UInt8((safeWindUD - 1) * 16)
        }

        if supportsLR {
            if effectiveWindLR == 0 {
                b[12] |= 1
            } else if (1...7).contains(effectiveWindLR) {
                b[11] |= UInt8(effectiveWindLR - 1)
            }
        }

        b[4] |= UInt8(Int((safeTemp / 0.5).rounded()))

        if effectiveEntrust {
            b[12] |= 4
        }
        if !s.coolHotJudge {
            b[8] |= 8
        }
        b[0] |= (s.modelNrRaw & 0x7F)
        if s.modelNr == 1 && (s.modelNrRaw & 0x40) == 0 && s.vacant {
            b[10] |= 1
        }
        if (s.modelNr == 1 || s.modelNr == 2) && (s.modelNrRaw & 0x40) == 0 {
            b[12] |= s.selfClean ? 144 : 128
            if s.selfClean {
                b[15] |= 1
            }
        }
        return b
    }

    private static func clamped(_ value: Int, _ range: ClosedRange<Int>) -> Int {
        min(range.upperBound, max(range.lowerBound, value))
    }
}
