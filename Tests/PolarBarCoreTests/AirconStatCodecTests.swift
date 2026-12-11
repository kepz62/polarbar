// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// AirconStatCodecTests.swift — Suite 1: Binary Codec, CRC16 & Mutation Rules
//
// Verifies hardware-captured WF-RAC 58-byte frames, 256-entry thermistor
// lookup tables, full parameter-space 50-byte round-trip encoding with dual
// little-endian CRC16-CCITT trailers, and per-step ACState.applyingUserMutation
// 3D-Auto clearing semantics.
// ============================================================================

import Foundation
import Testing
@testable import PolarBarCore

@Suite("AirconStatCodec Tests")
struct AirconStatCodecTests {
    /// Captured 58-byte WF-RAC frame: unit OFF, Heat mode, 25.0 °C preset, Auto fan, UD=2, LR=3.
    private let heatingStandbyFrameBase64 = "AACyn7L/AAAAAAASigAAAAAAAf////+RAYEEEBcyowAAiAAAAgAAAAAAAAOAIKP/gBBS/5QQAQBcdg=="
    /// Captured 58-byte WF-RAC frame: unit ON, Heat mode, 25.0 °C preset, compressor running, UD=1, LR=3.
    private let heatingActiveFrameBase64 = "AACyn7L/AAAAAAASigAAAAAAAf////+RAYEEEQcypwAAgAIAAgAAAAAAAAOAIKf/gBBS/5QQAAARcw=="

    @Test("TempTables contain exactly 256 indoor and 256 outdoor thermistor entries")
    func tempTablesHave256Entries() {
        #expect(TempTables.indoor.count == 256)
        #expect(TempTables.outdoor.count == 256)
    }

    @Test("Decodes captured 58B Heating-Standby frame and validates command block CRC16")
    func decodeHeatingStandbyFrame() throws {
        let rawData = try #require(Data(base64Encoded: heatingStandbyFrameBase64))
        let raw = [UInt8](rawData)
        #expect(raw.count == 58)
        // Only the command block CRC (bytes 0..<23 -> bytes 23..24) is valid on firmware 025;
        // the receive block CRC in firmware 025 getAirconStat is shifted by 2 bytes.
        #expect(CRC16.ccitt(Array(raw[0..<23])) == 0x0191)
        #expect(raw[23] == 0x91)
        #expect(raw[24] == 0x01)

        let state = try AirconStatCodec.decode(base64: heatingStandbyFrameBase64)
        #expect(state.power == false)
        #expect(state.mode == .heat)
        #expect(state.presetTemp == 25.0)
        #expect(state.airFlow == .auto)
        #expect(state.windUD == 2)
        #expect(state.windLR == 3)
        #expect(state.entrust == false)
        #expect(state.coolHotJudge == false)
        #expect(state.modelNrRaw == 1)
        #expect(state.modelNr == 1)
        #expect(state.vacant == false)
        #expect(state.selfClean == false)
        #expect(state.compressorRunning == false)
        #expect(state.preheatActive == false)
        #expect(state.defrostActive == false)
        #expect(state.hasLeftRightVane == true)
        #expect(state.errorCode == nil)
        #expect(state.indoorTemp == 26.0)
        #expect(state.outdoorTemp == -2.3)
        #expect(state.runCycleKWh == 0.25)
    }

    @Test("Decodes captured 58B Heating-Active frame")
    func decodeHeatingActiveFrame() throws {
        let state = try AirconStatCodec.decode(base64: heatingActiveFrameBase64)
        #expect(state.power == true)
        #expect(state.mode == .heat)
        #expect(state.presetTemp == 25.0)
        #expect(state.airFlow == .auto)
        #expect(state.windUD == 1)
        #expect(state.windLR == 3)
        #expect(state.entrust == false)
        #expect(state.coolHotJudge == true)
        #expect(state.modelNrRaw == 1)
        #expect(state.modelNr == 1)
        #expect(state.vacant == false)
        #expect(state.selfClean == false)
        #expect(state.compressorRunning == true)
        #expect(state.preheatActive == false)
        #expect(state.defrostActive == false)
        #expect(state.hasLeftRightVane == true)
        #expect(state.errorCode == nil)
        #expect(state.indoorTemp == 27.0)
        #expect(state.outdoorTemp == -2.3)
        #expect(state.runCycleKWh == 0.0)
    }

    @Test("Exhaustive 50-byte round-trip encode/decode across all modes, fan speeds, louvers, flags, and temps")
    func exhaustiveRoundTripEncodeDecode() throws {
        let base = try AirconStatCodec.decode(base64: heatingActiveFrameBase64)

        for mode in ACMode.allCases {
            var state = base
            state.power = (mode != .auto)
            state.mode = mode
            let encoded = AirconStatCodec.encode(state)
            let decoded = try verify50ByteFrame(encoded)
            #expect(decoded.power == state.power)
            #expect(decoded.mode == mode)
        }

        for speed in FanSpeed.allCases {
            var state = base
            state.airFlow = speed
            let decoded = try verify50ByteFrame(AirconStatCodec.encode(state))
            #expect(decoded.airFlow == speed)
        }

        for ud in 0...4 {
            var state = base
            state.windUD = ud
            let decoded = try verify50ByteFrame(AirconStatCodec.encode(state))
            #expect(decoded.windUD == ud)
        }

        for lr in 0...7 {
            var state = base
            state.windLR = lr
            let decoded = try verify50ByteFrame(AirconStatCodec.encode(state))
            #expect(decoded.windLR == lr)
        }

        for entrust in [false, true] {
            for selfClean in [false, true] {
                var state = base
                state.entrust = entrust
                state.selfClean = selfClean
                let decoded = try verify50ByteFrame(AirconStatCodec.encode(state))
                #expect(decoded.entrust == entrust)
                #expect(decoded.selfClean == selfClean)
            }
        }

        var temp = 18.0
        while temp <= 30.0 {
            var state = base
            state.presetTemp = temp
            let decoded = try verify50ByteFrame(AirconStatCodec.encode(state))
            #expect(decoded.presetTemp == temp)
            temp += 0.5
        }
    }

    @Test("applyingUserMutation clears entrust on manual vane change unless entrust is explicitly turned on")
    func applyingUserMutationHandles3DAuto() {
        var s1 = ACState(windUD: 0, windLR: 0, entrust: true)
        s1.applyingUserMutation { $0.windUD = 2 }
        #expect(s1.windUD == 2)
        #expect(s1.entrust == false)

        // Batch step 1 changes windUD, batch step 2 explicitly turns entrust ON -> preserved.
        var s2 = ACState(windUD: 0, windLR: 0, entrust: false)
        s2.applyingUserMutation { $0.windUD = 2 }
        s2.applyingUserMutation { $0.entrust = true }
        #expect(s2.windUD == 2)
        #expect(s2.entrust == true)

        // Turning entrust ON first, then changing windLR in next step -> clears entrust.
        var s3 = ACState(windUD: 0, windLR: 0, entrust: false)
        s3.applyingUserMutation { $0.entrust = true }
        s3.applyingUserMutation { $0.windLR = 4 }
        #expect(s3.windLR == 4)
        #expect(s3.entrust == false)
    }

    @Test("Decode rejects invalid Base64 or truncated frame")
    func decodeRejectsInvalidBase64OrTruncated() {
        #expect(throws: AirconStatCodecError.invalidBase64) {
            try AirconStatCodec.decode(base64: "not-valid-base64!!!")
        }
        #expect(throws: AirconStatCodecError.truncatedFrame) {
            try AirconStatCodec.decode(base64: Data([1, 2, 3]).base64EncodedString())
        }
    }

    @Test("Decodes distinct MCU preheat (c[8] & 0x01) and defrost (c[9] & 0x01) bits only when powered ON in heating/auto")
    func decodePreheatAndDefrostBits() throws {
        let baseState = ACState(
            power: true,
            mode: .heat,
            presetTemp: 26.0,
            airFlow: .auto,
            windUD: 2,
            windLR: 3,
            coolHotJudge: true,
            modelNrRaw: 1,
            modelNr: 1
        )
        let noSegments: [UInt8] = [1, 255, 255, 255, 255]

        func make58ByteFrame(
            for s: ACState,
            setPreheatBit: Bool,
            setDefrostBit: Bool,
            setCompressorBit: Bool
        ) -> String {
            var rcv = AirconStatCodec.receiveBlock(s)
            rcv[0] |= 0x80
            rcv[8] |= setPreheatBit ? 0x81 : 0x80
            if setDefrostBit {
                rcv[9] |= 0x01
            }
            if setCompressorBit {
                rcv[9] |= 0x02
            }
            let tlv: [UInt8] = [
                0x03,
                0x80, 0x20, 0x9B, 0xFF,
                0x80, 0x10, 0x5C, 0xFF,
                0x94, 0x10, 0x00, 0x00
            ]
            let rcvPart = CRC16.appendingCRC(rcv + tlv)
            let cmd = CRC16.appendingCRC(AirconStatCodec.commandBlock(s) + noSegments)
            return Data(cmd + rcvPart).base64EncodedString()
        }

        let preheatingFrame = make58ByteFrame(for: baseState, setPreheatBit: true, setDefrostBit: false, setCompressorBit: true)
        let decodedPreheating = try AirconStatCodec.decode(base64: preheatingFrame)
        #expect(decodedPreheating.power == true)
        #expect(decodedPreheating.mode == .heat)
        #expect(decodedPreheating.presetTemp == 26.0)
        #expect(decodedPreheating.compressorRunning == true)
        #expect(decodedPreheating.preheatActive == true)
        #expect(decodedPreheating.defrostActive == false)

        let defrostFrame = make58ByteFrame(for: baseState, setPreheatBit: false, setDefrostBit: true, setCompressorBit: true)
        let decodedDefrost = try AirconStatCodec.decode(base64: defrostFrame)
        #expect(decodedDefrost.compressorRunning == true)
        #expect(decodedDefrost.preheatActive == false)
        #expect(decodedDefrost.defrostActive == true)

        let steadyHeatingFrame = make58ByteFrame(for: baseState, setPreheatBit: false, setDefrostBit: false, setCompressorBit: true)
        let decodedSteady = try AirconStatCodec.decode(base64: steadyHeatingFrame)
        #expect(decodedSteady.compressorRunning == true)
        #expect(decodedSteady.preheatActive == false)
        #expect(decodedSteady.defrostActive == false)

        // Never assert preheatActive or defrostActive when powered OFF or in Cooling mode.
        var offState = baseState
        offState.power = false
        let decodedOff = try AirconStatCodec.decode(
            base64: make58ByteFrame(for: offState, setPreheatBit: true, setDefrostBit: true, setCompressorBit: false)
        )
        #expect(decodedOff.preheatActive == false)
        #expect(decodedOff.defrostActive == false)

        var coolState = baseState
        coolState.mode = .cool
        let decodedCool = try AirconStatCodec.decode(
            base64: make58ByteFrame(for: coolState, setPreheatBit: true, setDefrostBit: true, setCompressorBit: true)
        )
        #expect(decodedCool.preheatActive == false)
        #expect(decodedCool.defrostActive == false)
    }

    private func verify50ByteFrame(_ encoded: String) throws -> ACState {
        let rawData = try #require(Data(base64Encoded: encoded))
        let raw = [UInt8](rawData)
        #expect(raw.count == 50)

        let cmdCRC = CRC16.ccitt(Array(raw[0..<23]))
        #expect(raw[23] == UInt8(cmdCRC & 0xFF))
        #expect(raw[24] == UInt8((cmdCRC >> 8) & 0xFF))

        let rcvCRC = CRC16.ccitt(Array(raw[25..<48]))
        #expect(raw[48] == UInt8(rcvCRC & 0xFF))
        #expect(raw[49] == UInt8((rcvCRC >> 8) & 0xFF))

        return try AirconStatCodec.decode(base64: encoded)
    }
}
