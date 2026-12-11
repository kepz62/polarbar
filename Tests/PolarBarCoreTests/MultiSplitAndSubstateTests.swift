// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// MultiSplitAndSubstateTests.swift — Suite 4: SCM-ZS Physics & Substates
//
// Tests the complete 5x5 ACMode compatibility matrix for shared split-AC SCM-ZS
// 2-pipe outdoor condensers and all OperatingSubstate priority branches.
// ============================================================================

import Foundation
import Testing
@testable import PolarBarCore

@Suite("Multi-Split & OperatingSubstate Tests")
struct MultiSplitAndSubstateTests {
    @Test("Complete 5x5 ACMode compatibility matrix for shared outdoor condenser")
    func complete5x5ModeCompatibilityMatrix() {
        let expected: [ACMode: Set<ACMode>] = [
            .auto: [.auto],
            .cool: [.cool, .dry, .fan],
            .dry: [.cool, .dry, .fan],
            .fan: [.cool, .dry, .fan],
            .heat: [.heat]
        ]

        for candidate in ACMode.allCases {
            #expect(candidate.isCompatible(withActiveSiblingModes: []) == true)
            for activeSibling in ACMode.allCases {
                let isCompat = candidate.isCompatible(withActiveSiblingModes: [activeSibling])
                let shouldBeCompat = expected[activeSibling]?.contains(candidate) ?? false
                #expect(
                    isCompat == shouldBeCompat,
                    "Expected \(candidate) with active sibling \(activeSibling) -> \(shouldBeCompat)"
                )
            }
        }
    }

    @Test("OperatingSubstate prioritizes M-code conflict, hardware fault, active, setpoint, 180s lockout, warmstart, standby")
    func operatingSubstatePriorityOrder() {
        let now = Date(timeIntervalSince1970: 1_800_000_200)
        let recentStop = now.addingTimeInterval(-45) // ~135s remaining
        let expiredStop = now.addingTimeInterval(-200)

        // Power OFF always evaluates to .off regardless of error/stop
        let offState = ACState(power: false, mode: .heat, presetTemp: 25, indoorTemp: 20)
        #expect(OperatingSubstate.evaluate(state: offState, lastGroupCompressorStopAt: recentStop, now: now) == .off)

        // M-code mode conflict takes highest priority when ON
        let mConflict = ACState(power: true, mode: .cool, compressorRunning: false, errorCode: "M00")
        #expect(
            OperatingSubstate.evaluate(state: mConflict, lastGroupCompressorStopAt: recentStop, now: now)
                == .modeConflictStandby(code: "M00")
        )

        // Non-M hardware fault takes priority over active/standby
        let fault = ACState(power: true, mode: .cool, compressorRunning: true, errorCode: "E5")
        #expect(
            OperatingSubstate.evaluate(state: fault, lastGroupCompressorStopAt: recentStop, now: now)
                == .hardwareFault(code: "E5")
        )

        // Active compressor or Fan mode -> .active
        let running = ACState(power: true, mode: .heat, compressorRunning: true)
        #expect(OperatingSubstate.evaluate(state: running, lastGroupCompressorStopAt: recentStop, now: now) == .active)

        let fanOn = ACState(power: true, mode: .fan, compressorRunning: false)
        #expect(OperatingSubstate.evaluate(state: fanOn, lastGroupCompressorStopAt: recentStop, now: now) == .active)

        // Setpoint reached in Heat (indoor >= preset) and Cool (indoor <= preset)
        let heatReached = ACState(power: true, mode: .heat, presetTemp: 22.0, compressorRunning: false, indoorTemp: 22.5)
        #expect(OperatingSubstate.evaluate(state: heatReached, lastGroupCompressorStopAt: recentStop, now: now) == .setpointReached)

        let coolReached = ACState(power: true, mode: .cool, presetTemp: 24.0, compressorRunning: false, indoorTemp: 23.5)
        #expect(OperatingSubstate.evaluate(state: coolReached, lastGroupCompressorStopAt: recentStop, now: now) == .setpointReached)

        // Within 180s compressor lockout window
        let locked = ACState(power: true, mode: .heat, presetTemp: 25.0, compressorRunning: false, indoorTemp: 20.0)
        #expect(
            OperatingSubstate.evaluate(state: locked, lastGroupCompressorStopAt: recentStop, now: now)
                == .compressorProtection(remainingSeconds: 135)
        )

        // After 180s lockout expires: Heat -> warmstart, Cool -> standby
        #expect(
            OperatingSubstate.evaluate(state: locked, lastGroupCompressorStopAt: expiredStop, now: now)
                == .heatingWarmstart
        )

        let coolStandby = ACState(power: true, mode: .cool, presetTemp: 21.0, compressorRunning: false, indoorTemp: 25.0)
        #expect(
            OperatingSubstate.evaluate(state: coolStandby, lastGroupCompressorStopAt: nil, now: now)
                == .standby
        )

        // Live MCU coil preheat (`preheatActive`) and outdoor defrost (`defrostActive`) take priority
        // over `.active` and `.setpointReached`, with `.defrost` above `.heatingWarmstart` and faults on top.
        let hotKeepWithCompressor = ACState(
            power: true,
            mode: .heat,
            presetTemp: 26.0,
            compressorRunning: true,
            preheatActive: true,
            indoorTemp: 24.0,
            outdoorTemp: 0.2
        )
        #expect(
            OperatingSubstate.evaluate(state: hotKeepWithCompressor, lastGroupCompressorStopAt: nil, now: now)
                == .heatingWarmstart
        )

        var defrostingState = hotKeepWithCompressor
        defrostingState.defrostActive = true
        #expect(
            OperatingSubstate.evaluate(state: defrostingState, lastGroupCompressorStopAt: nil, now: now)
                == .defrost
        )

        let hotKeepAtColdStartEqualTemp = ACState(
            power: true,
            mode: .heat,
            presetTemp: 25.0,
            compressorRunning: false,
            preheatActive: true,
            indoorTemp: 25.0,
            outdoorTemp: 0.5
        )
        #expect(
            OperatingSubstate.evaluate(state: hotKeepAtColdStartEqualTemp, lastGroupCompressorStopAt: nil, now: now)
                == .heatingWarmstart
        )

        var hotKeepCleared = hotKeepWithCompressor
        hotKeepCleared.preheatActive = false
        #expect(
            OperatingSubstate.evaluate(state: hotKeepCleared, lastGroupCompressorStopAt: nil, now: now)
                == .active
        )

        var hotKeepWithFault = defrostingState
        hotKeepWithFault.errorCode = "E36"
        #expect(
            OperatingSubstate.evaluate(state: hotKeepWithFault, lastGroupCompressorStopAt: nil, now: now)
                == .hardwareFault(code: "E36")
        )
    }
}
