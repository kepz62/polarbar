// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// UnitClientTests.swift — Suite 6: UnitClient Actor vs SimulatedACDevice
//
// Exercises UnitClient against the high-fidelity SimulatedACDevice emulator
// covering firmware 025 quirks: unescaped wire JSON, remote: 0 local pairing,
// 4-slot protection, foreign-slot deletion guards, ownLockUntil lease math,
// external lock retry/rejection, 8.0 s snapshot freshness, and 1100 ms spacing.
// ============================================================================

import Foundation
import Testing
@testable import PolarBarCore

@Suite("UnitClient Actor Tests (SimulatedACDevice)")
struct UnitClientTests {
    private let operatorID = "11111111-2222-4333-8444-555555555555"
    private let foreignCloudID = "00000000-1111-2222-3333-444444444444"
    private let deviceID = "mac-aabbccddeeff"
    private let testLogger = DiagnosticLogger(enableFileLogging: false)

    private var testConfig: ACUnitConfig {
        ACUnitConfig(
            id: UUID(uuidString: "E621E1F8-C36C-495A-93FC-0C247A3E6E5F")!,
            name: "Test Room",
            host: "192.0.2.10",
            port: 51443,
            scheme: "https",
            airconId: "aabbccddeeff",
            timezone: "America/New_York"
        )
    }

    @Test("Zero slash escaping on America/New_York and Base64 airconStat payloads")
    func zeroSlashEscapingOnWireJSON() async throws {
        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [foreignCloudID]
        )
        let client = UnitClient(
            config: testConfig,
            operatorId: operatorID,
            deviceId: deviceID,
            transport: device,
            minInterval: .zero,
            logger: testLogger
        )

        _ = try await client.updateAccountInfo(timezone: "America/New_York")
        let snapshot = try await client.applyChange { state in
            state.power = true
            state.mode = .cool
            state.presetTemp = 24.0
            state.windUD = 1
            state.windLR = 1
        }
        #expect(snapshot.state.power == true)
        #expect(snapshot.state.mode == .cool)

        let rawBodies = await device.receivedRawBodies
        for body in rawBodies {
            #expect(!body.contains("\\/"))
        }
        #expect(rawBodies.contains { $0.contains("\"timezone\":\"America/New_York\"") })
    }

    @Test("Firmware 025 remote:0 pairing increments numOfAccount (1->2), accepts result:1, enforces unitNotPaired, and reconciles factory reset")
    func firmware025LocalPairingLifecycle() async throws {
        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [foreignCloudID]
        )
        let client = UnitClient(
            config: testConfig,
            operatorId: operatorID,
            deviceId: deviceID,
            initiallyPaired: false,
            transport: device,
            minInterval: .zero,
            logger: testLogger
        )

        // Unpaired write must be blocked explicitly with unitNotPaired.
        await #expect(throws: UnitClientError.unitNotPaired) {
            _ = try await client.applyChange { $0.power = true }
        }
        let commandsBeforePair = await device.receivedCommands
        #expect(commandsBeforePair == ["getAirconStat"])

        // Explicit updateAccountInfo registers local slot without appearing in remoteList.
        let paired = try await client.updateAccountInfo()
        #expect(paired.isPaired == true)
        #expect(paired.numOfAccount == 2)
        #expect(!paired.remoteList.contains(operatorID))

        // Write now succeeds.
        let afterWrite = try await client.applyChange { $0.power = true }
        #expect(afterWrite.state.power == true)
        #expect(afterWrite.updatedBy == "local")

        // Hardware factory reset clears localOperators -> next poll reconciles isPaired to false.
        await device.factoryResetLocalAccounts()
        let reconciled = try await client.getAirconStat()
        #expect(reconciled.isPaired == false)
        #expect(reconciled.numOfAccount == 1)
    }

    @Test("Refuses updateAccountInfo when all 4 hardware slots are occupied")
    func refusesPairingWhenAll4SlotsFull() async throws {
        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [foreignCloudID, "00000000-1111-2222-3333-444444444445"],
            localOperators: ["local-op-a", "local-op-b"]
        )
        let client = UnitClient(
            config: testConfig,
            operatorId: operatorID,
            deviceId: deviceID,
            transport: device,
            minInterval: .zero,
            logger: testLogger
        )

        await #expect(throws: UnitClientError.noAccountSlotAvailable(occupied: 4)) {
            try await client.updateAccountInfo()
        }
        let cmds = await device.receivedCommands
        #expect(cmds == ["getAirconStat"])
    }

    @Test("deleteAccountInfo only removes own operatorId and never touches foreign cloud slots")
    func deleteAccountInfoPreservesForeignSlots() async throws {
        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [foreignCloudID],
            localOperators: [operatorID]
        )
        let client = UnitClient(
            config: testConfig,
            operatorId: operatorID,
            deviceId: deviceID,
            initiallyPaired: true,
            transport: device,
            minInterval: .zero,
            logger: testLogger
        )

        try await client.deleteAccountInfo()
        let remainingCloud = await device.cloudRemotes
        let remainingLocal = await device.localOperators
        #expect(remainingCloud == [foreignCloudID])
        #expect(remainingLocal.isEmpty)
    }

    @Test("Self write lease within ±5s tolerance yields lockedForSeconds == 0; foreign local lock rejects without poisoning ownLockUntil")
    func selfLeaseVsForeignLANLock() async throws {
        final class ClockBox: @unchecked Sendable {
            var now = Date(timeIntervalSince1970: 1_795_715_400)
        }
        let clock = ClockBox()

        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [foreignCloudID],
            localOperators: [operatorID],
            nowProvider: { clock.now }
        )
        let client = UnitClient(
            config: testConfig,
            operatorId: operatorID,
            deviceId: deviceID,
            initiallyPaired: true,
            transport: device,
            minInterval: .zero,
            nowProvider: { clock.now },
            logger: testLogger
        )

        // Own write sets lease to now + 60. Advance clock by 3s -> still lockedForSeconds == 0.
        _ = try await client.applyChange { $0.power = true }
        clock.now = clock.now.addingTimeInterval(3)
        let ownPoll = try await client.getAirconStat()
        #expect(ownPoll.lockedForSeconds == 0)

        // External LAN controller takes lock for 45s at +30s (expires = 433 + 45 = 478, well outside ±5s of ownLockUntil=460).
        // applyChange must throw lockedByAnotherRemote(seconds: 45) without overwriting ownLockUntil.
        clock.now = clock.now.addingTimeInterval(30)
        await device.simulateExternalLANLock(holder: "mac-other9999", secondsRemaining: 45)

        await #expect(throws: UnitClientError.lockedByAnotherRemote(seconds: 45)) {
            _ = try await client.applyChange { $0.presetTemp = 22.0 }
        }

        let afterForeign = try await client.getAirconStat()
        #expect(afterForeign.lockedForSeconds == 45)
    }

    @Test("Short external lock <= 15s automatically waits and retries write cleanly")
    func shortLockAutoWaitsAndRetries() async throws {
        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [foreignCloudID],
            localOperators: [operatorID]
        )
        // External lock expires in 1 second.
        await device.simulateExternalLANLock(holder: "mac-short-lock", secondsRemaining: 1)

        let client = UnitClient(
            config: testConfig,
            operatorId: operatorID,
            deviceId: deviceID,
            initiallyPaired: true,
            transport: device,
            minInterval: .zero,
            logger: testLogger
        )

        // Seed fresh cached snapshot via getAirconStat, then applyChange hits result 2 on setAirconStat,
        // sees short lock <= 15s, sleeps lock+1s, and succeeds on retry.
        _ = try await client.getAirconStat()
        let updated = try await client.applyChange { $0.power = true; $0.presetTemp = 23.5 }
        #expect(updated.state.power == true)
        #expect(updated.state.presetTemp == 23.5)
    }

    @Test("4.0s snapshot freshness uses 1-call fast path while 4.5s age triggers 2-call refresh")
    func snapshotFreshness4SecondThreshold() async throws {
        final class ClockBox: @unchecked Sendable {
            var now = Date(timeIntervalSince1970: 1_795_715_400)
        }
        let clock = ClockBox()

        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [foreignCloudID],
            localOperators: [operatorID],
            nowProvider: { clock.now }
        )
        let client = UnitClient(
            config: testConfig,
            operatorId: operatorID,
            deviceId: deviceID,
            initiallyPaired: true,
            transport: device,
            minInterval: .zero,
            nowProvider: { clock.now },
            logger: testLogger
        )

        _ = try await client.getAirconStat()
        let countAfterSeed = await device.receivedCommands.count

        // At +3.5s (< 4.0s): applyChange reuses cached snapshot -> only 1 HTTP call (setAirconStat).
        clock.now = clock.now.addingTimeInterval(3.5)
        _ = try await client.applyChange { $0.presetTemp = 23.0 }
        let commandsAfterFastPath = await device.receivedCommands
        #expect(commandsAfterFastPath.dropFirst(countAfterSeed) == ["setAirconStat"])

        // At +4.5s (>= 4.0s): applyChange refreshes getAirconStat first -> 2 HTTP calls.
        clock.now = clock.now.addingTimeInterval(4.5)
        let beforeSlowPath = commandsAfterFastPath.count
        _ = try await client.applyChange { $0.presetTemp = 22.0 }
        let commandsAfterSlowPath = await device.receivedCommands
        #expect(Array(commandsAfterSlowPath.dropFirst(beforeSlowPath)) == ["getAirconStat", "setAirconStat"])
    }

    @Test("Enforces minimum 1100 ms spacing between serialized requests")
    func enforces1100msRateLimit() async throws {
        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [foreignCloudID]
        )
        let client = UnitClient(
            config: testConfig,
            operatorId: operatorID,
            deviceId: deviceID,
            transport: device,
            minInterval: .milliseconds(1100),
            logger: testLogger
        )

        let start = ContinuousClock.now
        async let first = client.getAirconStat()
        async let second = client.getAirconStat()
        _ = try await (first, second)
        let elapsed = ContinuousClock.now - start
        #expect(elapsed >= .milliseconds(1050))
    }

    @Test("Preserves preheatActive and defrostActive across sensorless 50-byte setAirconStat write echoes and clears on power OFF")
    func preservesPreheatAndDefrostAcrossSensorlessEcho() async throws {
        let device = SimulatedACDevice(
            airconId: "aabbccddeeff",
            cloudRemotes: [foreignCloudID],
            localOperators: [operatorID],
            state: ACState(
                power: true,
                mode: .heat,
                presetTemp: 25.0,
                compressorRunning: true,
                preheatActive: true,
                defrostActive: true,
                indoorTemp: 24.0,
                outdoorTemp: 0.5
            )
        )
        await device.setForceSensorlessEchoByteCount(50)

        let client = UnitClient(
            config: testConfig,
            operatorId: operatorID,
            deviceId: deviceID,
            initiallyPaired: true,
            transport: device,
            minInterval: .zero,
            logger: testLogger
        )

        let initial = try await client.getAirconStat()
        #expect(initial.state.preheatActive == true)
        #expect(initial.state.defrostActive == true)
        #expect(initial.state.compressorRunning == true)

        let bumped = try await client.applyChange { $0.presetTemp = 26.0 }
        #expect(bumped.state.presetTemp == 26.0)
        #expect(bumped.state.compressorRunning == true)
        #expect(bumped.state.preheatActive == true)
        #expect(bumped.state.defrostActive == true)

        let poweredOff = try await client.applyChange { $0.power = false }
        #expect(poweredOff.state.power == false)
        #expect(poweredOff.state.compressorRunning == false)
        #expect(poweredOff.state.preheatActive == false)
        #expect(poweredOff.state.defrostActive == false)
    }
}
