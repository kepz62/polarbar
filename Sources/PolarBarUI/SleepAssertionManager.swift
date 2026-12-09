// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// SleepAssertionManager.swift — App Nap & System Sleep Activity Assertions
//
// Manages macOS `ProcessInfo.processInfo` activity assertions exclusively when
// `AppModel` runs with `enableLocalServices == true`:
//   - Holds `.userInitiatedAllowingIdleSystemSleep` while active so macOS does
//     not throttle background polling or local socket responsiveness (App Nap).
//   - Balances a separate `.userInitiated` + `.idleSystemSleepDisabled`
//     `NSObjectProtocol` token strictly while `homeKitEnabled && preventSleep`.
// ============================================================================

import Foundation

/// Coordinates App Nap prevention and optional idle-sleep prevention for the HomeKit Bridge.
@MainActor
public final class SleepAssertionManager {
    private let enabled: Bool
    private var appNapToken: NSObjectProtocol?
    private var idleSleepToken: NSObjectProtocol?

    public var isAppNapAssertionActive: Bool { appNapToken != nil }
    public var isIdleSleepAssertionActive: Bool { idleSleepToken != nil }

    public init(enabled: Bool) {
        self.enabled = enabled
    }

    /// Acquires the App Nap prevention assertion only after `app.lock` has been acquired (``).
    public func activateAppNapPrevention() {
        guard enabled, appNapToken == nil else { return }
        appNapToken = ProcessInfo.processInfo.beginActivity(
            options: [.userInitiatedAllowingIdleSystemSleep],
            reason: "PolarBar polling and local control service"
        )
    }

    /// Updates the idle-sleep assertion strictly based on `homeKitEnabled && preventSleep && hasInstanceLock && isHomeKitBound`.
    public func updateHomeKitSleepAssertion(
        homeKitEnabled: Bool,
        preventSleep: Bool,
        hasInstanceLock: Bool,
        isHomeKitBound: Bool
    ) {
        guard enabled else { return }
        let shouldHoldSleepLock = homeKitEnabled && preventSleep && hasInstanceLock && isHomeKitBound

        if shouldHoldSleepLock {
            if idleSleepToken == nil {
                idleSleepToken = ProcessInfo.processInfo.beginActivity(
                    options: [.userInitiated, .idleSystemSleepDisabled],
                    reason: "HomeKit HAP-IP Bridge active"
                )
            }
        } else if let token = idleSleepToken {
            ProcessInfo.processInfo.endActivity(token)
            idleSleepToken = nil
        }
    }

    /// Releases all active system assertions cleanly on shutdown.
    public func shutdown() {
        if let token = idleSleepToken {
            ProcessInfo.processInfo.endActivity(token)
            idleSleepToken = nil
        }
        if let token = appNapToken {
            ProcessInfo.processInfo.endActivity(token)
            appNapToken = nil
        }
    }
}
