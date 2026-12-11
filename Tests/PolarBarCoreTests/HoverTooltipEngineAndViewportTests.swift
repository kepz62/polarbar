// SPDX-License-Identifier: Apache-2.0
// HoverTooltipEngineAndViewportTests.swift
// AppKit Hover Tooltip Engine & Viewport Metrics Tests:
// Verifies the deterministic AppKit hover-tooltip state machine, coordinate
// geometry clamping/flipping, conditional 1 Hz countdown gating on unit cards,
// and DashboardLayoutMetrics minimum/default viewport heights.

import AppKit
import CoreGraphics
import Foundation
import Testing
@testable import PolarBarCore
@testable import PolarBarUI

@Suite("Hover Tooltip Engine & Viewport Metrics")
struct HoverTooltipEngineAndViewportTests {
    // MARK: - 1. Tooltip State Machine

    @Test("Cold hover uses 320 ms delay, exit+re-enter within 500 ms uses 60 ms warm handoff")
    @MainActor
    func coldAndWarmHandoffTiming() {
        var now = Date(timeIntervalSince1970: 1_000)
        let machine = HoverTooltipStateMachine(nowProvider: { now })
        let firstID = UUID()
        let secondID = UUID()
        let thirdID = UUID()
        let anchor = CGRect(x: 200, y: 300, width: 120, height: 32)

        // First hover is cold (320 ms).
        let coldDelay = machine.mouseEntered(id: firstID, text: "Mode Cooling", screenFrame: anchor)
        #expect(coldDelay == HoverTooltipStateMachine.coldDelayMilliseconds)
        #expect(coldDelay == 320)
        #expect(machine.pendingDelayMilliseconds == 320)
        #expect(machine.visibleEntry == nil)

        // Commit pending tooltip once the timer fires.
        let shown = machine.commitPending(id: firstID)
        #expect(shown?.text == "Mode Cooling")
        #expect(machine.visibleEntry?.id == firstID)

        // Exit and immediately enter another control 200 ms later -> warm handoff (60 ms).
        machine.mouseExited(id: firstID)
        #expect(machine.visibleEntry == nil)
        now = now.addingTimeInterval(0.200)
        let warmDelay = machine.mouseEntered(id: secondID, text: "Mode Heating", screenFrame: anchor)
        #expect(warmDelay == HoverTooltipStateMachine.warmDelayMilliseconds)
        #expect(warmDelay == 60)

        // Exit and wait past the 500 ms warm window -> cold again (320 ms).
        _ = machine.commitPending(id: secondID)
        machine.mouseExited(id: secondID)
        now = now.addingTimeInterval(0.650)
        let expiredWarmDelay = machine.mouseEntered(id: thirdID, text: "Fan Speed", screenFrame: anchor)
        #expect(expiredWarmDelay == 320)
    }

    @Test("Nested parent/child hover stack pushes child and falls back to parent on child exit")
    @MainActor
    func nestedParentChildStackAndFallback() {
        var now = Date(timeIntervalSince1970: 2_000)
        let machine = HoverTooltipStateMachine(nowProvider: { now })
        let parentID = UUID()
        let childID = UUID()
        let parentFrame = CGRect(x: 100, y: 200, width: 280, height: 140)
        let childFrame = CGRect(x: 140, y: 240, width: 80, height: 28)

        _ = machine.mouseEntered(id: parentID, text: "Card Read-Only Explanation", screenFrame: parentFrame)
        _ = machine.commitPending(id: parentID)
        #expect(machine.hoverStack.map(\.id) == [parentID])

        // Moving into child pushes child on top of parent and switches cleanly via warm delay.
        now = now.addingTimeInterval(0.05)
        let childDelay = machine.mouseEntered(id: childID, text: "Disabled Temp Down", screenFrame: childFrame)
        #expect(childDelay == 60)
        #expect(machine.hoverStack.map(\.id) == [parentID, childID])
        _ = machine.commitPending(id: childID)
        #expect(machine.visibleEntry?.id == childID)

        // Exiting child while pointer remains inside parent falls back to parent entry.
        now = now.addingTimeInterval(0.05)
        let fallbackDelay = machine.mouseExited(id: childID)
        #expect(fallbackDelay == 60)
        #expect(machine.hoverStack.map(\.id) == [parentID])
        #expect(machine.pendingEntry?.id == parentID)
        _ = machine.commitPending(id: parentID)
        #expect(machine.visibleEntry?.id == parentID)

        // Exiting parent clears stack completely.
        let afterParentExit = machine.mouseExited(id: parentID)
        #expect(afterParentExit == nil)
        #expect(machine.hoverStack.isEmpty)
        #expect(machine.visibleEntry == nil)
    }

    @Test("In-place hint text updates do not reset pending cold timer and update visible tooltip")
    @MainActor
    func inPlaceHintUpdatePreservesTimerAndRefreshesText() {
        let now = Date(timeIntervalSince1970: 3_000)
        let machine = HoverTooltipStateMachine(nowProvider: { now })
        let id = UUID()
        let frameA = CGRect(x: 100, y: 100, width: 100, height: 24)
        let frameB = CGRect(x: 105, y: 100, width: 100, height: 24)

        _ = machine.mouseEntered(id: id, text: "Initial Hint", screenFrame: frameA)
        #expect(machine.pendingDelayMilliseconds == 320)

        // Updating while pending updates text & frame without resetting timer state.
        let needsLivePanelRefresh = machine.updateHoveredTarget(id: id, text: "Updated Hint", screenFrame: frameB)
        #expect(needsLivePanelRefresh == false)
        #expect(machine.pendingEntry?.text == "Updated Hint")
        #expect(machine.pendingEntry?.screenFrame == frameB)
        #expect(machine.pendingDelayMilliseconds == 320)

        // Updating after visible updates visibleEntry directly and requests panel refresh.
        _ = machine.commitPending(id: id)
        let refreshed = machine.updateHoveredTarget(id: id, text: "Live State Changed", screenFrame: frameB)
        #expect(refreshed == true)
        #expect(machine.visibleEntry?.text == "Live State Changed")
    }

    @Test("Instant dismissal clears visible/pending tooltips on interaction and unmount removes entry")
    @MainActor
    func instantDismissalAndUnmount() {
        let machine = HoverTooltipStateMachine()
        let id = UUID()
        let frame = CGRect(x: 40, y: 40, width: 80, height: 24)

        _ = machine.mouseEntered(id: id, text: "Hint", screenFrame: frame)
        _ = machine.commitPending(id: id)
        #expect(machine.visibleEntry != nil)

        // Click / scroll / resignActive triggers dismissImmediately.
        machine.dismissImmediately()
        #expect(machine.visibleEntry == nil)
        #expect(machine.pendingEntry == nil)
        #expect(machine.pendingDelayMilliseconds == nil)

        // Re-hover then unmount removes from hoverStack completely.
        _ = machine.mouseEntered(id: id, text: "Hint", screenFrame: frame)
        machine.unmount(id: id)
        #expect(machine.hoverStack.isEmpty)
        #expect(machine.pendingEntry == nil)
    }

    @Test("Empty or nil-like blank strings do not register hover entries")
    @MainActor
    func ignoresEmptyHintStrings() {
        let machine = HoverTooltipStateMachine()
        let delay = machine.mouseEntered(
            id: UUID(),
            text: "",
            screenFrame: CGRect(x: 0, y: 0, width: 50, height: 20)
        )
        #expect(delay == nil)
        #expect(machine.hoverStack.isEmpty)
    }

    // MARK: - 2. Screen Geometry Clamping & Flipping

    @Test("computeTooltipFrame clamps X to screen edges and flips above anchor near bottom edge")
    func computeTooltipFrameClampsAndFlips() {
        let screen = CGRect(x: 0, y: 0, width: 1280, height: 800)
        let tooltipSize = CGSize(width: 220, height: 54)

        // Normal center anchor: places below anchor (smaller Y in AppKit screen coords).
        let centerAnchor = CGRect(x: 500, y: 400, width: 80, height: 30)
        let normalFrame = computeTooltipFrame(
            anchorScreenFrame: centerAnchor,
            tooltipSize: tooltipSize,
            visibleScreenFrame: screen,
            gap: 8,
            edgePadding: 10
        )
        #expect(normalFrame.maxY == centerAnchor.minY - 8)
        #expect(normalFrame.minX >= screen.minX + 10)
        #expect(normalFrame.maxX <= screen.maxX - 10)

        // Near left & right edges: clamps X inside edgePadding.
        let leftAnchor = CGRect(x: 2, y: 400, width: 20, height: 24)
        let leftFrame = computeTooltipFrame(
            anchorScreenFrame: leftAnchor,
            tooltipSize: tooltipSize,
            visibleScreenFrame: screen,
            gap: 8,
            edgePadding: 10
        )
        #expect(leftFrame.minX == 10)

        let rightAnchor = CGRect(x: 1250, y: 400, width: 24, height: 24)
        let rightFrame = computeTooltipFrame(
            anchorScreenFrame: rightAnchor,
            tooltipSize: tooltipSize,
            visibleScreenFrame: screen,
            gap: 8,
            edgePadding: 10
        )
        #expect(rightFrame.maxX == screen.maxX - 10)

        // Near bottom edge (minY = 20, placing below would go negative): flips above anchor.
        let bottomAnchor = CGRect(x: 500, y: 20, width: 80, height: 28)
        let flippedFrame = computeTooltipFrame(
            anchorScreenFrame: bottomAnchor,
            tooltipSize: tooltipSize,
            visibleScreenFrame: screen,
            gap: 8,
            edgePadding: 10
        )
        #expect(flippedFrame.minY == bottomAnchor.maxY + 8)
    }

    // MARK: - 3. Countdown Gating & Viewport Metrics

    @Test("UnitCardPresentation.hasActiveCountdown is true only for lock expiry or compressor protection")
    func activeCountdownGating() {
        let baseConfig = ACUnitConfig(
            name: "Studio",
            host: "198.51.100.10",
            port: 51443,
            scheme: "https",
            airconId: "AC-1",
            outdoorGroupID: "main"
        )
        var steadyState = UnitViewState(config: baseConfig)
        steadyState.isReachable = true
        steadyState.snapshot = UnitSnapshot(
            state: ACState(power: true, mode: .cool, presetTemp: 23.0, indoorTemp: 22.0, outdoorTemp: 29.0),
            airconId: "AC-1",
            numOfAccount: 1,
            isPaired: true,
            lockedForSeconds: 0
        )
        steadyState.displayedState = steadyState.snapshot?.state

        let steadyPresentation = UnitCardPresentation(
            unitState: steadyState,
            operatingSubstate: .active,
            modeConflictReasons: [:],
            language: .en
        )
        #expect(steadyPresentation.hasActiveCountdown == false)

        // Compressor protection active -> needs 1 Hz live countdown.
        let protectionPresentation = UnitCardPresentation(
            unitState: steadyState,
            operatingSubstate: .compressorProtection(remainingSeconds: 95),
            modeConflictReasons: [:],
            language: .en
        )
        #expect(protectionPresentation.hasActiveCountdown == true)

        // Active write-lock countdown -> needs 1 Hz live countdown.
        var lockedState = steadyState
        lockedState.snapshot?.lockedForSeconds = 42
        let lockedPresentation = UnitCardPresentation(
            unitState: lockedState,
            operatingSubstate: .active,
            modeConflictReasons: [:],
            language: .en
        )
        #expect(lockedPresentation.hasActiveCountdown == true)
    }

    @Test("DashboardLayoutMetrics enforces symmetrical 16 pt widget-aligned width and scrollable budgets")
    func dashboardViewportMetricsMeetVerticalBudget() {
        #expect(DashboardLayoutMetrics.outerPadding == 16)
        #expect(DashboardLayoutMetrics.interCardSpacing == 16)
        #expect(DashboardLayoutMetrics.minCardWidth == 385)
        #expect(DashboardLayoutMetrics.defaultWindowWidth == 880)

        let oneUnit = DashboardLayoutMetrics.metrics(forUnitCount: 1)
        #expect(oneUnit.minContentWidth == 417)
        #expect(oneUnit.defaultContentWidth == 480)

        let twoUnits = DashboardLayoutMetrics.metrics(forUnitCount: 2)
        #expect(twoUnits.minContentWidth == 818)
        #expect(twoUnits.defaultContentWidth == 880)
    }

    // MARK: - 4. Regression: Tooltip Panel Must Not Self-Dismiss on Occlusion Notification

    @Test("shouldDismissForNotification ignores tooltip NSPanel self-occlusion, unrelated windows, and visible host transitions")
    @MainActor
    func notificationFilterPreventsSelfDismissal() {
        let hostWindow = NSWindow(
            contentRect: CGRect(x: 100, y: 100, width: 300, height: 200),
            styleMask: [.titled],
            backing: .buffered,
            defer: true
        )
        let otherWindow = NSWindow(
            contentRect: CGRect(x: 450, y: 100, width: 300, height: 200),
            styleMask: [.titled],
            backing: .buffered,
            defer: true
        )
        let tooltipPanel = NSPanel(
            contentRect: CGRect(x: 120, y: 80, width: 180, height: 32),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: true
        )

        // 1. Tooltip panel's own didChangeOcclusionStateNotification on orderFrontRegardless -> MUST NOT dismiss!
        #expect(
            HoverTooltipController.shouldDismissForNotification(
                name: NSWindow.didChangeOcclusionStateNotification,
                objectWindow: tooltipPanel,
                tooltipPanel: tooltipPanel,
                hostWindow: hostWindow,
                isObjectWindowVisibleInOcclusionState: true
            ) == false
        )
        #expect(
            HoverTooltipController.shouldDismissForNotification(
                name: NSWindow.didChangeOcclusionStateNotification,
                objectWindow: tooltipPanel,
                tooltipPanel: tooltipPanel,
                hostWindow: hostWindow,
                isObjectWindowVisibleInOcclusionState: false
            ) == false
        )

        // 2. Host window remaining visible during occlusion notification -> MUST NOT dismiss!
        #expect(
            HoverTooltipController.shouldDismissForNotification(
                name: NSWindow.didChangeOcclusionStateNotification,
                objectWindow: hostWindow,
                tooltipPanel: tooltipPanel,
                hostWindow: hostWindow,
                isObjectWindowVisibleInOcclusionState: true
            ) == false
        )

        // 3. Host window becoming genuinely hidden/occluded -> MUST dismiss!
        #expect(
            HoverTooltipController.shouldDismissForNotification(
                name: NSWindow.didChangeOcclusionStateNotification,
                objectWindow: hostWindow,
                tooltipPanel: tooltipPanel,
                hostWindow: hostWindow,
                isObjectWindowVisibleInOcclusionState: false
            ) == true
        )

        // 4. Unrelated window resigning key or closing -> MUST NOT dismiss!
        #expect(
            HoverTooltipController.shouldDismissForNotification(
                name: NSWindow.didResignKeyNotification,
                objectWindow: otherWindow,
                tooltipPanel: tooltipPanel,
                hostWindow: hostWindow
            ) == false
        )

        // 5. Host window resigning key or closing, or app resigning active -> MUST dismiss!
        #expect(
            HoverTooltipController.shouldDismissForNotification(
                name: NSWindow.didResignKeyNotification,
                objectWindow: hostWindow,
                tooltipPanel: tooltipPanel,
                hostWindow: hostWindow
            ) == true
        )
        #expect(
            HoverTooltipController.shouldDismissForNotification(
                name: NSWindow.willCloseNotification,
                objectWindow: hostWindow,
                tooltipPanel: tooltipPanel,
                hostWindow: hostWindow
            ) == true
        )
        #expect(
            HoverTooltipController.shouldDismissForNotification(
                name: NSApplication.didResignActiveNotification,
                objectWindow: nil,
                tooltipPanel: tooltipPanel,
                hostWindow: hostWindow
            ) == true
        )
    }

    @Test("Live HoverTooltipController keeps tooltip panel visible across AppKit occlusion runloop ticks")
    @MainActor
    func liveTooltipControllerStaysVisibleAfterOrderFront() async throws {
        _ = NSApplication.shared
        let fixedPointer = CGPoint(x: 240, y: 240)
        let controller = HoverTooltipController(mouseLocationProvider: { fixedPointer })
        defer { controller.teardown() }

        let hostRect = CGRect(x: 140, y: 140, width: 200, height: 200)
        let hostWindow = NSWindow(
            contentRect: hostRect,
            styleMask: [.titled],
            backing: .buffered,
            defer: false
        )
        hostWindow.orderFrontRegardless()
        defer { hostWindow.orderOut(nil) }

        // Allow initial hostWindow presentation notifications to settle before hovering.
        try await Task.sleep(for: .milliseconds(80))

        let anchorFrame = CGRect(x: 210, y: 225, width: 60, height: 30)
        let entryID = UUID()
        controller.mouseEntered(
            id: entryID,
            text: "Persistent tooltip regression check",
            screenFrame: anchorFrame,
            hostWindow: hostWindow
        )

        // Wait well past the 320 ms cold delay + WindowServer NSPanel occlusion notification delivery.
        try await Task.sleep(for: .milliseconds(500))
        #expect(controller.isPanelVisible == true)

        controller.mouseExited(id: entryID)
        #expect(controller.isPanelVisible == false)
    }
}
