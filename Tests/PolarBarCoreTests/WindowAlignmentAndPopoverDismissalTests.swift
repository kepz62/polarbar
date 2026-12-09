// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// WindowAlignmentAndPopoverDismissalTests.swift
// Widget-Aligned Dashboard Window Sizing & MenuBarExtra(.window) Auto-Dismissal Tests
//
// Strict TDD RED phase tests covering:
//   1. Non-scrolling 1-2 unit layout vs scrollable 0/3+ & small-screen fallback
//   2. Per-unit-count DashboardLayoutMetrics content width & height budgets
//   3. Live NSWindow alignedWindowPlacement math:
//      - Overriding stale cached 880x675 frames to eliminate bottom dead space
//      - Subtracting .fullSizeContentView toolbar chrome (chromeH) cleanly
//      - Tracking "Lamellen & Luftstrom" collapse with top-left maxY anchor
//      - Snapping 1-unit windows to 480 pt and clamping small displays
//   4. MenuBarPopoverDismissal.isMenuBarPopupPanel filtering:
//      - Protecting "NSStatusBarWindow", titled desktop windows, hidden
//        windows, and HoverTooltipController panels while targeting the
//        transient MenuBarExtra(.window) popup panel
//   5. @MainActor AppKit dismissPopover ordering out an untitled NSPanel
//      while keeping a titled NSWindow visible.
// ============================================================================

import AppKit
import CoreGraphics
import Foundation
import PolarBarUI
import Testing

@Suite("Dashboard Widget Alignment & Menu Bar Popover Dismissal Tests")
struct WindowAlignmentAndPopoverDismissalTests {

    @Test("usesScrollContainer disables scrolling for 1-2 units when fitting on screen")
    func usesScrollContainerRules() {
        #expect(
            DashboardLayoutMetrics.usesScrollContainer(
                forUnitCount: 1,
                measuredContentHeight: 548,
                maxVisibleContentHeight: 800
            ) == false
        )
        #expect(
            DashboardLayoutMetrics.usesScrollContainer(
                forUnitCount: 2,
                measuredContentHeight: 548,
                maxVisibleContentHeight: 800
            ) == false
        )
        // Unmeasured (0) for 1-2 units starts without a ScrollView.
        #expect(DashboardLayoutMetrics.usesScrollContainer(forUnitCount: 1) == false)

        // Onboarding/error (0) and 3+ units always use a scroll container.
        #expect(
            DashboardLayoutMetrics.usesScrollContainer(
                forUnitCount: 0,
                measuredContentHeight: 400,
                maxVisibleContentHeight: 800
            ) == true
        )
        #expect(
            DashboardLayoutMetrics.usesScrollContainer(
                forUnitCount: 3,
                measuredContentHeight: 548,
                maxVisibleContentHeight: 800
            ) == true
        )

        // Tiny-display overflow re-enables scrolling even for 2 units.
        #expect(
            DashboardLayoutMetrics.usesScrollContainer(
                forUnitCount: 2,
                measuredContentHeight: 920,
                maxVisibleContentHeight: 700
            ) == true
        )
    }

    @Test("DashboardLayoutMetrics returns exact symmetrical 16 pt budgets per unit count")
    func perUnitCountContentBudgets() {
        #expect(DashboardLayoutMetrics.outerPadding == 16)
        #expect(DashboardLayoutMetrics.interCardSpacing == 16)
        #expect(DashboardLayoutMetrics.minCardWidth == 385)

        let zero = DashboardLayoutMetrics.metrics(forUnitCount: 0)
        #expect(zero.minContentWidth == 600)
        #expect(zero.defaultContentWidth == 680)
        #expect(zero.maxContentWidth == 960)
        #expect(zero.minScrollableHeight == 360)
        #expect(zero.defaultScrollableHeight == 460)

        let one = DashboardLayoutMetrics.metrics(forUnitCount: 1)
        #expect(one.minContentWidth == 417)
        #expect(one.defaultContentWidth == 480)
        #expect(one.maxContentWidth == 620)

        let two = DashboardLayoutMetrics.metrics(forUnitCount: 2)
        #expect(two.minContentWidth == 818)
        #expect(two.defaultContentWidth == 880)
        #expect(two.maxContentWidth == 1600)

        let three = DashboardLayoutMetrics.metrics(forUnitCount: 3)
        #expect(three.minContentWidth == 818)
        #expect(three.defaultContentWidth == 880)
        #expect(three.maxContentWidth == 1600)
        #expect(three.minScrollableHeight == 520)
        #expect(three.defaultScrollableHeight == 680)
    }

    @Test("alignedWindowPlacement eliminates bottom void for 2 units and preserves top-left anchor on louver collapse")
    func alignedWindowPlacementTwoUnitsEliminatesBottomVoidAndPreservesTopAnchor() {
        let visibleScreen = CGRect(x: 0, y: 0, width: 1440, height: 900)
        let staleCachedFrame = CGRect(x: 100, y: 145, width: 880, height: 675) // maxY == 820
        let chrome = CGSize(width: 0, height: 66)

        let expanded = DashboardLayoutMetrics.alignedWindowPlacement(
            currentFrame: staleCachedFrame,
            measuredContentHeight: 548,
            chromeSize: chrome,
            unitCount: 2,
            forceDefaultWidth: false,
            visibleScreenFrame: visibleScreen
        )

        #expect(expanded.frame.height == 614) // 548 + 66
        #expect(expanded.minSize.height == 614)
        #expect(expanded.maxSize.height == 614)
        #expect(expanded.minSize.width == 818)
        #expect(expanded.maxSize.width == 1600)
        #expect(expanded.frame.width == 880)
        #expect(expanded.frame.maxY == 820)

        // Collapsing "Lamellen & Luftstrom" shrinks height while pinning the titlebar at maxY == 820.
        let collapsed = DashboardLayoutMetrics.alignedWindowPlacement(
            currentFrame: expanded.frame,
            measuredContentHeight: 422,
            chromeSize: chrome,
            unitCount: 2,
            forceDefaultWidth: false,
            visibleScreenFrame: visibleScreen
        )

        #expect(collapsed.frame.height == 488) // 422 + 66
        #expect(collapsed.minSize.height == 488)
        #expect(collapsed.maxSize.height == 488)
        #expect(collapsed.frame.maxY == 820)
    }

    @Test("alignedWindowPlacement snaps 1-unit width to 480, respects 0/3+ budgets, and clamps small screens")
    func alignedWindowPlacementOneUnitSnapsWidthAndClampsSmallScreens() {
        let visibleScreen = CGRect(x: 0, y: 0, width: 1440, height: 900)
        let staleCachedFrame = CGRect(x: 100, y: 145, width: 880, height: 675) // maxY == 820
        let chrome = CGSize(width: 0, height: 66)

        let oneUnit = DashboardLayoutMetrics.alignedWindowPlacement(
            currentFrame: staleCachedFrame,
            measuredContentHeight: 520,
            chromeSize: chrome,
            unitCount: 1,
            forceDefaultWidth: true,
            visibleScreenFrame: visibleScreen
        )

        #expect(oneUnit.frame.width == 480)
        #expect(oneUnit.minSize.width == 417)
        #expect(oneUnit.maxSize.width == 620)
        #expect(oneUnit.frame.height == 586) // 520 + 66
        #expect(oneUnit.frame.maxY == 820)

        // Oversized content on a compact display clamps cleanly inside visibleScreenFrame.
        let compactScreen = CGRect(x: 0, y: 0, width: 1280, height: 760)
        let clamped = DashboardLayoutMetrics.alignedWindowPlacement(
            currentFrame: CGRect(x: 20, y: 10, width: 880, height: 700),
            measuredContentHeight: 1400,
            chromeSize: chrome,
            unitCount: 2,
            forceDefaultWidth: false,
            visibleScreenFrame: compactScreen
        )

        #expect(clamped.frame.height <= 760)
        #expect(clamped.frame.width <= 1280)
        #expect(clamped.frame.minY >= compactScreen.minY)
        #expect(clamped.frame.maxY <= compactScreen.maxY)
        #expect(clamped.frame.minX >= compactScreen.minX)
        #expect(clamped.frame.maxX <= compactScreen.maxX)

        // 0 units and 3+ units respect scrollable heights and default widths on bucket switch.
        let zeroUnits = DashboardLayoutMetrics.alignedWindowPlacement(
            currentFrame: staleCachedFrame,
            measuredContentHeight: nil,
            chromeSize: chrome,
            unitCount: 0,
            forceDefaultWidth: true,
            visibleScreenFrame: visibleScreen
        )
        #expect(zeroUnits.frame.width == 680)
        #expect(zeroUnits.frame.height == 526) // 460 + 66
        #expect(zeroUnits.minSize.height == 426) // 360 + 66

        let threeUnits = DashboardLayoutMetrics.alignedWindowPlacement(
            currentFrame: staleCachedFrame,
            measuredContentHeight: nil,
            chromeSize: chrome,
            unitCount: 3,
            forceDefaultWidth: true,
            visibleScreenFrame: visibleScreen
        )
        #expect(threeUnits.frame.width == 880)
        #expect(threeUnits.frame.height == 746) // 680 + 66
        #expect(threeUnits.minSize.height == 586) // 520 + 66
    }

    @Test("MenuBarPopoverDismissal protects NSStatusBarWindow, titled windows, tooltips, and hidden windows")
    func menuBarPopupPanelFilterProtectsStatusBarAndTitledWindows() {
        #expect(
            MenuBarPopoverDismissal.isMenuBarPopupPanel(
                isTitled: false,
                className: "_NSMenuBarExtraWindow",
                isTooltipPanel: false,
                isVisible: true
            ) == true
        )
        #expect(
            MenuBarPopoverDismissal.isMenuBarPopupPanel(
                isTitled: false,
                className: "NSStatusBarWindow",
                isTooltipPanel: false,
                isVisible: true
            ) == false
        )
        #expect(
            MenuBarPopoverDismissal.isMenuBarPopupPanel(
                isTitled: true,
                className: "NSWindow",
                isTooltipPanel: false,
                isVisible: true
            ) == false
        )
        #expect(
            MenuBarPopoverDismissal.isMenuBarPopupPanel(
                isTitled: false,
                className: "_NSMenuBarExtraWindow",
                isTooltipPanel: false,
                isVisible: false
            ) == false
        )
        #expect(
            MenuBarPopoverDismissal.isMenuBarPopupPanel(
                isTitled: false,
                className: "NSPanel",
                isTooltipPanel: true,
                isVisible: true
            ) == false
        )
    }

    @MainActor
    @Test("dismissPopover orders out untitled menu bar NSPanel while leaving titled desktop NSWindow visible")
    func menuBarPopoverDismissalOrdersOutPanelOnly() {
        _ = NSApplication.shared

        let panel = NSPanel(
            contentRect: NSRect(x: -10_000, y: -10_000, width: 200, height: 150),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        panel.isReleasedWhenClosed = false
        panel.orderFrontRegardless()

        let titledWindow = NSWindow(
            contentRect: NSRect(x: -10_000, y: -10_000, width: 300, height: 200),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        titledWindow.isReleasedWhenClosed = false
        titledWindow.title = "Dashboard"
        titledWindow.orderFrontRegardless()

        defer {
            panel.orderOut(nil)
            panel.close()
            titledWindow.orderOut(nil)
            titledWindow.close()
        }

        #expect(panel.isVisible == true)
        #expect(titledWindow.isVisible == true)

        MenuBarPopoverDismissal.dismissPopover(capturedWindow: panel, app: nil)

        #expect(panel.isVisible == false)
        #expect(titledWindow.isVisible == true)
    }
}
