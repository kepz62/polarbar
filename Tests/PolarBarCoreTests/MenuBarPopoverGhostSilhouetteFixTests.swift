// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// MenuBarPopoverGhostSilhouetteFixTests.swift
// MenuBarExtra(.window) Dynamic Height Shrink & Ghost-Silhouette Elimination Tests
//
// Strict TDD RED phase tests verifying:
//   1. `MenuBarPopoverDismissal.alignedPopoverFrame` shrinks a stale `595 pt`
//      popover window down to `510 pt` (`origin.y = 505`) after pairing removes
//      `"Nur Lesen"` banners while keeping `maxY == 1015` pinned cleanly beneath
//      `NSStatusBarWindow`.
//   2. `alignedPopoverFrame` recovers cleanly if AppKit's `NSHostingController`
//      previously shrunk `height` at fixed `origin.y` (dropping `maxY` `90 pt`
//      into mid-air below the menu bar), snapping `maxY` back to `minY - 6`.
//   3. Dynamic louver expand (`510 -> 630`) and collapse (`630 -> 510`) round
//      trips plus short-display height clamping and `_NSMenuBarExtraWindow`
//      classification.
//   4. Live `@MainActor` `NSHostingController` + borderless `NSPanel` test
//      reproducing an `85 pt` banner dismissal and confirming `panel.frame` AND
//      `hostingController.view.frame` shrink in lockstep to `(0, 0, 412, 510)`
//      with zero top frosted-glass ghost silhouette.
// ============================================================================

import AppKit
import CoreGraphics
import Foundation
import PolarBarUI
import SwiftUI
import Testing

private final class MockPopoverBannerState: ObservableObject {
    @Published var showBanner = true
}

private struct MockPopoverHeightView: View {
    @ObservedObject var state: MockPopoverBannerState

    var body: some View {
        VStack(spacing: 0) {
            if state.showBanner {
                Color.orange
                    .frame(width: 412, height: 85)
            }
            Color.clear
                .frame(width: 412, height: 510)
        }
        .frame(width: 412)
        .fixedSize(horizontal: true, vertical: true)
    }
}

@Suite("Menu Bar Popover Dynamic Shrink & Ghost-Silhouette Elimination Tests")
struct MenuBarPopoverGhostSilhouetteFixTests {

    @Test("alignedPopoverFrame shrinks stale 595 pt popover to 510 pt while keeping maxY pinned")
    func alignedPopoverFrameShrinksStaleHeightPreservingTopAnchor() {
        let currentFrame = CGRect(x: 800, y: 420, width: 412, height: 595) // maxY == 1015
        let statusFrame = CGRect(x: 800, y: 1020, width: 96, height: 24)
        let screenFrame = CGRect(x: 0, y: 0, width: 1512, height: 1020)

        let aligned = MenuBarPopoverDismissal.alignedPopoverFrame(
            currentWindowFrame: currentFrame,
            measuredContentHeight: 510,
            popoverWidth: 412,
            statusBarWindowFrame: statusFrame,
            visibleScreenFrame: screenFrame
        )

        #expect(aligned == CGRect(x: 800, y: 505, width: 412, height: 510))
        #expect(aligned.height == 510)
        #expect(aligned.origin.y == 505)
        #expect(aligned.maxY == 1015)
    }

    @Test("alignedPopoverFrame recovers maxY back beneath statusBarWindow when height shrunk at fixed origin.y")
    func alignedPopoverFrameRecoversFromFixedOriginYDrop() {
        // Simulates NSHostingController shrinking height from 600 -> 510 at fixed origin.y == 420,
        // dropping maxY to 930 (90 pt below statusFrame.minY == 1020).
        let droppedFrame = CGRect(x: 800, y: 420, width: 412, height: 510)
        let statusFrame = CGRect(x: 800, y: 1020, width: 96, height: 24)
        let screenFrame = CGRect(x: 0, y: 0, width: 1512, height: 1020)

        let aligned = MenuBarPopoverDismissal.alignedPopoverFrame(
            currentWindowFrame: droppedFrame,
            measuredContentHeight: 510,
            popoverWidth: 412,
            statusBarWindowFrame: statusFrame,
            visibleScreenFrame: screenFrame
        )

        #expect(aligned == CGRect(x: 800, y: 504, width: 412, height: 510))
        #expect(aligned.maxY == 1014) // 1020 - 6
    }

    @Test("alignedPopoverFrame handles louver expand/collapse round-trip, short screens, and MenuBarExtraWindow classification")
    func alignedPopoverFrameLouverRoundTripAndShortScreenClamp() {
        let statusFrame = CGRect(x: 800, y: 1020, width: 96, height: 24)
        let screenFrame = CGRect(x: 0, y: 0, width: 1512, height: 1020)
        let collapsedStart = CGRect(x: 800, y: 505, width: 412, height: 510) // maxY == 1015

        let expanded = MenuBarPopoverDismissal.alignedPopoverFrame(
            currentWindowFrame: collapsedStart,
            measuredContentHeight: 630,
            popoverWidth: 412,
            statusBarWindowFrame: statusFrame,
            visibleScreenFrame: screenFrame
        )
        #expect(expanded.height == 630)
        #expect(expanded.origin.y == 385)
        #expect(expanded.maxY == 1015)

        let reCollapsed = MenuBarPopoverDismissal.alignedPopoverFrame(
            currentWindowFrame: expanded,
            measuredContentHeight: 510,
            popoverWidth: 412,
            statusBarWindowFrame: statusFrame,
            visibleScreenFrame: screenFrame
        )
        #expect(reCollapsed.height == 510)
        #expect(reCollapsed.origin.y == 505)
        #expect(reCollapsed.maxY == 1015)

        // Short display clamping.
        let shortScreen = CGRect(x: 0, y: 0, width: 1280, height: 540)
        let shortStatus = CGRect(x: 800, y: 540, width: 96, height: 24)
        let clamped = MenuBarPopoverDismissal.alignedPopoverFrame(
            currentWindowFrame: CGRect(x: 1100, y: 35, width: 412, height: 500),
            measuredContentHeight: 700,
            popoverWidth: 412,
            statusBarWindowFrame: shortStatus,
            visibleScreenFrame: shortScreen
        )
        #expect(clamped.height == 524) // 540 - 16
        #expect(clamped.minY >= 4)
        #expect(clamped.maxY <= 540)
        #expect(clamped.maxX <= 1276)

        // Even if macOS ever adds `.titled` to `_NSMenuBarExtraWindow`, classify it as popup panel.
        #expect(
            MenuBarPopoverDismissal.isMenuBarPopupPanel(
                isTitled: true,
                className: "_NSMenuBarExtraWindow",
                isTooltipPanel: false,
                isVisible: true
            ) == true
        )
    }

    @MainActor
    @Test("Live NSHostingController + borderless NSPanel shrink leaves zero 85 pt ghost silhouette")
    func liveHostingControllerPanelShrinkEliminatesGhostSilhouette() {
        _ = NSApplication.shared

        let state = MockPopoverBannerState()
        let hostingController = NSHostingController(rootView: MockPopoverHeightView(state: state))

        let panel = NSPanel(
            contentRect: NSRect(x: -10_000, y: 200, width: 412, height: 605),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        panel.isReleasedWhenClosed = false
        panel.contentViewController = hostingController
        panel.setFrame(NSRect(x: -10_000, y: 200, width: 412, height: 605), display: false)
        panel.orderFrontRegardless()

        defer {
            panel.orderOut(nil)
            panel.close()
        }

        #expect(panel.frame.maxY == 805)
        #expect(panel.frame.height == 605)

        // Collapse the 85 pt banner inside SwiftUI.
        state.showBanner = false
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.05))
        hostingController.view.layoutSubtreeIfNeeded()

        #expect(hostingController.view.fittingSize.height == 510)

        MenuBarPopoverDismissal.synchronizePopoverWindow(
            panel,
            measuredContentHeight: hostingController.view.fittingSize.height,
            popoverWidth: 412,
            statusBarWindowFrame: CGRect(x: -10_000, y: 810, width: 96, height: 24),
            visibleScreenFrame: CGRect(x: -11_000, y: 0, width: 2000, height: 900)
        )

        #expect(panel.frame.height == 510)
        #expect(panel.frame.maxY == 805)
        #expect(hostingController.view.frame == CGRect(x: 0, y: 0, width: 412, height: 510))
    }

    @MainActor
    @Test("MenuBarPopoverWindowSynchronizer shrinks stale 595 pt window on reopen when banners disappeared while popover was hidden")
    func synchronizerShrinksStaleFrameOnReopenAfterHiddenHeightReduction() {
        _ = NSApplication.shared

        final class SynchronizedHostModel: ObservableObject {
            @Published var showBanner = true
            @Published var rev = 0
            var height: CGFloat { showBanner ? 595 : 510 }
        }
        struct SynchronizedHostView: View {
            @ObservedObject var model: SynchronizedHostModel
            var body: some View {
                VStack(spacing: 0) {
                    if model.showBanner {
                        Color.orange.frame(width: 412, height: 85)
                    }
                    Color.clear.frame(width: 412, height: 510)
                }
                .frame(width: 412)
                .fixedSize(horizontal: true, vertical: true)
                .overlay(alignment: .topLeading) {
                    MenuBarPopoverWindowSynchronizer(
                        measuredContentHeight: model.height,
                        syncRevision: model.rev
                    ) { _ in }
                    .frame(width: 0, height: 0)
                }
            }
        }

        let model = SynchronizedHostModel()
        let hosting = NSHostingController(rootView: SynchronizedHostView(model: model))
        // Use [.titled, .nonactivatingPanel] (without .fullSizeContentView) to also verify
        // macOS 26 Tahoe titlebar chrome never inflates window.frame.height above contentView!
        let panel = NSPanel(
            contentRect: NSRect(x: 200, y: 200, width: 412, height: 595),
            styleMask: [.titled, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        panel.isReleasedWhenClosed = false
        panel.contentViewController = hosting
        panel.minSize = NSSize(width: 412, height: 595)
        panel.contentMinSize = NSSize(width: 412, height: 595)
        panel.setFrame(NSRect(x: 200, y: 200, width: 412, height: 595), display: false)
        panel.orderFrontRegardless()

        defer {
            panel.orderOut(nil)
            panel.close()
        }

        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.04))
        #expect(panel.frame.height == 595)
        #expect(panel.contentView?.frame.height == 595)

        // Hide popover (user opened Dashboard) and pair units in background (removing 85 pt banners while !isVisible):
        panel.orderOut(nil)
        #expect(panel.isVisible == false)
        model.showBanner = false
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.04))

        // Simulate AppKit _NSMenuBarExtraWindow restoring its cached 595 pt frame on status-item click reopen:
        panel.setFrame(NSRect(x: 200, y: 200, width: 412, height: 595), display: false)
        panel.orderFrontRegardless()
        model.rev &+= 1
        NotificationCenter.default.post(name: NSWindow.didBecomeKeyNotification, object: panel)
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.06))

        #expect(panel.frame.height == 510)
        #expect(panel.contentView?.frame.height == 510)
        #expect(hosting.view.frame.height == 510)
    }
}
