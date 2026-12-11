// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HoverTooltipEngine.swift
// Custom AppKit Hover-Tooltip Engine & Viewport Metrics (Iteration 2.1.1)
//
// Why this engine replaces native `.help(...)` inside windows:
//   1. Native SwiftUI `.help(...)` drops tooltips on `.disabled(...)` buttons,
//      read-only labels, and dense SwiftUI grids, and applies a sluggish ~1.2 s
//      macOS delay with no instant cross-control handoff.
//   2. `HoverHintTrackingOverlay` mounts an ultra-lightweight pass-through
//      NSView (`hitTest -> nil`) with `.mouseEnteredAndExited | .activeAlways
//      | .inVisibleRect` tracking areas so SwiftUI clicks, toggles, cursors,
//      and accessibility pass straight through untouched.
//   3. `HoverTooltipStateMachine` guarantees deterministic 320 ms cold delay,
//      60 ms warm handoff within 500 ms, nested parent/child hover stack
//      fallback, live in-place hint updates without resetting timers, and
//      instant dismissal on click, scroll, key press, deactivation, or unmount.
//   4. `HoverTooltipController` renders the tooltip in a borderless,
//      non-activating floating `NSPanel` backed by `NSVisualEffectView` so
//      tooltips never steal key focus or appear clipped by parent cards.
// ============================================================================

import AppKit
import CoreGraphics
import Foundation
import SwiftUI

// MARK: - Dashboard Viewport & Widget-Aligned Layout Budget (Iteration 2.3.1)

/// Pure, unit-tested viewport sizing budgets and `NSWindow` frame calculation
/// aligning the Dashboard window symmetrically (`16 pt` on all 4 sides + `16 pt`
/// inter-card gap) to the rendered unit cards across `0`, `1`, `2`, and `3+` units.
///
/// Why we calculate exact window frames via `NSWindow.contentLayoutRect` chrome:
///   SwiftUI `.toolbar` activates `.fullSizeContentView` on macOS, extending the
///   SwiftUI root view underneath the unified titlebar/toolbar (`~52–66 pt`).
///   Computing `chromeH = window.frame.height - window.contentLayoutRect.height`
///   ensures card measurements are never clipped by toolbar height and prevents
///   macOS `UserDefaults` frame caching from locking stale bottom dead space.
public enum DashboardLayoutMetrics {
    /// Per-unit-count content width and scrollable height budget in points.
    public struct ContentBudget: Equatable, Sendable {
        public let minContentWidth: CGFloat
        public let defaultContentWidth: CGFloat
        public let maxContentWidth: CGFloat
        public let minScrollableHeight: CGFloat
        public let defaultScrollableHeight: CGFloat

        public init(
            minContentWidth: CGFloat,
            defaultContentWidth: CGFloat,
            maxContentWidth: CGFloat,
            minScrollableHeight: CGFloat,
            defaultScrollableHeight: CGFloat
        ) {
            self.minContentWidth = minContentWidth
            self.defaultContentWidth = defaultContentWidth
            self.maxContentWidth = maxContentWidth
            self.minScrollableHeight = minScrollableHeight
            self.defaultScrollableHeight = defaultScrollableHeight
        }
    }

    public static let outerPadding: CGFloat = 16
    public static let interCardSpacing: CGFloat = 16
    public static let minCardWidth: CGFloat = 385
    /// Initial SwiftUI `.defaultSize` hint before `DashboardWindowSizer` attaches.
    public static let defaultWindowWidth: CGFloat = 880
    /// Initial SwiftUI `.defaultSize` hint before `DashboardWindowSizer` attaches.
    public static let defaultWindowHeight: CGFloat = 560

    /// Returns the content width and scrollable height budget for `count` configured units
    /// (`0` represents onboarding or malformed-config empty state).
    public static func metrics(forUnitCount count: Int) -> ContentBudget {
        switch count {
        case ...0:
            return ContentBudget(
                minContentWidth: 600,
                defaultContentWidth: 680,
                maxContentWidth: 960,
                minScrollableHeight: 360,
                defaultScrollableHeight: 460
            )
        case 1:
            return ContentBudget(
                minContentWidth: 417, // 385 + 16 + 16
                defaultContentWidth: 480, // 448 + 16 + 16
                maxContentWidth: 620,
                minScrollableHeight: 420,
                defaultScrollableHeight: 540
            )
        case 2:
            return ContentBudget(
                minContentWidth: 818, // 16 + 385 + 16 + 385 + 16
                defaultContentWidth: 880, // 16 + 416 + 16 + 416 + 16
                maxContentWidth: 1600,
                minScrollableHeight: 420,
                defaultScrollableHeight: 560
            )
        default:
            return ContentBudget(
                minContentWidth: 818,
                defaultContentWidth: 880,
                maxContentWidth: 1600,
                minScrollableHeight: 520,
                defaultScrollableHeight: 680
            )
        }
    }

    /// Determines whether `DashboardWindowView` wraps unit cards in a `ScrollView`.
    ///
    /// Why `1–2` units skip `ScrollView` on normal displays:
    ///   An outer `ScrollView` prevents SwiftUI from reporting tight vertical height
    ///   via `fixedSize(horizontal: false, vertical: true)` and invites ~125 pt dead
    ///   vertical padding below the widgets. Scrolling only activates for `0` units
    ///   (long discovery lists), `3+` units, or small-display overflow.
    public static func usesScrollContainer(
        forUnitCount count: Int,
        measuredContentHeight: CGFloat = 0,
        maxVisibleContentHeight: CGFloat = .greatestFiniteMagnitude
    ) -> Bool {
        if count <= 0 || count >= 3 {
            return true
        }
        return measuredContentHeight > 0 && measuredContentHeight > maxVisibleContentHeight
    }

    /// Calculates the aligned `NSWindow` frame and min/max window size constraints
    /// while preserving the window's top-left screen anchor (`currentFrame.maxY`)
    /// whenever card height changes (e.g. `"Lamellen & Luftstrom"` expand/collapse).
    public static func alignedWindowPlacement(
        currentFrame: CGRect,
        measuredContentHeight: CGFloat?,
        chromeSize: CGSize,
        unitCount: Int,
        forceDefaultWidth: Bool,
        visibleScreenFrame: CGRect
    ) -> (frame: CGRect, minSize: CGSize, maxSize: CGSize) {
        let budget = metrics(forUnitCount: unitCount)
        let chromeW = max(0, chromeSize.width)
        let chromeH = max(0, chromeSize.height)

        let minFrameW = budget.minContentWidth + chromeW
        let maxFrameW = budget.maxContentWidth + chromeW
        let defaultFrameW = min(max(budget.defaultContentWidth + chromeW, minFrameW), maxFrameW)

        let desiredFrameW: CGFloat
        if forceDefaultWidth || currentFrame.width < minFrameW || currentFrame.width > maxFrameW {
            desiredFrameW = defaultFrameW
        } else {
            desiredFrameW = currentFrame.width
        }
        let clampedW = min(max(desiredFrameW, min(minFrameW, visibleScreenFrame.width)), visibleScreenFrame.width)

        let maxContentH = max(320, visibleScreenFrame.height - chromeH - 24)
        let targetFrameH: CGFloat
        let minSize: CGSize
        let maxSize: CGSize

        if (unitCount == 1 || unitCount == 2), let h = measuredContentHeight, h > 0 {
            let fittedContentH = min(ceil(h), maxContentH)
            let clampedH = min(fittedContentH + chromeH, visibleScreenFrame.height)
            targetFrameH = clampedH
            // Lock min/max vertical window height to measured content + chrome so the
            // bottom window edge hugs the unit widgets at 16 pt with zero dead space.
            minSize = CGSize(width: min(minFrameW, visibleScreenFrame.width), height: clampedH)
            maxSize = CGSize(width: maxFrameW, height: clampedH)
        } else {
            let minH = min(budget.minScrollableHeight + chromeH, visibleScreenFrame.height)
            let maxH = max(minH, visibleScreenFrame.height)
            let defaultH = min(max(budget.defaultScrollableHeight + chromeH, minH), maxH)
            let chosenH: CGFloat
            if forceDefaultWidth || currentFrame.height < minH || currentFrame.height > maxH {
                chosenH = defaultH
            } else {
                chosenH = currentFrame.height
            }
            targetFrameH = min(max(chosenH, minH), maxH)
            minSize = CGSize(width: min(minFrameW, visibleScreenFrame.width), height: minH)
            maxSize = CGSize(width: maxFrameW, height: maxH)
        }

        // Pin the top-left titlebar edge (maxY) so expanding/collapsing disclosures
        // grows downward instead of shifting the titlebar off-target.
        let rawOriginY = currentFrame.maxY - targetFrameH
        let minAllowedY = visibleScreenFrame.minY
        let maxAllowedY = max(minAllowedY, visibleScreenFrame.maxY - targetFrameH)
        let clampedY = min(max(rawOriginY, minAllowedY), maxAllowedY)

        let minAllowedX = visibleScreenFrame.minX
        let maxAllowedX = max(minAllowedX, visibleScreenFrame.maxX - clampedW)
        let clampedX = min(max(currentFrame.origin.x, minAllowedX), maxAllowedX)

        let finalFrame = CGRect(x: clampedX, y: clampedY, width: clampedW, height: targetFrameH)
        return (frame: finalFrame, minSize: minSize, maxSize: maxSize)
    }
}

// MARK: - Pure Tooltip State Machine & Geometry

/// Represents one tracked hover target currently enclosing the pointer.
public struct HoverTooltipEntry: Equatable, Sendable {
    public let id: UUID
    public var text: String
    public var screenFrame: CGRect

    public init(id: UUID, text: String, screenFrame: CGRect) {
        self.id = id
        self.text = text
        self.screenFrame = screenFrame
    }
}

/// Computes the screen-space frame for a floating tooltip panel in AppKit's
/// bottom-up coordinate system, clamping horizontally inside `visibleScreenFrame`
/// and flipping above the anchor if placing below would clip off-screen.
public func computeTooltipFrame(
    anchorScreenFrame: CGRect,
    tooltipSize: CGSize,
    visibleScreenFrame: CGRect,
    gap: CGFloat = 8,
    edgePadding: CGFloat = 10
) -> CGRect {
    let minAllowedX = visibleScreenFrame.minX + edgePadding
    let maxAllowedX = max(minAllowedX, visibleScreenFrame.maxX - edgePadding - tooltipSize.width)
    let centeredX = anchorScreenFrame.midX - (tooltipSize.width / 2.0)
    let clampedX = min(max(centeredX, minAllowedX), maxAllowedX)

    // Prefer below the hovered control (lower Y in AppKit screen coordinates).
    let belowY = anchorScreenFrame.minY - gap - tooltipSize.height
    let minAllowedY = visibleScreenFrame.minY + edgePadding
    let maxAllowedY = max(minAllowedY, visibleScreenFrame.maxY - edgePadding - tooltipSize.height)

    let chosenY: CGFloat
    if belowY >= minAllowedY {
        chosenY = belowY
    } else {
        // Not enough room below anchor — flip cleanly above the control.
        let aboveY = anchorScreenFrame.maxY + gap
        chosenY = min(aboveY, maxAllowedY)
    }

    return CGRect(x: clampedX, y: chosenY, width: tooltipSize.width, height: tooltipSize.height)
}

/// Deterministic hover-stack and delay state machine shared by unit tests and
/// `HoverTooltipController`.
@MainActor
public final class HoverTooltipStateMachine {
    /// Cold-start hover delay before first tooltip appears (320 ms).
    public static let coldDelayMilliseconds: Int = 320
    /// Snappy warm-handoff delay when gliding between nearby controls (60 ms).
    public static let warmDelayMilliseconds: Int = 60
    /// Time window after dismissal during which the next hover uses warm handoff.
    public static let warmHandoffWindowSeconds: TimeInterval = 0.5

    /// Active enclosing hover targets ordered from outermost parent to innermost child.
    public private(set) var hoverStack: [HoverTooltipEntry] = []
    /// Entry currently displayed in the floating panel, if any.
    public private(set) var visibleEntry: HoverTooltipEntry?
    /// Next entry waiting for its cold/warm delay timer to fire.
    public private(set) var pendingEntry: HoverTooltipEntry?
    /// Delay (in ms) assigned when `pendingEntry` was scheduled.
    public private(set) var pendingDelayMilliseconds: Int?
    /// Monotonic token incremented on every hover schedule/cancel to fence stale timers.
    public private(set) var pendingToken: UInt64 = 0
    /// Timestamp of the last tooltip hide used to evaluate the 500 ms warm window.
    public private(set) var lastDismissalDate: Date?

    private var scheduleCounter: UInt64 = 0
    private let nowProvider: () -> Date

    public init(nowProvider: @escaping () -> Date = Date.init) {
        self.nowProvider = nowProvider
    }

    /// Registers pointer entry into `id`, pushing onto `hoverStack` and returning
    /// the delay in milliseconds (`320` cold / `60` warm), or `nil` for empty text.
    @discardableResult
    public func mouseEntered(id: UUID, text: String, screenFrame: CGRect) -> Int? {
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return nil
        }

        let entry = HoverTooltipEntry(id: id, text: text, screenFrame: screenFrame)
        hoverStack.removeAll { $0.id == id }
        hoverStack.append(entry)

        let delay = currentDelayMilliseconds()
        scheduleCounter &+= 1
        pendingToken = scheduleCounter
        pendingEntry = entry
        pendingDelayMilliseconds = delay
        return delay
    }

    /// Updates hint text and/or screen frame in place when SwiftUI re-renders a
    /// hovered control without moving the cursor or resetting pending timers.
    ///
    /// Returns `true` if `id` is currently visible so the panel should refresh immediately.
    @discardableResult
    public func updateHoveredTarget(id: UUID, text: String, screenFrame: CGRect) -> Bool {
        if let index = hoverStack.firstIndex(where: { $0.id == id }) {
            hoverStack[index].text = text
            hoverStack[index].screenFrame = screenFrame
        }
        if pendingEntry?.id == id {
            pendingEntry?.text = text
            pendingEntry?.screenFrame = screenFrame
        }
        if visibleEntry?.id == id {
            visibleEntry?.text = text
            visibleEntry?.screenFrame = screenFrame
            return true
        }
        return false
    }

    /// Unregisters `id` on pointer exit. If a parent container remains under the
    /// cursor in `hoverStack`, schedules a fallback delay so moving out of an
    /// inner badge seamlessly restores the surrounding card's explanation.
    @discardableResult
    public func mouseExited(id: UUID) -> Int? {
        hoverStack.removeAll { $0.id == id }

        if pendingEntry?.id == id {
            scheduleCounter &+= 1
            pendingEntry = nil
            pendingDelayMilliseconds = nil
        }

        let exitedVisible = (visibleEntry?.id == id)
        if exitedVisible {
            visibleEntry = nil
            lastDismissalDate = nowProvider()
        }

        if let fallbackParent = hoverStack.last, (exitedVisible || visibleEntry == nil), pendingEntry == nil {
            let delay = currentDelayMilliseconds()
            scheduleCounter &+= 1
            pendingToken = scheduleCounter
            pendingEntry = fallbackParent
            pendingDelayMilliseconds = delay
            return delay
        }

        return nil
    }

    /// Promotes `pendingEntry` to `visibleEntry` once its timer elapses, rejecting stale tokens.
    public func commitPending(id: UUID, token: UInt64? = nil) -> HoverTooltipEntry? {
        if let token, token != pendingToken {
            return nil
        }
        guard let pending = pendingEntry, pending.id == id else {
            return nil
        }
        visibleEntry = pending
        pendingEntry = nil
        pendingDelayMilliseconds = nil
        return pending
    }

    /// Immediately clears any visible or pending tooltip (e.g. click, scroll, focus loss).
    public func dismissImmediately(clearHoverStack: Bool = false) {
        scheduleCounter &+= 1
        visibleEntry = nil
        pendingEntry = nil
        pendingDelayMilliseconds = nil
        lastDismissalDate = nil
        if clearHoverStack {
            hoverStack.removeAll()
        }
    }

    /// Removes hover entries whose bounds no longer contain `cursorPoint`, dismissing any stale visible tooltip.
    public func pruneIfCursorOutside(_ cursorPoint: CGPoint, tolerance: CGFloat = 2) {
        hoverStack.removeAll { !$0.screenFrame.insetBy(dx: -tolerance, dy: -tolerance).contains(cursorPoint) }
        if let visible = visibleEntry,
           !visible.screenFrame.insetBy(dx: -tolerance, dy: -tolerance).contains(cursorPoint) {
            visibleEntry = nil
            lastDismissalDate = nil
        }
        if let pending = pendingEntry,
           !pending.screenFrame.insetBy(dx: -tolerance, dy: -tolerance).contains(cursorPoint) {
            scheduleCounter &+= 1
            pendingEntry = nil
            pendingDelayMilliseconds = nil
        }
    }

    /// Removes `id` cleanly when its SwiftUI tracking view leaves the hierarchy.
    public func unmount(id: UUID) {
        _ = mouseExited(id: id)
    }

    private func currentDelayMilliseconds() -> Int {
        if visibleEntry != nil {
            return Self.warmDelayMilliseconds
        }
        if let lastDismissalDate,
           nowProvider().timeIntervalSince(lastDismissalDate) <= Self.warmHandoffWindowSeconds {
            return Self.warmDelayMilliseconds
        }
        return Self.coldDelayMilliseconds
    }
}

// MARK: - AppKit Non-Activating Floating Panel Controller

/// AppKit singleton managing the shared floating tooltip `NSPanel`, local
/// mouse/scroll/keyboard dismissal monitors, and timer scheduling.
@MainActor
public final class HoverTooltipController {
    public static let shared = HoverTooltipController()

    private let stateMachine = HoverTooltipStateMachine()
    private let mouseLocationProvider: () -> CGPoint
    private var pendingWorkItem: DispatchWorkItem?
    private weak var lastHostWindow: NSWindow?

    private var panel: NSPanel?
    private var label: NSTextField?
    private var observersInstalled = false
    private var localEventMonitor: Any?
    private var notificationTokens: [NSObjectProtocol] = []

    internal init(mouseLocationProvider: @escaping () -> CGPoint = { NSEvent.mouseLocation }) {
        self.mouseLocationProvider = mouseLocationProvider
    }

    /// Returns `true` when `window` is this controller's floating tooltip `NSPanel`,
    /// preventing popover dismissal sweeps from misclassifying tooltip panels.
    public func isTooltipPanel(_ window: NSWindow) -> Bool {
        panel === window
    }

    /// `true` while the shared floating tooltip panel is currently ordered on screen.
    public var isPanelVisible: Bool {
        panel?.isVisible == true && stateMachine.visibleEntry != nil
    }

    /// Determines whether an AppKit window/application notification warrants dismissing
    /// the active tooltip.
    ///
    /// Crucial invariant: `tooltipPanel.orderFrontRegardless()` causes AppKit to post
    /// `NSWindow.didChangeOcclusionStateNotification` for `tooltipPanel` itself on the
    /// very next runloop tick (and for `hostWindow` while remaining `.visible`). Ignoring
    /// `tooltipPanel`, unrelated windows, and `.visible` occlusion states prevents tooltips
    /// from self-dismissing 1 ms after appearing.
    public static func shouldDismissForNotification(
        name: Notification.Name,
        objectWindow: NSWindow?,
        tooltipPanel: NSWindow?,
        hostWindow: NSWindow?,
        isObjectWindowVisibleInOcclusionState: Bool? = nil
    ) -> Bool {
        if name == NSApplication.didResignActiveNotification {
            return true
        }
        guard let objectWindow else {
            return false
        }
        if let tooltipPanel, objectWindow === tooltipPanel {
            return false
        }
        guard let hostWindow, objectWindow === hostWindow else {
            return false
        }
        switch name {
        case NSWindow.didResignKeyNotification, NSWindow.willCloseNotification:
            return true
        case NSWindow.didChangeOcclusionStateNotification:
            let isVisible = isObjectWindowVisibleInOcclusionState
                ?? objectWindow.occlusionState.contains(.visible)
            return !isVisible
        default:
            return false
        }
    }

    /// Filters local `NSEvent` traffic so zero-delta trackpad resting-finger
    /// `.scrollWheel` probes (`phase == .mayBegin`) never prematurely dismiss tooltips.
    public static func shouldDismissForLocalEvent(_ event: NSEvent) -> (shouldDismiss: Bool, clearStack: Bool) {
        switch event.type {
        case .leftMouseDown, .rightMouseDown, .otherMouseDown:
            return (true, true)
        case .scrollWheel:
            let moved = abs(event.scrollingDeltaX) >= 0.5 || abs(event.scrollingDeltaY) >= 0.5
            return (moved, moved)
        case .keyDown:
            return (true, false)
        default:
            return (false, false)
        }
    }

    public func mouseEntered(id: UUID, text: String, screenFrame: CGRect, hostWindow: NSWindow?) {
        installGlobalDismissalMonitorsIfNeeded()
        lastHostWindow = hostWindow
        guard let delayMs = stateMachine.mouseEntered(id: id, text: text, screenFrame: screenFrame) else {
            return
        }
        scheduleShow(for: id, token: stateMachine.pendingToken, delayMilliseconds: delayMs)
    }

    public func updateHoveredTarget(id: UUID, text: String, screenFrame: CGRect, hostWindow: NSWindow?) {
        if let hostWindow {
            lastHostWindow = hostWindow
        }
        if stateMachine.updateHoveredTarget(id: id, text: text, screenFrame: screenFrame),
           let updated = stateMachine.visibleEntry {
            presentPanel(for: updated, hostWindow: lastHostWindow)
        }
    }

    public func mouseExited(id: UUID) {
        let fallbackDelay = stateMachine.mouseExited(id: id)
        if stateMachine.visibleEntry == nil {
            panel?.orderOut(nil)
        }
        if let fallbackDelay, let fallbackEntry = stateMachine.pendingEntry {
            scheduleShow(for: fallbackEntry.id, token: stateMachine.pendingToken, delayMilliseconds: fallbackDelay)
        } else if stateMachine.pendingEntry == nil {
            pendingWorkItem?.cancel()
            pendingWorkItem = nil
        }
    }

    public func unmount(id: UUID) {
        let fallbackDelay = stateMachine.mouseExited(id: id)
        if stateMachine.visibleEntry == nil {
            panel?.orderOut(nil)
        }
        if let fallbackDelay, let fallbackEntry = stateMachine.pendingEntry {
            scheduleShow(for: fallbackEntry.id, token: stateMachine.pendingToken, delayMilliseconds: fallbackDelay)
        } else if stateMachine.pendingEntry == nil {
            pendingWorkItem?.cancel()
            pendingWorkItem = nil
        }
    }

    public func dismissImmediately(clearHoverStack: Bool = false) {
        pendingWorkItem?.cancel()
        pendingWorkItem = nil
        stateMachine.dismissImmediately(clearHoverStack: clearHoverStack)
        panel?.orderOut(nil)
    }

    /// Removes global AppKit monitors and closes any floating panel cleanly.
    public func teardown() {
        dismissImmediately(clearHoverStack: true)
        if let localEventMonitor {
            NSEvent.removeMonitor(localEventMonitor)
            self.localEventMonitor = nil
        }
        for token in notificationTokens {
            NotificationCenter.default.removeObserver(token)
        }
        notificationTokens.removeAll()
        observersInstalled = false
    }

    private func scheduleShow(for id: UUID, token: UInt64, delayMilliseconds: Int) {
        pendingWorkItem?.cancel()
        let work = DispatchWorkItem { [weak self] in
            MainActor.assumeIsolated {
                guard let self,
                      let entry = self.stateMachine.commitPending(id: id, token: token) else { return }
                self.presentPanel(for: entry, hostWindow: self.lastHostWindow)
            }
        }
        pendingWorkItem = work
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(delayMilliseconds), execute: work)
    }

    private func presentPanel(for entry: HoverTooltipEntry, hostWindow: NSWindow?) {
        // Guard against stale tooltips when host window is nil, closed, or hidden (`§11.4 #3`, ``).
        guard let hostWindow, hostWindow.isVisible else {
            dismissImmediately(clearHoverStack: true)
            return
        }
        let pointer = mouseLocationProvider()
        if !entry.screenFrame.insetBy(dx: -2, dy: -2).contains(pointer) {
            stateMachine.pruneIfCursorOutside(pointer, tolerance: 2)
            panel?.orderOut(nil)
            return
        }

        let (tooltipPanel, textField) = ensurePanelAndLabel()
        textField.stringValue = entry.text

        // Size up to max 260 pt text width cleanly without truncation.
        textField.preferredMaxLayoutWidth = 260
        let textSize = textField.sizeThatFits(NSSize(width: 260, height: CGFloat.greatestFiniteMagnitude))
        let panelSize = CGSize(width: ceil(textSize.width) + 20, height: ceil(textSize.height) + 14)

        let screen = hostWindow.screen
            ?? NSScreen.screens.first(where: { $0.frame.intersects(entry.screenFrame) })
            ?? NSScreen.main
        let visibleFrame = screen?.visibleFrame ?? CGRect(x: 0, y: 0, width: 1440, height: 900)

        let targetFrame = computeTooltipFrame(
            anchorScreenFrame: entry.screenFrame,
            tooltipSize: panelSize,
            visibleScreenFrame: visibleFrame
        )

        textField.frame = CGRect(x: 10, y: 7, width: ceil(textSize.width), height: ceil(textSize.height))
        if let effectView = tooltipPanel.contentView as? NSVisualEffectView {
            effectView.frame = CGRect(origin: .zero, size: targetFrame.size)
            effectView.layer?.borderColor = NSColor.separatorColor.withAlphaComponent(0.35).cgColor
        }

        tooltipPanel.setFrame(targetFrame, display: true)
        tooltipPanel.orderFrontRegardless()
    }

    private func ensurePanelAndLabel() -> (NSPanel, NSTextField) {
        if let panel, let label {
            return (panel, label)
        }

        let createdPanel = NSPanel(
            contentRect: CGRect(x: 0, y: 0, width: 200, height: 32),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        createdPanel.isFloatingPanel = true
        createdPanel.level = .popUpMenu
        createdPanel.backgroundColor = .clear
        createdPanel.isOpaque = false
        createdPanel.hasShadow = true
        createdPanel.ignoresMouseEvents = true
        createdPanel.hidesOnDeactivate = false
        createdPanel.collectionBehavior = [.transient, .ignoresCycle, .fullScreenAuxiliary]

        let visualEffect = NSVisualEffectView(frame: CGRect(x: 0, y: 0, width: 200, height: 32))
        visualEffect.material = .hudWindow
        visualEffect.blendingMode = .behindWindow
        visualEffect.state = .active
        visualEffect.wantsLayer = true
        visualEffect.layer?.cornerRadius = 8
        visualEffect.layer?.masksToBounds = true
        visualEffect.layer?.borderWidth = 1
        visualEffect.layer?.borderColor = NSColor.separatorColor.withAlphaComponent(0.35).cgColor

        let textField = NSTextField(wrappingLabelWithString: "")
        textField.font = NSFont.systemFont(ofSize: NSFont.smallSystemFontSize)
        textField.textColor = .labelColor
        textField.isEditable = false
        textField.isSelectable = false
        textField.drawsBackground = false
        textField.isBordered = false
        textField.lineBreakMode = .byWordWrapping
        textField.maximumNumberOfLines = 0

        visualEffect.addSubview(textField)
        createdPanel.contentView = visualEffect

        self.panel = createdPanel
        self.label = textField
        return (createdPanel, textField)
    }

    private func installGlobalDismissalMonitorsIfNeeded() {
        guard !observersInstalled else { return }
        observersInstalled = true

        // Dismiss immediately on any intentional mouse click, non-zero scroll movement,
        // or key press so stale hints never linger during drag, menu pops, or scrolling.
        localEventMonitor = NSEvent.addLocalMonitorForEvents(
            matching: [.leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel, .keyDown]
        ) { [weak self] event in
            let decision = HoverTooltipController.shouldDismissForLocalEvent(event)
            if decision.shouldDismiss {
                MainActor.assumeIsolated {
                    self?.dismissImmediately(clearHoverStack: decision.clearStack)
                }
            }
            return event
        }

        let center = NotificationCenter.default
        for name in [
            NSApplication.didResignActiveNotification,
            NSWindow.didResignKeyNotification,
            NSWindow.didChangeOcclusionStateNotification,
            NSWindow.willCloseNotification
        ] {
            let token = center.addObserver(forName: name, object: nil, queue: .main) { [weak self] notification in
                let notifName = notification.name
                let objectAddr: UInt? = (notification.object as? NSWindow).map {
                    UInt(bitPattern: Unmanaged.passUnretained($0).toOpaque())
                }
                MainActor.assumeIsolated {
                    guard let controller = self else { return }
                    let resolvedObjectWindow: NSWindow?
                    if let objectAddr {
                        if let p = controller.panel,
                           UInt(bitPattern: Unmanaged.passUnretained(p).toOpaque()) == objectAddr {
                            resolvedObjectWindow = p
                        } else if let h = controller.lastHostWindow,
                                  UInt(bitPattern: Unmanaged.passUnretained(h).toOpaque()) == objectAddr {
                            resolvedObjectWindow = h
                        } else {
                            resolvedObjectWindow = nil
                        }
                    } else {
                        resolvedObjectWindow = nil
                    }

                    if HoverTooltipController.shouldDismissForNotification(
                        name: notifName,
                        objectWindow: resolvedObjectWindow,
                        tooltipPanel: controller.panel,
                        hostWindow: controller.lastHostWindow
                    ) {
                        controller.dismissImmediately(clearHoverStack: true)
                    }
                }
            }
            notificationTokens.append(token)
        }
    }
}

// MARK: - Pass-Through SwiftUI Overlay

/// Transparent AppKit tracking overlay that intercepts pointer enter/exit
/// without capturing mouse clicks or obscuring underlying SwiftUI controls.
public struct HoverHintTrackingOverlay: NSViewRepresentable {
    public let text: String

    public init(text: String) {
        self.text = text
    }

    public func makeNSView(context: Context) -> TrackingNSView {
        let view = TrackingNSView()
        view.hintText = text
        return view
    }

    public func updateNSView(_ nsView: TrackingNSView, context: Context) {
        nsView.hintText = text
        nsView.notifyIfCurrentlyHovered()
    }

    public static func dismantleNSView(_ nsView: TrackingNSView, coordinator: ()) {
        nsView.handleUnmount()
    }

    public final class TrackingNSView: NSView {
        public let entryID = UUID()
        public var hintText: String = ""
        private var trackingArea: NSTrackingArea?
        private var isPointerInside = false

        deinit {
            let id = entryID
            Task { @MainActor in
                HoverTooltipController.shared.unmount(id: id)
            }
        }

        /// Always return `nil` so clicks, hover animations, scroll wheels, and
        /// SwiftUI cursor/accessibility events flow straight through to the real view.
        public override func hitTest(_ point: NSPoint) -> NSView? {
            nil
        }

        public override func updateTrackingAreas() {
            super.updateTrackingAreas()
            if let existing = trackingArea {
                removeTrackingArea(existing)
            }
            // `.activeAlways` ensures MenuBarExtra popovers and non-key windows show hints too.
            let options: NSTrackingArea.Options = [
                .mouseEnteredAndExited,
                .activeAlways,
                .inVisibleRect
            ]
            let area = NSTrackingArea(rect: bounds, options: options, owner: self, userInfo: nil)
            addTrackingArea(area)
            trackingArea = area
        }

        public override func mouseEntered(with event: NSEvent) {
            isPointerInside = true
            let screenRect = currentScreenFrame()
            let currentText = hintText
            let hostWindow = window
            let id = entryID
            runOnMainActorSync {
                HoverTooltipController.shared.mouseEntered(
                    id: id,
                    text: currentText,
                    screenFrame: screenRect,
                    hostWindow: hostWindow
                )
            }
        }

        public override func mouseExited(with event: NSEvent) {
            isPointerInside = false
            let id = entryID
            runOnMainActorSync {
                HoverTooltipController.shared.mouseExited(id: id)
            }
        }

        public override func viewWillMove(toWindow newWindow: NSWindow?) {
            if newWindow == nil {
                handleUnmount()
            }
            super.viewWillMove(toWindow: newWindow)
        }

        public func handleUnmount() {
            isPointerInside = false
            let id = entryID
            runOnMainActorSync {
                HoverTooltipController.shared.unmount(id: id)
            }
        }

        public func notifyIfCurrentlyHovered() {
            guard isPointerInside else { return }
            let screenRect = currentScreenFrame()
            let currentText = hintText
            let hostWindow = window
            let id = entryID
            runOnMainActorSync {
                HoverTooltipController.shared.updateHoveredTarget(
                    id: id,
                    text: currentText,
                    screenFrame: screenRect,
                    hostWindow: hostWindow
                )
            }
        }

        private func runOnMainActorSync(_ body: @escaping @MainActor @Sendable () -> Void) {
            if Thread.isMainThread {
                MainActor.assumeIsolated(body)
            } else {
                Task { @MainActor in body() }
            }
        }

        private func currentScreenFrame() -> CGRect {
            guard let window else {
                return convert(bounds, to: nil)
            }
            let windowRect = convert(bounds, to: nil)
            return window.convertToScreen(windowRect)
        }
    }
}
