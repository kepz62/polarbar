// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// WindowManagement.swift — AppKit Dashboard Sizing, Popover Dismissal &
//                          Menu Bar Status-Item Right-Click Context Menu
//
//   1. `DashboardWindowSizer`: Bridges live SwiftUI content-height measurements
//      into AppKit `NSWindow.setFrame(...)` / `minSize` / `maxSize`, accurately
//      measuring unified toolbar chrome under `.fullSizeContentView` via
//      `window.frame.height - window.contentLayoutRect.height` and overriding
//      stale macOS `UserDefaults` cached frames.
//   2. `MenuBarPopoverWindowAccessor` & `MenuBarPopoverDismissal`:
//      SwiftUI's `MenuBarExtra(.window)` floats at status-bar/popup level and
//      ignores `@Environment(\.dismiss)` when opening another window inside
//      the same process. `MenuBarPopoverDismissal` cleanly orders out only the
//      transient popup panel while strictly protecting `NSStatusBarWindow`
//      (the persistent 24 pt menu bar item), tooltip panels, and titled desktop
//      windows, and resets the `NSStatusBarButton` highlight pill.
//   3. `MenuBarStatusItemRightClickController`:
//      SwiftUI does NOT mount `MenuBarExtra`'s `label:` inside an interactive
//      `NSHostingView`, so `.contextMenu` modifiers are ignored, and assigning
//      `NSStatusItem.menu` directly breaks left-click popover presentation.
//      Instead, we intercept secondary clicks (`rightMouseDown` and
//      `Control + leftMouseDown`) exclusively on our `NSStatusBarWindow` via a
//      local `NSEvent` monitor and pop up an `NSMenu` built from
//      `MenuBarQuickMenuSpec` on `DispatchQueue.main.async`.
//   4. `MenuBarPopoverDismissal.alignedPopoverFrame` &
//      `MenuBarPopoverWindowSynchronizer`:
//      Eliminates the translucent top "ghost silhouette" when `MenuBarPopoverView`
//      shrinks (e.g. removing `"Nur Lesen"` banners after pairing, or collapsing
//      `"Lamellen & Luftstrom"`). Never touches `contentMinSize`/`contentMaxSize`
//      (which conflicts with `NSHostingController` Auto Layout and drops `maxY`
//      at fixed `origin.y`); instead calls `window.setFrame` + `contentView`
//      layout + `window.invalidateShadow` while pinning `maxY` beneath
//      `NSStatusBarWindow.frame.minY`.
// ============================================================================

import AppKit
import CoreGraphics
import Foundation
import SwiftUI

// MARK: - Click-Transparent Probe View

/// Zero-footprint click-transparent `NSView` whose `hitTest(_:)` returns `nil`
/// and `intrinsicContentSize` returns `.zero` so it never enlarges SwiftUI
/// layouts or intercepts pointer events while reporting window attachment.
private final class WindowProbeNSView: NSView {
    var onWindowAttached: ((NSWindow?) -> Void)?

    override var intrinsicContentSize: NSSize {
        .zero
    }

    override func hitTest(_ point: NSPoint) -> NSView? {
        nil
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        onWindowAttached?(window)
    }
}

// MARK: - Live Dashboard Window Sizer

/// Aligns the host Dashboard `NSWindow` tightly to the measured SwiftUI card grid.
///
/// Why sizing runs via `DispatchQueue.main.async` on `NSWindow` instead of
/// SwiftUI `.frame(...)` alone:
///   macOS caches `NSWindow` frames by window identifier in `UserDefaults`,
///   ignoring `.defaultSize` after the first launch. Moreover, because `.toolbar`
///   enables `.fullSizeContentView`, `contentView` spans beneath the toolbar;
///   only `window.frame.height - window.contentLayoutRect.height` gives the true
///   chrome height needed so cards neither clip nor leave a bottom dead band.
struct DashboardWindowSizer: NSViewRepresentable {
    let unitCount: Int
    let isOnboardingOrError: Bool
    let measuredContentHeight: CGFloat?
    let onMaxVisibleContentHeight: (CGFloat) -> Void

    /// Confined strictly to `@MainActor` / `.main` queue via `NSViewRepresentable`
    /// and `OperationQueue.main` observers; `@unchecked Sendable` lets `@Sendable`
    /// `NotificationCenter` closures capture `[weak self]` cleanly in Swift 6/5.
    final class Coordinator: @unchecked Sendable {
        var lastLayoutBucket: Int?
        var hasAppliedInitialSize = false
        weak var observedWindow: NSWindow?
    }

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeNSView(context: Context) -> NSView {
        let probe = WindowProbeNSView(frame: .zero)
        probe.onWindowAttached = { [weak probe] window in
            guard let window else { return }
            context.coordinator.observedWindow = window
            scheduleWindowAlignment(for: window, coordinator: context.coordinator, sourceView: probe)
        }
        return probe
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        if let probe = nsView as? WindowProbeNSView {
            probe.onWindowAttached = { [weak probe] window in
                guard let window else { return }
                context.coordinator.observedWindow = window
                scheduleWindowAlignment(for: window, coordinator: context.coordinator, sourceView: probe)
            }
        }
        guard let window = nsView.window ?? context.coordinator.observedWindow else { return }
        scheduleWindowAlignment(for: window, coordinator: context.coordinator, sourceView: nsView)
    }

    private func layoutBucket() -> Int {
        let effective = isOnboardingOrError ? 0 : unitCount
        if effective <= 0 { return 0 }
        if effective >= 3 { return 3 }
        return effective
    }

    private func scheduleWindowAlignment(for window: NSWindow, coordinator: Coordinator, sourceView: NSView?) {
        let bucket = layoutBucket()
        let effectiveCount = isOnboardingOrError ? 0 : unitCount
        let forceDefaultWidth = !coordinator.hasAppliedInitialSize || coordinator.lastLayoutBucket != bucket
        let measuredH = measuredContentHeight

        // Mark transitions immediately before deferring `setFrame` so repeated
        // SwiftUI layout passes within the same frame don't keep forcing default width.
        coordinator.lastLayoutBucket = bucket
        coordinator.hasAppliedInitialSize = true

        DispatchQueue.main.async {
            // Ensure the view still belongs to this window before adjusting geometry.
            if let sourceView, sourceView.window != nil, sourceView.window !== window {
                return
            }

            // `.fullSizeContentView` toolbar height = frame.height - contentLayoutRect.height.
            let layoutRect = window.contentLayoutRect
            let chromeHeight = max(0, window.frame.height - layoutRect.height)
            let chromeWidth = max(0, window.frame.width - layoutRect.width)
            let visibleScreenFrame = window.screen?.visibleFrame
                ?? NSScreen.main?.visibleFrame
                ?? CGRect(x: 0, y: 0, width: 1440, height: 900)

            let maxVisibleContentH = max(320, visibleScreenFrame.height - chromeHeight - 24)
            onMaxVisibleContentHeight(maxVisibleContentH)

            let placement = DashboardLayoutMetrics.alignedWindowPlacement(
                currentFrame: window.frame,
                measuredContentHeight: measuredH,
                chromeSize: CGSize(width: chromeWidth, height: chromeHeight),
                unitCount: effectiveCount,
                forceDefaultWidth: forceDefaultWidth,
                visibleScreenFrame: visibleScreenFrame
            )

            let current = window.frame
            let sizeChanged = abs(current.width - placement.frame.width) > 1.0
                || abs(current.height - placement.frame.height) > 1.0
                || abs(current.origin.y - placement.frame.origin.y) > 1.0
            let constraintsChanged = abs(window.minSize.width - placement.minSize.width) > 1.0
                || abs(window.minSize.height - placement.minSize.height) > 1.0
                || abs(window.maxSize.width - placement.maxSize.width) > 1.0
                || abs(window.maxSize.height - placement.maxSize.height) > 1.0

            if constraintsChanged {
                window.minSize = placement.minSize
                window.maxSize = placement.maxSize
            }
            if sizeChanged {
                window.setFrame(placement.frame, display: true, animate: false)
            }
        }
    }
}

// MARK: - Menu Bar Popover Synchronizer & Dismissal

/// `0×0` overlay probe that synchronizes `_NSMenuBarExtraWindow` height and
/// bottom-up screen `origin.y` whenever SwiftUI popover height changes or the
/// popover re-opens after state changes.
///
/// Why this avoids `contentMinSize` / `contentMaxSize` and spans zero area:
///   1. Inside a stale taller `_NSMenuBarExtraWindow`, AppKit places `NSHostingView`
///      at bottom-left `(0, 0)`, exposing empty Liquid Glass backdrop above it
///      right beneath the macOS menu bar ("ghost silhouette"). Mounting as a
///      `0×0` `.overlay(alignment: .topLeading)` ensures no probe `NSView` spans
///      behind the glass layer tree.
///   2. Setting `contentMinSize`/`contentMaxSize` fights `NSHostingController`
///      Auto Layout and shrinks height at fixed `origin.y` (detaching the popup
///      into mid-air). Directly calling `window.setFrame` + `contentView` layout
///      + `invalidateShadow` keeps `maxY` pinned beneath `NSStatusBarWindow`.
public struct MenuBarPopoverWindowSynchronizer: NSViewRepresentable {
    /// Window-level notifications observed by this synchronizer (excludes `didUpdateNotification`
    /// so animations/spinners never trigger a 60 Hz WindowServer layout loop, ``).
    public static let observedWindowNotificationNames: [Notification.Name] = [
        NSWindow.didBecomeKeyNotification,
        NSWindow.didChangeOcclusionStateNotification
    ]

    let measuredContentHeight: CGFloat?
    let syncRevision: Int
    let onWindowChange: (NSWindow?) -> Void

    public init(
        measuredContentHeight: CGFloat?,
        syncRevision: Int = 0,
        onWindowChange: @escaping (NSWindow?) -> Void
    ) {
        self.measuredContentHeight = measuredContentHeight
        self.syncRevision = syncRevision
        self.onWindowChange = onWindowChange
    }

    /// Confined strictly to `@MainActor` / `.main` queue via `NSViewRepresentable`
    /// and `OperationQueue.main` observers; `@unchecked Sendable` lets `@Sendable`
    /// `NotificationCenter` closures capture `[weak self]` cleanly in Swift 6/5.
    public final class Coordinator: @unchecked Sendable {
        weak var observedWindow: NSWindow?
        var latestMeasuredHeight: CGFloat?
        var lastSyncRevision: Int = -1
        var isSynchronizing = false
        var observerTokens: [NSObjectProtocol] = []

        deinit {
            removeObservers()
        }

        func removeObservers() {
            for token in observerTokens {
                NotificationCenter.default.removeObserver(token)
            }
            observerTokens.removeAll()
        }

        @MainActor
        func schedulePostPresentationSyncs(on window: NSWindow) {
            performSync(on: window)
            DispatchQueue.main.async { [weak self, weak window] in
                guard let self, let window else { return }
                self.performSync(on: window)
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(45)) { [weak self, weak window] in
                MainActor.assumeIsolated {
                    guard let self, let window else { return }
                    self.performSync(on: window)
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(140)) { [weak self, weak window] in
                MainActor.assumeIsolated {
                    guard let self, let window else { return }
                    self.performSync(on: window)
                }
            }
        }

        @MainActor
        func attach(to window: NSWindow?) {
            guard observedWindow !== window else { return }
            removeObservers()
            observedWindow = window
            guard let window else { return }

            if window.styleMask.contains(.titled) && !window.styleMask.contains(.fullSizeContentView) {
                window.titleVisibility = .hidden
                window.titlebarAppearsTransparent = true
                window.styleMask.insert(.fullSizeContentView)
            }

            let center = NotificationCenter.default
            let becomeKeyToken = center.addObserver(
                forName: NSWindow.didBecomeKeyNotification,
                object: window,
                queue: .main
            ) { [weak self, weak window] _ in
                MainActor.assumeIsolated {
                    guard let self, let window else { return }
                    self.schedulePostPresentationSyncs(on: window)
                }
            }
            observerTokens.append(becomeKeyToken)

            let occlusionToken = center.addObserver(
                forName: NSWindow.didChangeOcclusionStateNotification,
                object: window,
                queue: .main
            ) { [weak self, weak window] _ in
                MainActor.assumeIsolated {
                    guard let self, let window, window.occlusionState.contains(.visible) else { return }
                    self.schedulePostPresentationSyncs(on: window)
                }
            }
            observerTokens.append(occlusionToken)

            if let contentView = window.contentView {
                contentView.postsFrameChangedNotifications = true
                let frameToken = center.addObserver(
                    forName: NSView.frameDidChangeNotification,
                    object: contentView,
                    queue: .main
                ) { [weak self, weak window] _ in
                    MainActor.assumeIsolated {
                        guard let self, let window else { return }
                        self.performSync(on: window)
                    }
                }
                observerTokens.append(frameToken)
            }
        }

        @MainActor
        func performSync(on window: NSWindow) {
            guard !isSynchronizing, window.isVisible else { return }
            isSynchronizing = true
            defer { isSynchronizing = false }
            MenuBarPopoverDismissal.synchronizePopoverWindow(
                window,
                measuredContentHeight: latestMeasuredHeight
            )
        }
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    public func makeNSView(context: Context) -> NSView {
        let probe = WindowProbeNSView(frame: .zero)
        probe.onWindowAttached = { window in
            onWindowChange(window)
            context.coordinator.latestMeasuredHeight = measuredContentHeight
            context.coordinator.attach(to: window)
            if let window {
                DispatchQueue.main.async {
                    context.coordinator.performSync(on: window)
                }
            }
        }
        return probe
    }

    public func updateNSView(_ nsView: NSView, context: Context) {
        context.coordinator.latestMeasuredHeight = measuredContentHeight
        let revisionChanged = (context.coordinator.lastSyncRevision != syncRevision)
        context.coordinator.lastSyncRevision = syncRevision
        if let probe = nsView as? WindowProbeNSView {
            probe.onWindowAttached = { window in
                onWindowChange(window)
                context.coordinator.latestMeasuredHeight = measuredContentHeight
                context.coordinator.attach(to: window)
                if let window {
                    context.coordinator.schedulePostPresentationSyncs(on: window)
                }
            }
        }
        let targetWindow = nsView.window ?? context.coordinator.observedWindow
        if let win = targetWindow {
            onWindowChange(win)
            context.coordinator.attach(to: win)
            if revisionChanged {
                context.coordinator.schedulePostPresentationSyncs(on: win)
            } else {
                DispatchQueue.main.async {
                    context.coordinator.performSync(on: win)
                }
            }
        }
    }
}

/// Safe, deterministic dismissal & frame synchronization helpers for SwiftUI
/// `MenuBarExtra(.window)` panels.
///
/// Why ordering out popup panels must explicitly exclude `NSStatusBarWindow`:
///   Both the transient popup (`_NSMenuBarExtraWindow`) and the persistent
///   24 pt menu bar item window (`NSStatusBarWindow`) can be untitled AppKit
///   windows in `NSApp.windows`. Hiding `NSStatusBarWindow` removes the app's
///   status bar icon from the macOS menu bar! `isMenuBarPopupPanel(...)`
///   strictly protects `NSStatusBarWindow`, titled desktop windows, hidden
///   windows, and floating hover tooltip panels.
public enum MenuBarPopoverDismissal {
    /// Pure classification predicate deciding whether an AppKit window is a
    /// transient `MenuBarExtra(.window)` popup panel safe to `orderOut`.
    public static func isMenuBarPopupPanel(
        isTitled: Bool,
        className: String,
        isTooltipPanel: Bool,
        isVisible: Bool
    ) -> Bool {
        guard isVisible else { return false }
        guard !isTooltipPanel else { return false }
        // Never hide `NSStatusBarWindow` or AppKit system menu/open/save/alert windows (``).
        let protectedSubstrings = [
            "NSStatusBarWindow",
            "MenuWindow",
            "PopupMenu",
            "OpenPanel",
            "SavePanel",
            "Alert",
            "OrderOutAnimation"
        ]
        guard !protectedSubstrings.contains(where: { className.contains($0) }) else {
            return false
        }
        if className.contains("MenuBarExtraWindow") {
            return true
        }
        return !isTitled
    }

    /// Computes the aligned `NSWindow` frame for `_NSMenuBarExtraWindow` so dynamic
    /// height reductions keep `maxY` pinned right beneath `NSStatusBarWindow`
    /// instead of leaving a top Liquid Glass ghost silhouette or detaching mid-air.
    public static func alignedPopoverFrame(
        currentWindowFrame: CGRect,
        measuredContentHeight: CGFloat,
        popoverWidth: CGFloat = 412,
        statusBarWindowFrame: CGRect?,
        visibleScreenFrame: CGRect?
    ) -> CGRect {
        let targetW = ceil(popoverWidth)
        var targetH = max(100, ceil(measuredContentHeight))
        if let screen = visibleScreenFrame {
            targetH = min(targetH, max(200, screen.height - 16))
        }

        // Preserve native top-edge attachment under NSStatusBarWindow, or recover it
        // immediately if NSHostingController previously dropped maxY at fixed origin.y.
        var topY = currentWindowFrame.maxY
        if let statusFrame = statusBarWindowFrame {
            if topY > statusFrame.minY || (statusFrame.minY - topY) > 18 {
                topY = statusFrame.minY - 6
            }
        } else if let screen = visibleScreenFrame, (screen.maxY - topY) > 24 {
            topY = screen.maxY - 6
        }

        var originX = currentWindowFrame.origin.x
        var originY = topY - targetH

        if let screen = visibleScreenFrame {
            let minX = screen.minX + 4
            let maxX = max(minX, screen.maxX - targetW - 4)
            originX = min(max(originX, minX), maxX)
            originY = max(screen.minY + 4, originY)
        }

        return CGRect(x: originX, y: originY, width: targetW, height: targetH)
    }

    /// Synchronizes an active `_NSMenuBarExtraWindow` frame and `contentView`
    /// bounds directly via `window.setFrame` + `window.invalidateShadow`.
    ///
    /// Why we intentionally do NOT touch `contentMinSize` or `contentMaxSize`:
    ///   Mutating those properties on an `NSHostingController` panel triggers
    ///   Auto Layout constraint fights that shrink `height` at fixed `origin.y`.
    @MainActor
    public static func synchronizePopoverWindow(
        _ window: NSWindow,
        measuredContentHeight: CGFloat?,
        popoverWidth: CGFloat = 412,
        statusBarWindowFrame: CGRect? = nil,
        visibleScreenFrame: CGRect? = nil
    ) {
        guard window.isVisible else { return }
        guard let rawHeight = measuredContentHeight ?? window.contentView?.fittingSize.height,
              rawHeight >= 80 else {
            return
        }

        if window.styleMask.contains(.titled) && !window.styleMask.contains(.fullSizeContentView) {
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
            window.styleMask.insert(.fullSizeContentView)
        }

        let targetContentSize = CGSize(width: ceil(popoverWidth), height: ceil(rawHeight))

        let resolvedStatusFrame = statusBarWindowFrame
            ?? MenuBarStatusItemRightClickController.findStatusBarWindowFrame(in: NSApp?.windows ?? [])
        let resolvedScreenFrame = visibleScreenFrame
            ?? window.screen?.visibleFrame
            ?? NSScreen.main?.visibleFrame

        let aligned = alignedPopoverFrame(
            currentWindowFrame: window.frame,
            measuredContentHeight: targetContentSize.height,
            popoverWidth: targetContentSize.width,
            statusBarWindowFrame: resolvedStatusFrame,
            visibleScreenFrame: resolvedScreenFrame
        )

        let expectedContentSize = aligned.size
        let currentFrame = window.frame
        let currentContentFrame = window.contentView?.frame ?? .zero

        let windowNeedsResize = abs(currentFrame.width - aligned.width) > 0.5
            || abs(currentFrame.height - aligned.height) > 0.5
            || abs(currentFrame.origin.y - aligned.origin.y) > 0.5
            || abs(currentFrame.origin.x - aligned.origin.x) > 0.5
        let contentNeedsLayout = abs(currentContentFrame.height - expectedContentSize.height) > 0.5
            || abs(currentContentFrame.width - expectedContentSize.width) > 0.5
            || abs(currentContentFrame.origin.y) > 0.5

        guard windowNeedsResize || contentNeedsLayout else { return }

        // Lower any peak minimum-height floor cached by AppKit on an earlier taller render
        // without touching contentMaxSize (so growth and Auto Layout remain unconstrained).
        if window.minSize.height > aligned.height {
            window.minSize = NSSize(width: min(window.minSize.width, aligned.width), height: aligned.height)
        }
        if window.contentMinSize.height > expectedContentSize.height {
            window.contentMinSize = NSSize(
                width: min(window.contentMinSize.width, expectedContentSize.width),
                height: expectedContentSize.height
            )
        }

        if windowNeedsResize {
            window.setFrame(aligned, display: true, animate: false)
        }
        if let cv = window.contentView {
            cv.frame = CGRect(origin: .zero, size: expectedContentSize)
            if cv.subviews.count == 1,
               let hosted = cv.subviews.first,
               String(describing: type(of: hosted)).contains("HostingView"),
               (abs(hosted.frame.origin.y) > 0.5 || abs(hosted.frame.height - expectedContentSize.height) > 0.5) {
                hosted.frame = CGRect(origin: .zero, size: expectedContentSize)
            }
            cv.needsLayout = true
            cv.layoutSubtreeIfNeeded()
        }
        // Force WindowServer to recompute Liquid Glass rim & drop shadow cleanly.
        window.invalidateShadow()
    }

    /// Dismisses active hover tooltips, orders out the menu bar popover panel
    /// (plus any matching untitled popup panel), and clears the menu bar icon's
    /// active highlight pill so clicking it again re-opens on the very first tap.
    @MainActor
    public static func dismissPopover(capturedWindow: NSWindow?) {
        dismissPopover(capturedWindow: capturedWindow, app: NSApp)
    }

    /// Overload accepting an explicit `NSApplication?` (pass `nil` in headless
    /// unit tests to scope dismissal strictly to a mock `capturedWindow`).
    @MainActor
    public static func dismissPopover(capturedWindow: NSWindow?, app: NSApplication?) {
        HoverTooltipController.shared.dismissImmediately(clearHoverStack: true)

        func hideIfPopupPanel(_ window: NSWindow) {
            guard !window.isSheet,
                  window.attachedSheet == nil,
                  app?.modalWindow !== window else {
                return
            }
            let className = String(describing: type(of: window))
            let isPopup = isMenuBarPopupPanel(
                isTitled: window.styleMask.contains(.titled),
                className: className,
                isTooltipPanel: HoverTooltipController.shared.isTooltipPanel(window),
                isVisible: window.isVisible
            )
            guard isPopup else { return }
            window.resignKey()
            window.orderOut(nil)
        }

        if let capturedWindow {
            hideIfPopupPanel(capturedWindow)
        }

        guard let windows = app?.windows else { return }
        for window in windows {
            hideIfPopupPanel(window)
        }

        // Reset `NSStatusBarButton` highlight state on status bar windows without
        // ever hiding `NSStatusBarWindow` itself.
        for window in windows {
            let className = String(describing: type(of: window))
            guard className.contains("StatusBar"), let rootView = window.contentView else { continue }
            resetStatusBarButtonHighlight(in: rootView)
        }
    }

    @MainActor
    private static func resetStatusBarButtonHighlight(in view: NSView) {
        if let button = view as? NSStatusBarButton {
            (button.cell as? NSButtonCell)?.isHighlighted = false
            button.highlight(false)
            button.state = .off
            button.needsDisplay = true
        }
        for child in view.subviews {
            resetStatusBarButtonHighlight(in: child)
        }
    }
}

// MARK: - Menu Bar Status-Item Right-Click Context Menu (`v2.3.2`)

/// Retained AppKit target bridging `NSMenuItem` actions back into Swift closures.
///
/// Why `NSMenuItem.representedObject` must also hold this instance:
///   AppKit's `NSMenuItem.target` is a weak (`unowned`/`assign`) reference; if the
///   target is not strongly retained on `NSMenuItem.representedObject`, ARC would
///   deallocate it as soon as `buildNSMenu` returns.
@MainActor
private final class QuickMenuItemTarget: NSObject {
    private let actionID: MenuBarQuickActionID
    private let handler: (MenuBarQuickActionID) -> Void

    init(actionID: MenuBarQuickActionID, handler: @escaping (MenuBarQuickActionID) -> Void) {
        self.actionID = actionID
        self.handler = handler
    }

    @objc func invoke(_ sender: Any?) {
        handler(actionID)
    }
}

/// Manages secondary clicks (`Right-Click` and `Control + Left-Click`) on the
/// macOS menu bar item (`NSStatusBarWindow`) so right-clicking opens the exact
/// same menu as clicking `⋯` inside `MenuBarPopoverView`.
@MainActor
public final class MenuBarStatusItemRightClickController: NSObject {
    public static let shared = MenuBarStatusItemRightClickController()

    private weak var appModel: AppModel?
    private var openWindowHandler: ((String) -> Void)?
    private var localEventMonitor: Any?

    private override init() {
        super.init()
    }

    /// Pure filter deciding whether an `NSEvent` represents a secondary click on
    /// our process's `NSStatusBarWindow`.
    ///
    /// Why filtering strictly on `"NSStatusBarWindow"` is critical:
    ///   Never intercept `.rightMouseDown` on `"NSWindow"`, `"NSPanel"`, or
    ///   `"_NSMenuBarExtraWindow"` so standard macOS Copy/Paste context menus in
    ///   `TextField`s and log entries remain untouched, and never intercept plain
    ///   `.leftMouseDown` so clicking the status item still opens `MenuBarPopoverView`.
    public nonisolated static func shouldInterceptStatusItemSecondaryClick(
        eventType: NSEvent.EventType,
        modifierFlags: NSEvent.ModifierFlags,
        windowClassName: String?
    ) -> Bool {
        guard let windowClassName, windowClassName.contains("NSStatusBarWindow") else {
            return false
        }
        if eventType == .rightMouseDown {
            return true
        }
        if eventType == .leftMouseDown {
            let normalizedFlags = modifierFlags.intersection(.deviceIndependentFlagsMask)
            return normalizedFlags.contains(.control)
        }
        return false
    }

    /// Registers `appModel` and SwiftUI's `openWindow` action at app launch inside
    /// `MenuBarLabelView`, ensuring right-click window shortcuts work even before
    /// the user has ever left-clicked the popover.
    public func configure(appModel: AppModel, openWindow: OpenWindowAction) {
        self.appModel = appModel
        self.openWindowHandler = { [weak appModel] id in
            guard let appModel else { return }
            appModel.presentWindow(
                id: id,
                using: openWindow,
                dismissingPopoverWindow: nil,
                dismissMenuBarPopover: true
            )
        }
        installLocalMonitorIfNeeded()
    }

    /// Removes the local `NSEvent` monitor and clears registered handlers.
    public func teardown() {
        if let localEventMonitor {
            NSEvent.removeMonitor(localEventMonitor)
            self.localEventMonitor = nil
        }
        openWindowHandler = nil
        appModel = nil
    }

    /// Builds a live AppKit `NSMenu` synchronized with `MenuBarQuickMenuSpec.buildNodes(for:)`.
    public static func buildNSMenu(
        appModel: AppModel,
        openWindowHandler: ((String) -> Void)?,
        confirmAllOff: (() -> Bool)? = nil,
        terminateHandler: (() -> Void)? = nil
    ) -> NSMenu {
        let menu = NSMenu()
        menu.autoenablesItems = false

        let executor: (MenuBarQuickActionID) -> Void = { [weak appModel] actionID in
            guard let appModel else { return }
            MenuBarQuickMenuCoordinator.execute(
                actionID,
                appModel: appModel,
                openWindowHandler: openWindowHandler,
                capturedPopoverWindow: nil,
                confirmAllOff: confirmAllOff,
                onRequestPopoverAllOffDialog: nil,
                terminateHandler: terminateHandler
            )
        }

        let nodes = MenuBarQuickMenuSpec.buildNodes(for: appModel)
        for node in nodes {
            menu.addItem(makeNSMenuItem(for: node, executor: executor))
        }
        return menu
    }

    private static func makeNSMenuItem(
        for node: MenuBarQuickMenuNode,
        executor: @escaping (MenuBarQuickActionID) -> Void
    ) -> NSMenuItem {
        switch node {
        case .separator:
            return NSMenuItem.separator()
        case .action(let title, let actionID, let keyEquivalent, _):
            let item = NSMenuItem(
                title: title,
                action: #selector(QuickMenuItemTarget.invoke(_:)),
                keyEquivalent: keyEquivalent
            )
            item.keyEquivalentModifierMask = keyEquivalent.isEmpty ? [] : [.command]
            let target = QuickMenuItemTarget(actionID: actionID, handler: executor)
            // Store on `representedObject` because `NSMenuItem.target` is weak in AppKit.
            item.representedObject = target
            item.target = target
            return item
        case .toggle(let title, let isOn, let actionID):
            let item = NSMenuItem(
                title: title,
                action: #selector(QuickMenuItemTarget.invoke(_:)),
                keyEquivalent: ""
            )
            item.state = isOn ? .on : .off
            let target = QuickMenuItemTarget(actionID: actionID, handler: executor)
            item.representedObject = target
            item.target = target
            return item
        case .submenu(let title, let children):
            let parentItem = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            let submenu = NSMenu(title: title)
            submenu.autoenablesItems = false
            for child in children {
                submenu.addItem(makeNSMenuItem(for: child, executor: executor))
            }
            parentItem.submenu = submenu
            return parentItem
        }
    }

    private func installLocalMonitorIfNeeded() {
        guard localEventMonitor == nil else { return }
        localEventMonitor = NSEvent.addLocalMonitorForEvents(matching: [.rightMouseDown, .leftMouseDown]) { [weak self] event in
            guard let self else { return event }
            let windowClassName = event.window.map { String(describing: type(of: $0)) }
            guard Self.shouldInterceptStatusItemSecondaryClick(
                eventType: event.type,
                modifierFlags: event.modifierFlags,
                windowClassName: windowClassName
            ) else {
                return event
            }

            if let statusWindow = event.window,
               let button = Self.findStatusBarButton(in: statusWindow) {
                let pointInButton = button.convert(event.locationInWindow, from: nil)
                guard button.bounds.contains(pointInButton) else {
                    return event
                }
            }

            let targetWindow = event.window
            // Consume the secondary click immediately (`return nil`) so Control+Click never
            // also triggers `MenuBarExtra(.window)`, and defer `NSMenu.popUp` onto the next
            // main-queue turn so AppKit's modal menu-tracking loop never runs re-entrantly
            // inside `NSApplication.sendEvent`.
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    self.presentRightClickMenu(from: targetWindow)
                }
            }
            return nil
        }
    }

    private func presentRightClickMenu(from statusBarWindow: NSWindow?) {
        guard let appModel else { return }
        MenuBarPopoverDismissal.dismissPopover(capturedWindow: nil)

        let menu = Self.buildNSMenu(appModel: appModel, openWindowHandler: openWindowHandler)

        let button = statusBarWindow.flatMap(Self.findStatusBarButton(in:))
            ?? Self.findAnyStatusBarButton(in: NSApp?.windows ?? [])

        if let button {
            button.highlight(true)
            // `NSStatusBarButton.isFlipped == true` puts origin at top-left, so
            // `bounds.maxY + 4` anchors the context menu cleanly 4 pt below the menu bar.
            menu.popUp(positioning: nil, at: NSPoint(x: 0, y: button.bounds.maxY + 4), in: button)
            button.highlight(false)
            (button.cell as? NSButtonCell)?.isHighlighted = false
            button.state = .off
            button.needsDisplay = true
        } else {
            menu.popUp(positioning: nil, at: NSEvent.mouseLocation, in: nil)
        }
    }

    /// Returns the enclosing `NSStatusBarWindow.frame` in screen coordinates if present.
    internal static func findStatusBarWindowFrame(in windows: [NSWindow]) -> CGRect? {
        findAnyStatusBarButton(in: windows)?.window?.frame
    }

    private static func findAnyStatusBarButton(in windows: [NSWindow]) -> NSStatusBarButton? {
        for window in windows {
            let className = String(describing: type(of: window))
            guard className.contains("StatusBar") else { continue }
            if let button = findStatusBarButton(in: window) {
                return button
            }
        }
        return nil
    }

    private static func findStatusBarButton(in window: NSWindow) -> NSStatusBarButton? {
        guard let contentView = window.contentView else { return nil }
        return findStatusBarButton(in: contentView)
    }

    private static func findStatusBarButton(in view: NSView) -> NSStatusBarButton? {
        if let button = view as? NSStatusBarButton {
            return button
        }
        for child in view.subviews {
            if let found = findStatusBarButton(in: child) {
                return found
            }
        }
        return nil
    }
}
