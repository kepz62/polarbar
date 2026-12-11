// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// MenuBarQuickMenuSpec.swift — Single-Source-of-Truth Quick Menu & Coordinator
//
//   Guarantees 100% parity between:
//     1. Right-clicking / Control-clicking the macOS menu bar item
//        (`MenuBarStatusItemRightClickController` AppKit `NSMenu`), and
//     2. Clicking the `⋯` ("three dot") overflow menu inside `MenuBarPopoverView`
//        (SwiftUI `Menu`).
//   Both UI surfaces render from `MenuBarQuickMenuSpec.buildNodes(...)` and
//   dispatch actions through `@MainActor MenuBarQuickMenuCoordinator`.
// ============================================================================

import AppKit
import Foundation
import PolarBarCore

/// Stable typed identifier for every action exposed in the menu bar quick menu.
public enum MenuBarQuickActionID: Equatable, Hashable, Sendable {
    case refreshAll
    case turnAllOff(requiresConfirmation: Bool)
    case setMenuBarStyle(MenuBarDisplayStyle)
    case toggleAlwaysShowInDock
    case setPollingInterval(Int)
    case setLanguage(AppLanguage)
    case openDashboard
    case openSettings
    case openDiagnostics
    case openConfigFile
    case quitApp
}

/// Platform-agnostic structural node shared by both SwiftUI `Menu` and AppKit `NSMenu`.
public enum MenuBarQuickMenuNode: Equatable, Sendable {
    case action(title: String, action: MenuBarQuickActionID, keyEquivalent: String = "", isDestructive: Bool = false)
    case toggle(title: String, isOn: Bool, action: MenuBarQuickActionID)
    case submenu(title: String, children: [MenuBarQuickMenuNode])
    case separator
}

/// Pure, unit-tested builder for the menu bar overflow / right-click quick menu.
public enum MenuBarQuickMenuSpec {
    /// Builds the canonical ordered list of menu items from explicit state snapshots.
    public static func buildNodes(
        anyPairedUnitPoweredOn: Bool,
        pairedUnitsPoweredOnCount: Int,
        menuBarStyle: MenuBarDisplayStyle,
        alwaysShowInDock: Bool,
        pollingInterval: Int,
        language: AppLanguage
    ) -> [MenuBarQuickMenuNode] {
        var nodes: [MenuBarQuickMenuNode] = [
            .action(
                title: L10n.string("popover.menu.refresh", language: language),
                action: .refreshAll
            )
        ]

        if anyPairedUnitPoweredOn {
            let requiresConfirmation = pairedUnitsPoweredOnCount >= 2
            let title = requiresConfirmation
                ? L10n.string("toolbar.all_off_confirm", language: language)
                : L10n.string("popover.menu.all_off", language: language)
            nodes.append(
                .action(
                    title: title,
                    action: .turnAllOff(requiresConfirmation: requiresConfirmation)
                )
            )
        }

        nodes.append(.separator)
        nodes.append(
            .submenu(
                title: L10n.string("popover.menu.menubar_style", language: language),
                children: [
                    .toggle(
                        title: L10n.string("settings.general.menubar_style.smart", language: language),
                        isOn: menuBarStyle == .smart,
                        action: .setMenuBarStyle(.smart)
                    ),
                    .toggle(
                        title: L10n.string("settings.general.menubar_style.room_stack", language: language),
                        isOn: menuBarStyle == .roomStack,
                        action: .setMenuBarStyle(.roomStack)
                    ),
                    .toggle(
                        title: L10n.string("settings.general.menubar_style.compact_count", language: language),
                        isOn: menuBarStyle == .compactCount,
                        action: .setMenuBarStyle(.compactCount)
                    ),
                    .toggle(
                        title: L10n.string("settings.general.menubar_style.icon_only", language: language),
                        isOn: menuBarStyle == .iconOnly,
                        action: .setMenuBarStyle(.iconOnly)
                    )
                ]
            )
        )
        nodes.append(
            .toggle(
                title: L10n.string("settings.general.always_dock", language: language),
                isOn: alwaysShowInDock,
                action: .toggleAlwaysShowInDock
            )
        )

        nodes.append(
            .submenu(
                title: L10n.string("popover.menu.polling_interval", language: language),
                children: [
                    .toggle(
                        title: L10n.string("settings.general.poll_10s", language: language),
                        isOn: pollingInterval == 10,
                        action: .setPollingInterval(10)
                    ),
                    .toggle(
                        title: L10n.string("settings.general.poll_15s", language: language),
                        isOn: pollingInterval == 15,
                        action: .setPollingInterval(15)
                    ),
                    .toggle(
                        title: L10n.string("settings.general.poll_30s", language: language),
                        isOn: pollingInterval == 30,
                        action: .setPollingInterval(30)
                    )
                ]
            )
        )

        nodes.append(
            .submenu(
                title: L10n.string("settings.language", language: language),
                children: [
                    .toggle(
                        title: L10n.string("settings.language.de", language: language),
                        isOn: language == .de,
                        action: .setLanguage(.de)
                    ),
                    .toggle(
                        title: L10n.string("settings.language.en", language: language),
                        isOn: language == .en,
                        action: .setLanguage(.en)
                    ),
                    .toggle(
                        title: L10n.string("settings.language.ja", language: language),
                        isOn: language == .ja,
                        action: .setLanguage(.ja)
                    ),
                    .toggle(
                        title: L10n.string("settings.language.system", language: language),
                        isOn: language == .system,
                        action: .setLanguage(.system)
                    )
                ]
            )
        )

        nodes.append(.separator)
        nodes.append(
            .action(
                title: L10n.string("popover.menu.open_window", language: language),
                action: .openDashboard
            )
        )
        nodes.append(
            .action(
                title: L10n.string("popover.menu.settings", language: language),
                action: .openSettings,
                keyEquivalent: ","
            )
        )
        #if DEBUG
        nodes.append(
            .action(
                title: L10n.string("popover.menu.diagnostics", language: language),
                action: .openDiagnostics
            )
        )
        #endif
        nodes.append(
            .action(
                title: L10n.string("popover.menu.open_config", language: language),
                action: .openConfigFile
            )
        )

        nodes.append(.separator)
        nodes.append(
            .action(
                title: L10n.string("popover.menu.quit", language: language),
                action: .quitApp,
                keyEquivalent: "q",
                isDestructive: true
            )
        )

        return nodes
    }

    /// Convenience overload reading live properties from `@MainActor AppModel`.
    @MainActor
    public static func buildNodes(for appModel: AppModel) -> [MenuBarQuickMenuNode] {
        if appModel.requiresRiskDisclaimerAcceptance {
            let lang = appModel.language
            return [
                .action(
                    title: L10n.string("disclaimer.review_button", language: lang),
                    action: .openDashboard
                ),
                .separator,
                .submenu(
                    title: L10n.string("settings.language", language: lang),
                    children: [
                        .toggle(
                            title: L10n.string("settings.language.de", language: lang),
                            isOn: lang == .de,
                            action: .setLanguage(.de)
                        ),
                        .toggle(
                            title: L10n.string("settings.language.en", language: lang),
                            isOn: lang == .en,
                            action: .setLanguage(.en)
                        ),
                        .toggle(
                            title: L10n.string("settings.language.ja", language: lang),
                            isOn: lang == .ja,
                            action: .setLanguage(.ja)
                        ),
                        .toggle(
                            title: L10n.string("settings.language.system", language: lang),
                            isOn: lang == .system,
                            action: .setLanguage(.system)
                        )
                    ]
                ),
                .separator,
                .action(
                    title: L10n.string("popover.menu.quit", language: lang),
                    action: .quitApp,
                    keyEquivalent: "q",
                    isDestructive: true
                )
            ]
        }
        return buildNodes(
            anyPairedUnitPoweredOn: appModel.anyPairedUnitPoweredOn,
            pairedUnitsPoweredOnCount: appModel.pairedUnitsPoweredOnCount,
            menuBarStyle: appModel.menuBarStyle,
            alwaysShowInDock: appModel.alwaysShowInDock,
            pollingInterval: appModel.pollingInterval,
            language: appModel.language
        )
    }
}

/// Shared `@MainActor` execution coordinator handling quick-menu commands
/// identically from both SwiftUI's `⋯` `Menu` and AppKit's right-click `NSMenu`.
@MainActor
public enum MenuBarQuickMenuCoordinator {
    /// Executes `action` against `appModel`, dispatching window/editor launches
    /// and showing confirmation UI when powering off 2+ paired units.
    public static func execute(
        _ action: MenuBarQuickActionID,
        appModel: AppModel,
        openWindowHandler: ((String) -> Void)?,
        capturedPopoverWindow: NSWindow? = nil,
        confirmAllOff: (() -> Bool)? = nil,
        onRequestPopoverAllOffDialog: (() -> Void)? = nil,
        terminateHandler: (() -> Void)? = nil
    ) {
        switch action {
        case .refreshAll:
            if appModel.requiresRiskDisclaimerAcceptance {
                openWindowHandler?("dashboard")
            } else {
                Task { await appModel.refreshAll() }
            }
        case .turnAllOff(let requiresConfirmation):
            guard !appModel.requiresRiskDisclaimerAcceptance else {
                openWindowHandler?("dashboard")
                return
            }
            if !requiresConfirmation {
                appModel.turnAllOff()
            } else if let onRequestPopoverAllOffDialog {
                onRequestPopoverAllOffDialog()
            } else {
                let confirmed = confirmAllOff?() ?? presentAllOffConfirmationAlert(language: appModel.language)
                if confirmed {
                    appModel.turnAllOff()
                }
            }
        case .setMenuBarStyle(let style):
            appModel.menuBarStyle = style
        case .toggleAlwaysShowInDock:
            appModel.alwaysShowInDock.toggle()
        case .setPollingInterval(let seconds):
            appModel.pollingInterval = seconds
        case .setLanguage(let language):
            appModel.language = language
        case .openDashboard:
            openWindowHandler?("dashboard")
        case .openSettings:
            openWindowHandler?("settings")
        case .openDiagnostics:
            #if DEBUG
            openWindowHandler?("diagnostics")
            #endif
        case .openConfigFile:
            MenuBarPopoverDismissal.dismissPopover(capturedWindow: capturedPopoverWindow)
            appModel.openConfigFile()
        case .quitApp:
            if let terminateHandler {
                terminateHandler()
            } else {
                NSApplication.shared.terminate(nil)
            }
        }
    }

    /// Presents a native modal `NSAlert` when `"All Off…"` (2+ powered units) is
    /// invoked from the right-click `NSMenu` where no SwiftUI popover sheet exists.
    private static func presentAllOffConfirmationAlert(language: AppLanguage) -> Bool {
        NSApp?.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = L10n.string("toolbar.all_off_confirm_title", language: language)
        let destructiveButton = alert.addButton(withTitle: L10n.string("toolbar.all_off", language: language))
        destructiveButton.hasDestructiveAction = true
        alert.addButton(withTitle: L10n.string("editor.cancel", language: language))
        return alert.runModal() == .alertFirstButtonReturn
    }
}
