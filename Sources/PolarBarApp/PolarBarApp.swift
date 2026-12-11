// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// PolarBarApp.swift — Thin @main SwiftUI Entry Point (v0.9.0)
//
// Declares the macOS App scenes (MenuBarExtra + Dashboard, Settings, and
// Diagnostics Windows) while delegating all coordinator logic and views to the
// testable PolarBarUI library target.
//
// Note on `⌘,` Shortcut:
//   `@Environment(\.openWindow)` must live inside a `View` rather than directly
//   on `App`, so `AppSettingsCommandButton` sits inside
//   `CommandGroup(replacing: .appSettings)` and calls `appModel.presentWindow`.
// ============================================================================

import AppKit
import PolarBarCore
import PolarBarUI
import SwiftUI

/// Child View providing `PolarBar -> About PolarBar` via `@Environment(\.openWindow)`.
private struct AppAboutCommandButton: View {
    @ObservedObject var appModel: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button(L10n.string("menu.about_polarbar")) {
            appModel.presentSettings(tab: .about, using: openWindow)
        }
    }
}

/// Child View providing `⌘,` Settings menu shortcut via `@Environment(\.openWindow)`.
private struct AppSettingsCommandButton: View {
    @ObservedObject var appModel: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button(L10n.string("popover.menu.settings")) {
            appModel.presentWindow(id: "settings", using: openWindow)
        }
        .keyboardShortcut(",", modifiers: .command)
    }
}

/// Thin macOS executable entry point.
@main
struct PolarBarApp: App {
    @StateObject private var appModel = AppModel(enableLocalServices: true)

    var body: some Scene {
        MenuBarExtra {
            MenuBarPopoverView(appModel: appModel)
        } label: {
            MenuBarLabelView(appModel: appModel)
        }
        .menuBarExtraStyle(.window)

        Window(L10n.appTitle, id: "dashboard") {
            DashboardWindowView(appModel: appModel)
                .onAppear {
                    appModel.isDashboardOpen = true
                    appModel.activateAppForWindow()
                }
                .onDisappear {
                    appModel.isDashboardOpen = false
                }
        }
        .defaultSize(
            width: DashboardLayoutMetrics.defaultWindowWidth,
            height: DashboardLayoutMetrics.defaultWindowHeight
        )

        Window(L10n.settingsTitle, id: "settings") {
            SettingsView(appModel: appModel)
                .frame(minWidth: 560, minHeight: 500)
                .onAppear {
                    appModel.isSettingsWindowOpen = true
                    appModel.activateAppForWindow()
                }
                .onDisappear {
                    appModel.isSettingsWindowOpen = false
                }
        }
        .defaultSize(width: 620, height: 560)
        .commands {
            CommandGroup(replacing: .appInfo) {
                AppAboutCommandButton(appModel: appModel)
            }
            CommandGroup(replacing: .appSettings) {
                AppSettingsCommandButton(appModel: appModel)
            }
        }

        #if DEBUG
        Window(L10n.diagnosticsTitle, id: "diagnostics") {
            DiagnosticsWindowView(appModel: appModel)
                .frame(minWidth: 680, minHeight: 420)
                .onAppear {
                    appModel.isDiagnosticsWindowOpen = true
                    appModel.activateAppForWindow()
                }
                .onDisappear {
                    appModel.isDiagnosticsWindowOpen = false
                }
        }
        .defaultSize(width: 780, height: 500)
        #endif
    }
}
