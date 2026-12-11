// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// MenuBarRightClickMenuTests.swift
// Menu Bar Entry Right-Click Context Menu & ⋯ Overflow Menu Parity Tests
//
// Strict TDD RED phase tests covering:
//   1. MenuBarStatusItemRightClickController.shouldInterceptStatusItemSecondaryClick:
//      - Intercepts .rightMouseDown and Control+.leftMouseDown on NSStatusBarWindow
//      - Never intercepts plain .leftMouseDown (preserves popover toggle)
//      - Never intercepts right-clicks in NSWindow / NSPanel / _NSMenuBarExtraWindow
//        or nil window class names (preserves TextField & Diagnostics copy/paste)
//   2. MenuBarQuickMenuSpec.buildNodes parity across .de / .en, checkmark states,
//      Polling Interval (10/15/30s) & Language (.de/.en/.system) submenus, and
//      conditional All Off visibility (0 vs 1 vs 2+ powered paired units).
//   3. @MainActor MenuBarStatusItemRightClickController.buildNSMenu construction
//      and live target/action invocation mutating AppModel + dispatching window opens.
// ============================================================================

import AppKit
import Foundation
import PolarBarCore
import PolarBarUI
import Testing

@Suite("Menu Bar Right-Click Context Menu & ⋯ Parity Tests")
struct MenuBarRightClickMenuTests {

    @Test("shouldInterceptStatusItemSecondaryClick intercepts only secondary clicks on NSStatusBarWindow")
    func secondaryClickFilterTargetsOnlyStatusBarWindow() {
        #expect(
            MenuBarStatusItemRightClickController.shouldInterceptStatusItemSecondaryClick(
                eventType: .rightMouseDown,
                modifierFlags: [],
                windowClassName: "NSStatusBarWindow"
            ) == true
        )
        #expect(
            MenuBarStatusItemRightClickController.shouldInterceptStatusItemSecondaryClick(
                eventType: .leftMouseDown,
                modifierFlags: [.control],
                windowClassName: "NSStatusBarWindow"
            ) == true
        )
        // Normal primary click continues opening MenuBarPopoverView.
        #expect(
            MenuBarStatusItemRightClickController.shouldInterceptStatusItemSecondaryClick(
                eventType: .leftMouseDown,
                modifierFlags: [],
                windowClassName: "NSStatusBarWindow"
            ) == false
        )
        // Never intercept right-clicks inside desktop windows, panels, or the popover itself.
        #expect(
            MenuBarStatusItemRightClickController.shouldInterceptStatusItemSecondaryClick(
                eventType: .rightMouseDown,
                modifierFlags: [],
                windowClassName: "NSWindow"
            ) == false
        )
        #expect(
            MenuBarStatusItemRightClickController.shouldInterceptStatusItemSecondaryClick(
                eventType: .rightMouseDown,
                modifierFlags: [],
                windowClassName: "NSPanel"
            ) == false
        )
        #expect(
            MenuBarStatusItemRightClickController.shouldInterceptStatusItemSecondaryClick(
                eventType: .rightMouseDown,
                modifierFlags: [],
                windowClassName: "_NSMenuBarExtraWindow"
            ) == false
        )
        #expect(
            MenuBarStatusItemRightClickController.shouldInterceptStatusItemSecondaryClick(
                eventType: .rightMouseDown,
                modifierFlags: [],
                windowClassName: nil
            ) == false
        )
    }

    @Test("MenuBarQuickMenuSpec.buildNodes preserves exact order, checkmarks, submenus, and All Off parity")
    func quickMenuSpecParityAcrossLocalesAndPowerCounts() {
        let nodes0 = MenuBarQuickMenuSpec.buildNodes(
            anyPairedUnitPoweredOn: false,
            pairedUnitsPoweredOnCount: 0,
            menuBarStyle: .smart,
            alwaysShowInDock: false,
            pollingInterval: 15,
            language: .de
        )

        #expect(nodes0 == [
            .action(title: "Jetzt aktualisieren", action: .refreshAll, keyEquivalent: "", isDestructive: false),
            .separator,
            .submenu(title: "Menüleisten-Anzeige", children: [
                .toggle(title: "Smart (nur wenn aktiv)", isOn: true, action: .setMenuBarStyle(.smart)),
                .toggle(title: "Raumliste (2-zeilig)", isOn: false, action: .setMenuBarStyle(.roomStack)),
                .toggle(title: "Anzahl aktiver Geräte", isOn: false, action: .setMenuBarStyle(.compactCount)),
                .toggle(title: "Nur Symbol", isOn: false, action: .setMenuBarStyle(.iconOnly))
            ]),
            .toggle(title: "Immer im Dock anzeigen", isOn: false, action: .toggleAlwaysShowInDock),
            .submenu(title: "Aktualisierungsintervall", children: [
                .toggle(title: "Alle 10 Sekunden", isOn: false, action: .setPollingInterval(10)),
                .toggle(title: "Alle 15 Sekunden", isOn: true, action: .setPollingInterval(15)),
                .toggle(title: "Alle 30 Sekunden", isOn: false, action: .setPollingInterval(30))
            ]),
            .submenu(title: "Sprache", children: [
                .toggle(title: "Deutsch", isOn: true, action: .setLanguage(.de)),
                .toggle(title: "English", isOn: false, action: .setLanguage(.en)),
                .toggle(title: "日本語", isOn: false, action: .setLanguage(.ja)),
                .toggle(title: "Systemstandard", isOn: false, action: .setLanguage(.system))
            ]),
            .separator,
            .action(title: "Hauptfenster öffnen", action: .openDashboard, keyEquivalent: "", isDestructive: false),
            .action(title: "Einstellungen…", action: .openSettings, keyEquivalent: ",", isDestructive: false),
            .action(title: "Diagnosekonsole…", action: .openDiagnostics, keyEquivalent: "", isDestructive: false),
            .action(title: "Konfigurationsdatei öffnen (config.json)", action: .openConfigFile, keyEquivalent: "", isDestructive: false),
            .separator,
            .action(title: "PolarBar beenden", action: .quitApp, keyEquivalent: "q", isDestructive: true)
        ])

        let nodes1 = MenuBarQuickMenuSpec.buildNodes(
            anyPairedUnitPoweredOn: true,
            pairedUnitsPoweredOnCount: 1,
            menuBarStyle: .smart,
            alwaysShowInDock: false,
            pollingInterval: 15,
            language: .de
        )
        #expect(nodes1.count == 14)
        #expect(nodes1[1] == .action(title: "Alle ausschalten", action: .turnAllOff(requiresConfirmation: false), keyEquivalent: "", isDestructive: false))

        let nodes2En = MenuBarQuickMenuSpec.buildNodes(
            anyPairedUnitPoweredOn: true,
            pairedUnitsPoweredOnCount: 2,
            menuBarStyle: .iconOnly,
            alwaysShowInDock: true,
            pollingInterval: 30,
            language: .en
        )
        #expect(nodes2En == [
            .action(title: "Refresh Now", action: .refreshAll, keyEquivalent: "", isDestructive: false),
            .action(title: "All Off…", action: .turnAllOff(requiresConfirmation: true), keyEquivalent: "", isDestructive: false),
            .separator,
            .submenu(title: "Menu Bar Display", children: [
                .toggle(title: "Smart (When Active)", isOn: false, action: .setMenuBarStyle(.smart)),
                .toggle(title: "Room Stack (2-Line)", isOn: false, action: .setMenuBarStyle(.roomStack)),
                .toggle(title: "Active Count", isOn: false, action: .setMenuBarStyle(.compactCount)),
                .toggle(title: "Icon Only", isOn: true, action: .setMenuBarStyle(.iconOnly))
            ]),
            .toggle(title: "Always Show in Dock", isOn: true, action: .toggleAlwaysShowInDock),
            .submenu(title: "Refresh Interval", children: [
                .toggle(title: "Every 10 seconds", isOn: false, action: .setPollingInterval(10)),
                .toggle(title: "Every 15 seconds", isOn: false, action: .setPollingInterval(15)),
                .toggle(title: "Every 30 seconds", isOn: true, action: .setPollingInterval(30))
            ]),
            .submenu(title: "Language", children: [
                .toggle(title: "Deutsch", isOn: false, action: .setLanguage(.de)),
                .toggle(title: "English", isOn: true, action: .setLanguage(.en)),
                .toggle(title: "日本語", isOn: false, action: .setLanguage(.ja)),
                .toggle(title: "System Default", isOn: false, action: .setLanguage(.system))
            ]),
            .separator,
            .action(title: "Open Main Window", action: .openDashboard, keyEquivalent: "", isDestructive: false),
            .action(title: "Settings…", action: .openSettings, keyEquivalent: ",", isDestructive: false),
            .action(title: "Debug Console…", action: .openDiagnostics, keyEquivalent: "", isDestructive: false),
            .action(title: "Open Configuration File (config.json)", action: .openConfigFile, keyEquivalent: "", isDestructive: false),
            .separator,
            .action(title: "Quit PolarBar", action: .quitApp, keyEquivalent: "q", isDestructive: true)
        ])
    }

    @MainActor
    @Test("buildNSMenu builds live NSMenu with checkmarks, shortcuts, submenus, and executes AppModel & window actions")
    func liveNSMenuConstructionAndTargetActionExecution() throws {
        let previousLang = L10n.currentLanguage
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarRightClick-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let suiteName = "io.github.kepz62.polarbar.tests.\(UUID().uuidString)"
        let userDefaults = UserDefaults(suiteName: suiteName)!
        defer {
            L10n.currentLanguage = previousLang
            try? FileManager.default.removeItem(at: tempDir)
            UserDefaults.standard.removePersistentDomain(forName: suiteName)
        }

        let unit = ACUnitConfig(
            name: "Test Room",
            host: "192.0.2.50",
            port: 51443,
            scheme: "https",
            airconId: "aa11bb22cc33"
        )
        let configStore = AppConfigStore(
            fileURL: tempDir.appendingPathComponent("config.json"),
            seedFileURLs: []
        )
        try configStore.save(AppConfig(
            language: .de,
            menuBarStyle: .smart,
            pollingIntervalSeconds: 15,
            alwaysShowInDock: false,
            verboseWireLogging: false,
            units: [unit]
        ))

        let model = AppModel(
            configStore: configStore,
            identityStore: IdentityStore(
                fileURL: tempDir.appendingPathComponent("identity.json"),
                legacyDefaults: userDefaults
            ),
            userDefaults: userDefaults,
            logger: DiagnosticLogger(enableFileLogging: false),
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )

        var openedWindows: [String] = []
        var quitCalled = false

        let menu = MenuBarStatusItemRightClickController.buildNSMenu(
            appModel: model,
            openWindowHandler: { openedWindows.append($0) },
            terminateHandler: { quitCalled = true }
        )

        // Verify separators, checkmarks, submenus, and shortcuts.
        let separators = menu.items.filter(\.isSeparatorItem)
        #expect(separators.count == 3)

        let styleSubmenu = try #require(menu.item(withTitle: "Menüleisten-Anzeige")?.submenu)
        #expect(styleSubmenu.items.count == 4)
        #expect(styleSubmenu.item(withTitle: "Smart (nur wenn aktiv)")?.state == .on)

        let dockItem = try #require(menu.item(withTitle: "Immer im Dock anzeigen"))
        #expect(dockItem.state == .off)

        let pollSubmenu = try #require(menu.item(withTitle: "Aktualisierungsintervall")?.submenu)
        #expect(pollSubmenu.items.count == 3)
        #expect(pollSubmenu.item(withTitle: "Alle 15 Sekunden")?.state == .on)

        let langSubmenu = try #require(menu.item(withTitle: "Sprache")?.submenu)
        #expect(langSubmenu.items.count == 4)
        #expect(langSubmenu.item(withTitle: "Deutsch")?.state == .on)

        let settingsItem = try #require(menu.item(withTitle: "Einstellungen…"))
        #expect(settingsItem.keyEquivalent == ",")
        #expect(settingsItem.keyEquivalentModifierMask.contains(.command))

        let quitItem = try #require(menu.item(withTitle: "PolarBar beenden"))
        #expect(quitItem.keyEquivalent == "q")
        #expect(quitItem.keyEquivalentModifierMask.contains(.command))

        // Invoke live target/actions directly through Objective-C target/action
        // dispatch (verifying both representedObject retention and @objc wiring).
        func invokeItem(_ item: NSMenuItem) throws {
            #expect(item.isEnabled == true)
            let target = try #require(item.target as? NSObject)
            let action = try #require(item.action)
            _ = target.perform(action, with: item)
        }

        let stackStyleItem = try #require(styleSubmenu.item(withTitle: "Raumliste (2-zeilig)"))
        try invokeItem(stackStyleItem)
        #expect(model.menuBarStyle == .roomStack)

        try invokeItem(dockItem)
        #expect(model.alwaysShowInDock == true)

        let poll30Item = try #require(pollSubmenu.item(withTitle: "Alle 30 Sekunden"))
        try invokeItem(poll30Item)
        #expect(model.pollingInterval == 30)

        let japaneseItem = try #require(langSubmenu.item(withTitle: "日本語"))
        try invokeItem(japaneseItem)
        #expect(model.language == .ja)

        let englishItem = try #require(langSubmenu.item(withTitle: "English"))
        try invokeItem(englishItem)
        #expect(model.language == .en)

        let dashboardItem = try #require(menu.item(withTitle: "Hauptfenster öffnen"))
        let diagnosticsItem = try #require(menu.item(withTitle: "Diagnosekonsole…"))
        try invokeItem(dashboardItem)
        try invokeItem(settingsItem)
        try invokeItem(diagnosticsItem)
        #expect(openedWindows == ["dashboard", "settings", "diagnostics"])

        try invokeItem(quitItem)
        #expect(quitCalled == true)
    }
}
