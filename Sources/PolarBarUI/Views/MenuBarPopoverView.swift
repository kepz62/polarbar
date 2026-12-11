// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// MenuBarPopoverView.swift — Notch-Safe Menu Bar Label & 412 pt Popover
//
// Provides:
//   1. MenuBarLabelView & MenuBarStackedImageRenderer: Adaptive status/mode
//      symbol, smart active text, or two-line template room-stack image with
//      live summary tooltip via `.toolbarHoverHint(...)`.
//   2. MenuBarPopoverView:
//      - Top 1-click Quick-Shortcuts bar (`Alle Heizen`, `Alle Kühlen`,
//        `Alle Lüften`, `Alle Aus` for 2+ units; single-unit comfort presets).
//      - Non-collapsing card layout (`VStack` without `ScrollView` for 1–2
//        units; bounded `ScrollView` with explicit minHeight/idealHeight for 3+).
//      - Enriched `⋯` overflow Menu with inline quick-settings `Toggle`/`Picker`
//        controls, Dashboard/Settings/Diagnostics shortcuts, config.json, and Quit.
// ============================================================================

import AppKit
import PolarBarCore
import SwiftUI

/// Renders two-line `.roomStack` status items as a Retina-sharp template `NSImage`
/// so macOS automatically adapts menu bar vibrancy across Light and Dark appearances.
public enum MenuBarStackedImageRenderer {
    private struct PreparedRow {
        let label: String
        let valueText: String
        let alpha: CGFloat
        let labelSize: NSSize
        let valueSize: NSSize
        let symbolImage: NSImage?
        let symbolDrawSize: NSSize
    }

    public static func render(rows: [MenuBarStackRow]) -> NSImage {
        let clampedRows = Array(rows.prefix(2))
        guard !clampedRows.isEmpty else {
            let fallback = NSImage(systemSymbolName: "fanblades", accessibilityDescription: nil)
                ?? NSImage(size: NSSize(width: 18, height: 18))
            fallback.isTemplate = true
            return fallback
        }

        let isSingleRoomStacked = clampedRows.count == 2
            && clampedRows[0].symbolName == nil
            && clampedRows[0].valueText.isEmpty
            && clampedRows[1].label.isEmpty

        let labelFont = NSFont.systemFont(ofSize: 9.0, weight: isSingleRoomStacked ? .bold : .semibold)
        let valueFont = NSFont.monospacedDigitSystemFont(ofSize: 9.0, weight: .medium)
        let symbolConfig = NSImage.SymbolConfiguration(pointSize: 8.5, weight: .semibold)
        let maxSymbolDimension: CGFloat = 9.5

        let prepared: [PreparedRow] = clampedRows.map { row in
            let alpha: CGFloat = row.isEmphasized ? 1.0 : 0.52
            let labelSize = row.label.isEmpty
                ? .zero
                : (row.label as NSString).size(withAttributes: [.font: labelFont])
            let valueSize = row.valueText.isEmpty
                ? .zero
                : (row.valueText as NSString).size(withAttributes: [.font: valueFont])

            var resolvedSym: NSImage?
            var symDrawSize: NSSize = .zero
            if let symName = row.symbolName,
               let rawSym = NSImage(systemSymbolName: symName, accessibilityDescription: nil)?
                .withSymbolConfiguration(symbolConfig) {
                resolvedSym = rawSym
                let rawSize = rawSym.size
                let largest = max(rawSize.width, rawSize.height, 1.0)
                let scale = min(1.0, maxSymbolDimension / largest)
                symDrawSize = NSSize(width: rawSize.width * scale, height: rawSize.height * scale)
            }

            return PreparedRow(
                label: row.label,
                valueText: row.valueText,
                alpha: alpha,
                labelSize: labelSize,
                valueSize: valueSize,
                symbolImage: resolvedSym,
                symbolDrawSize: symDrawSize
            )
        }

        let totalHeight: CGFloat = 22.0
        let leftPad: CGFloat = 2.0
        let rightPad: CGFloat = 2.0
        let colGap: CGFloat = 4.0
        let symGap: CGFloat = 2.0

        if isSingleRoomStacked {
            let topW = ceil(prepared[0].labelSize.width)
            let botHasSym = prepared[1].symbolImage != nil
            let botHasVal = !prepared[1].valueText.isEmpty
            let botContentW = (botHasSym ? ceil(prepared[1].symbolDrawSize.width) : 0)
                + (botHasSym && botHasVal ? symGap : 0)
                + (botHasVal ? ceil(prepared[1].valueSize.width) : 0)
            let totalWidth = max(22.0, ceil(max(topW, botContentW) + leftPad + rightPad))

            let image = NSImage(size: NSSize(width: totalWidth, height: totalHeight), flipped: true) { _ in
                let topRow = prepared[0]
                let topColor = NSColor.black.withAlphaComponent(topRow.alpha)
                let topX = floor((totalWidth - topRow.labelSize.width) / 2.0)
                let topY = 5.75 - topRow.labelSize.height / 2.0
                (topRow.label as NSString).draw(
                    at: NSPoint(x: topX, y: topY),
                    withAttributes: [.font: labelFont, .foregroundColor: topColor]
                )

                let botRow = prepared[1]
                let botColor = NSColor.black.withAlphaComponent(botRow.alpha)
                var curX = floor((totalWidth - botContentW) / 2.0)
                let botCenterY: CGFloat = 16.25
                if let symImg = botRow.symbolImage {
                    let symRect = NSRect(
                        x: curX,
                        y: botCenterY - botRow.symbolDrawSize.height / 2.0,
                        width: botRow.symbolDrawSize.width,
                        height: botRow.symbolDrawSize.height
                    )
                    symImg.draw(
                        in: symRect,
                        from: .zero,
                        operation: .sourceOver,
                        fraction: botRow.alpha,
                        respectFlipped: true,
                        hints: nil
                    )
                    curX += ceil(botRow.symbolDrawSize.width) + (botHasVal ? symGap : 0)
                }
                if botHasVal {
                    let valY = botCenterY - botRow.valueSize.height / 2.0
                    (botRow.valueText as NSString).draw(
                        at: NSPoint(x: curX, y: valY),
                        withAttributes: [.font: valueFont, .foregroundColor: botColor]
                    )
                }
                return true
            }
            image.isTemplate = true
            return image
        }

        let maxLabelWidth = ceil(prepared.map(\.labelSize.width).max() ?? 0)
        let maxRightWidth = prepared.map { row -> CGFloat in
            let hasSym = row.symbolImage != nil
            let hasVal = !row.valueText.isEmpty
            return (hasSym ? ceil(row.symbolDrawSize.width) : 0)
                + (hasSym && hasVal ? symGap : 0)
                + (hasVal ? ceil(row.valueSize.width) : 0)
        }.max() ?? 0

        let rightColX = leftPad + maxLabelWidth + (maxRightWidth > 0 ? colGap : 0)
        let totalWidth = max(24.0, ceil(rightColX + maxRightWidth + rightPad))

        let image = NSImage(size: NSSize(width: totalWidth, height: totalHeight), flipped: true) { _ in
            for (idx, row) in prepared.enumerated() {
                let centerY: CGFloat = (prepared.count == 1)
                    ? 11.0
                    : (idx == 0 ? 5.75 : 16.25)
                let inkColor = NSColor.black.withAlphaComponent(row.alpha)

                if !row.label.isEmpty {
                    let labelY = centerY - row.labelSize.height / 2.0
                    (row.label as NSString).draw(
                        at: NSPoint(x: leftPad, y: labelY),
                        withAttributes: [.font: labelFont, .foregroundColor: inkColor]
                    )
                }

                var curX = rightColX
                let hasVal = !row.valueText.isEmpty
                if let symImg = row.symbolImage {
                    let symRect = NSRect(
                        x: curX,
                        y: centerY - row.symbolDrawSize.height / 2.0,
                        width: row.symbolDrawSize.width,
                        height: row.symbolDrawSize.height
                    )
                    symImg.draw(
                        in: symRect,
                        from: .zero,
                        operation: .sourceOver,
                        fraction: row.alpha,
                        respectFlipped: true,
                        hints: nil
                    )
                    curX += ceil(row.symbolDrawSize.width) + (hasVal ? symGap : 0)
                }
                if hasVal {
                    let valY = centerY - row.valueSize.height / 2.0
                    (row.valueText as NSString).draw(
                        at: NSPoint(x: curX, y: valY),
                        withAttributes: [.font: valueFont, .foregroundColor: inkColor]
                    )
                }
            }
            return true
        }
        image.isTemplate = true
        return image
    }
}

/// Menu bar extra label supporting Smart, Room-Stack, Compact-Counter, and Icon-Only styles.
public struct MenuBarLabelView: View {
    @ObservedObject public var appModel: AppModel
    @Environment(\.openWindow) private var openWindow

    public init(appModel: AppModel) {
        self.appModel = appModel
    }

    public var body: some View {
        let summary = appModel.menuBarSummary
        Group {
            if !summary.stackRows.isEmpty {
                Image(nsImage: MenuBarStackedImageRenderer.render(rows: summary.stackRows))
                    .accessibilityLabel(summary.hoverHint)
            } else {
                HStack(spacing: 4) {
                    Image(systemName: summary.symbolName)
                    if let text = summary.text {
                        Text(verbatim: text)
                            .monospacedDigit()
                    }
                }
            }
        }
        .toolbarHoverHint(summary.hoverHint)
        .onAppear {
            // Register early so right-clicking the status item works immediately after launch,
            // even before the user has ever left-clicked to open MenuBarPopoverView.
            MenuBarStatusItemRightClickController.shared.configure(
                appModel: appModel,
                openWindow: openWindow
            )
        }
        .task {
            MenuBarStatusItemRightClickController.shared.configure(
                appModel: appModel,
                openWindow: openWindow
            )
            if appModel.shouldAutoOpenDashboardOnLaunch {
                appModel.shouldAutoOpenDashboardOnLaunch = false
                appModel.presentWindow(id: "dashboard", using: openWindow)
            }
        }
    }
}

private struct MenuBarPopoverHeightKey: PreferenceKey {
    static var defaultValue: CGFloat = 0

    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        value = max(value, nextValue())
    }
}

private final class PopoverUIState: ObservableObject {
    @Published var showingAllOffConfirmation = false
    @Published var measuredContentHeight: CGFloat? = nil
    @Published var appearanceSyncRevision: Int = 0
    weak var hostWindow: NSWindow?
}

/// 412 pt menu bar popover containing quick scene shortcuts, compact cards, and settings menu.
public struct MenuBarPopoverView: View {
    @ObservedObject public var appModel: AppModel
    @StateObject private var popoverState = PopoverUIState()
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss

    public init(appModel: AppModel) {
        self.appModel = appModel
    }

    private func openWindowDismissingPopover(id: String) {
        dismiss()
        appModel.presentWindow(
            id: id,
            using: openWindow,
            dismissingPopoverWindow: popoverState.hostWindow,
            dismissMenuBarPopover: true
        )
    }

    private func openConfigFileDismissingPopover() {
        dismiss()
        MenuBarPopoverDismissal.dismissPopover(capturedWindow: popoverState.hostWindow)
        appModel.openConfigFile()
    }

    private func executePopoverMenuAction(_ action: MenuBarQuickActionID) {
        if case .openConfigFile = action {
            openConfigFileDismissingPopover()
            return
        }
        MenuBarQuickMenuCoordinator.execute(
            action,
            appModel: appModel,
            openWindowHandler: { id in openWindowDismissingPopover(id: id) },
            capturedPopoverWindow: popoverState.hostWindow,
            onRequestPopoverAllOffDialog: { popoverState.showingAllOffConfirmation = true }
        )
    }

    @ViewBuilder
    private func renderQuickMenuLeaf(_ node: MenuBarQuickMenuNode) -> some View {
        switch node {
        case .separator:
            Divider()
        case .action(let title, let action, _, let isDestructive):
            if isDestructive {
                Button(title, role: .destructive) {
                    executePopoverMenuAction(action)
                }
            } else {
                Button(title) {
                    executePopoverMenuAction(action)
                }
            }
        case .toggle(let title, let isOn, let action):
            Toggle(title, isOn: Binding(
                get: { isOn },
                set: { _ in executePopoverMenuAction(action) }
            ))
        case .submenu:
            EmptyView()
        }
    }

    @ViewBuilder
    private func renderQuickMenuNode(_ node: MenuBarQuickMenuNode) -> some View {
        switch node {
        case .submenu(let title, let children):
            Menu(title) {
                ForEach(Array(children.enumerated()), id: \.offset) { _, child in
                    renderQuickMenuLeaf(child)
                }
            }
        default:
            renderQuickMenuLeaf(node)
        }
    }

    public var body: some View {
        let summary = appModel.menuBarSummary

        VStack(spacing: 10) {
            if let identified = appModel.activeHomeKitIdentify {
                HStack(spacing: 6) {
                    Image(systemName: "wave.3.right.circle.fill")
                        .foregroundStyle(.blue)
                    Text(L10n.format("homekit.identify.active_banner", identified.name))
                        .font(.caption2.weight(.semibold))
                        .lineLimit(2)
                    Spacer()
                    Button {
                        appModel.dismissHomeKitIdentify()
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                    .hoverHint(L10n.string("hint.dismiss_banner"))
                }
                .padding(8)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.blue.opacity(0.13)))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.blue.opacity(0.45), lineWidth: 1))
            }

            if let recoveryNotice = appModel.identityRecoveryNotice {
                HStack(spacing: 6) {
                    Image(systemName: "key.fill")
                        .foregroundStyle(.orange)
                    Text(recoveryNotice)
                        .font(.caption2)
                        .lineLimit(2)
                    Spacer()
                    Button {
                        appModel.dismissIdentityRecoveryNotice()
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                    .hoverHint(L10n.string("hint.dismiss_banner"))
                }
                .padding(8)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.orange.opacity(0.10)))
            }

            if let removed = appModel.recentlyRemovedUnit {
                HStack(spacing: 8) {
                    Text(L10n.format("unit.removed_undo", removed.name))
                        .font(.caption2.weight(.medium))
                    Spacer()
                    Button(L10n.string("action.undo")) {
                        appModel.undoLastRemovedUnit()
                    }
                    .controlSize(.mini)
                    .hoverHint(L10n.string("hint.undo_removed"))
                }
                .padding(8)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.accentColor.opacity(0.12)))
            }

            if appModel.requiresRiskDisclaimerAcceptance {
                VStack(spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.title2)
                        .foregroundStyle(.orange)
                    Text(L10n.string("disclaimer.popover_callout"))
                        .font(.subheadline.weight(.medium))
                        .multilineTextAlignment(.center)
                    Button(L10n.string("disclaimer.review_button")) {
                        openWindowDismissingPopover(id: "dashboard")
                    }
                    .buttonStyle(.borderedProminent)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 20)
            } else if let configError = appModel.configLoadError {
                VStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.title2)
                        .foregroundStyle(.orange)
                    Text(L10n.string("config.error_title"))
                        .font(.headline)
                    Text(configError)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(3)
                    HStack {
                        Button(L10n.string("config.open_file")) {
                            openConfigFileDismissingPopover()
                        }
                        .hoverHint(L10n.string("hint.config.open_file"))

                        Button(L10n.string("config.reload")) {
                            appModel.reloadConfigFromDisk()
                        }
                        .hoverHint(L10n.string("hint.config.reload"))
                    }
                }
                .padding(.vertical, 16)
            } else if appModel.units.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "air.conditioner.horizontal")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                    Text(L10n.string("onboarding.welcome"))
                        .font(.headline)
                    Button(L10n.string("popover.open_window")) {
                        openWindowDismissingPopover(id: "dashboard")
                    }
                    .buttonStyle(.borderedProminent)
                    .hoverHint(L10n.string("hint.popover.open_window"))
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 24)
            } else {
                ForEach(Array(appModel.pendingHostChanges.values)) { pending in
                    HStack(spacing: 6) {
                        Image(systemName: pending.tlsFingerprintMismatch ? "exclamationmark.shield.fill" : "network.badge.shield.half.filled")
                            .font(.caption)
                            .foregroundStyle(pending.tlsFingerprintMismatch ? .red : .orange)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(L10n.format("dhcp.pending_banner", pending.unitName, pending.oldHost, pending.newHost))
                                .font(.caption2)
                                .lineLimit(2)
                            if pending.tlsFingerprintMismatch,
                               let exp = pending.expectedFingerprintPrefix,
                               let act = pending.actualFingerprintPrefix {
                                Text(L10n.format("dhcp.cert_mismatch_warning", exp, act))
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.red)
                                    .lineLimit(2)
                            }
                        }
                        Spacer()
                        Button(L10n.string("dhcp.apply")) {
                            Task { await appModel.approvePendingHostChange(for: pending.unitID) }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.mini)
                        .hoverHint(L10n.string("hint.dhcp.apply"))

                        Button(L10n.string("dhcp.dismiss")) {
                            appModel.dismissPendingHostChange(for: pending.unitID)
                        }
                        .controlSize(.mini)
                        .hoverHint(L10n.string("hint.dhcp.dismiss"))
                    }
                    .padding(8)
                    .background(RoundedRectangle(cornerRadius: 8).fill((pending.tlsFingerprintMismatch ? Color.red : Color.orange).opacity(0.12)))
                }

                quickShortcutsBar

                // CRITICAL LAYOUT INVARIANT:
                // Inside MenuBarExtra(.window), NSHostingController measures window height
                // using SwiftUI's `idealHeight`. Wrapping 1-2 units in a ScrollView with only
                // `.frame(maxHeight: ...)` reports `idealHeight == 0`, collapsing all unit cards
                // into an invisible 0-pt gray strip above the footer!
                // Therefore: render a plain fixedSize VStack when 0...2 units are configured,
                // and only introduce ScrollView (with concrete minHeight + idealHeight) for 3+.
                if summary.usesScrollContainer {
                    ScrollView {
                        unitCardsStack
                            .padding(.trailing, 4)
                    }
                    .frame(minHeight: 380, idealHeight: 440, maxHeight: 460)
                } else {
                    unitCardsStack
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Divider()

            HStack(spacing: 8) {
                Button {
                    Task { await appModel.refreshAll() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .frame(minWidth: 28, minHeight: 28)
                }
                .buttonStyle(.borderless)
                .disabled(appModel.requiresRiskDisclaimerAcceptance)
                .hoverHint(L10n.string("hint.popover.refresh"))
                .accessibilityLabel(L10n.string("popover.menu.refresh"))

                TimelineView(.periodic(from: .now, by: 5)) { context in
                    Text(relativeUpdatedText(now: context.date))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .hoverHint(L10n.string("hint.popover.updated"))
                }

                Spacer()

                Button(L10n.string("popover.open_window")) {
                    openWindowDismissingPopover(id: "dashboard")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .hoverHint(L10n.string("hint.popover.open_window"))

                Menu {
                    let quickNodes = MenuBarQuickMenuSpec.buildNodes(for: appModel)
                    ForEach(Array(quickNodes.enumerated()), id: \.offset) { _, node in
                        renderQuickMenuNode(node)
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                        .frame(minWidth: 28, minHeight: 28)
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .hoverHint(L10n.string("hint.popover.overflow_menu"))
                .accessibilityLabel(L10n.settingsTitle)
            }
            .padding(.horizontal, 4)
        }
        .padding(12)
        .frame(width: 412)
        // Pin both axes to intrinsic content size so removing banners or collapsing
        // louvers never leaves bottom-left NSHostingView under a taller ghost glass frame.
        .fixedSize(horizontal: true, vertical: true)
        .background(
            GeometryReader { proxy in
                Color.clear
                    .preference(key: MenuBarPopoverHeightKey.self, value: proxy.size.height)
            }
        )
        .onPreferenceChange(MenuBarPopoverHeightKey.self) { height in
            guard height >= 80 else { return }
            if abs((popoverState.measuredContentHeight ?? 0) - height) > 0.5 {
                popoverState.measuredContentHeight = height
            }
        }
        // Mount as a zero-footprint overlay instead of a full-bleed background NSView so
        // no AppKit probe spans behind the Liquid Glass backdrop layer tree.
        .overlay(alignment: .topLeading) {
            MenuBarPopoverWindowSynchronizer(
                measuredContentHeight: popoverState.measuredContentHeight,
                syncRevision: popoverState.appearanceSyncRevision
            ) { [weak popoverState] win in
                popoverState?.hostWindow = win
            }
            .frame(width: 0, height: 0)
        }
        .onAppear {
            popoverState.appearanceSyncRevision &+= 1
        }
        .environment(\.locale, appModel.effectiveLocale)
        .confirmationDialog(
            L10n.string("toolbar.all_off_confirm_title"),
            isPresented: $popoverState.showingAllOffConfirmation,
            titleVisibility: .visible
        ) {
            Button(L10n.string("toolbar.all_off"), role: .destructive) {
                appModel.turnAllOff()
            }
        }
    }

    private var unitCardsStack: some View {
        VStack(spacing: 10) {
            ForEach(appModel.units) { unit in
                let st = appModel.unitStates[unit.id] ?? UnitViewState(config: unit)
                let isIdentified = (appModel.activeHomeKitIdentify?.unitID == unit.id)
                UnitCompactCardView(unitState: st, appModel: appModel)
                    .overlay(
                        RoundedRectangle(cornerRadius: 12)
                            .stroke(isIdentified ? Color.blue : Color.clear, lineWidth: 2)
                    )
            }
        }
    }

    @ViewBuilder
    private var quickShortcutsBar: some View {
        if appModel.units.count >= 2 {
            let canSendScenes = appModel.hasReachablePairedUnit
            let canAllOff = appModel.anyPairedUnitPoweredOn

            HStack(spacing: 6) {
                quickPillButton(
                    title: L10n.string("quick.all_heat"),
                    symbol: "flame.fill",
                    tint: .orange,
                    isDisabled: !canSendScenes,
                    hint: L10n.string("hint.quick.all_heat")
                ) {
                    Task { await appModel.applyQuickScene(mode: .heat) }
                }

                quickPillButton(
                    title: L10n.string("quick.all_cool"),
                    symbol: "snowflake",
                    tint: .blue,
                    isDisabled: !canSendScenes,
                    hint: L10n.string("hint.quick.all_cool")
                ) {
                    Task { await appModel.applyQuickScene(mode: .cool) }
                }

                quickPillButton(
                    title: L10n.string("quick.all_fan"),
                    symbol: "fanblades.fill",
                    tint: .mint,
                    isDisabled: !canSendScenes,
                    hint: L10n.string("hint.quick.all_fan")
                ) {
                    Task { await appModel.applyQuickScene(mode: .fan) }
                }

                quickPillButton(
                    title: L10n.string("quick.all_off"),
                    symbol: "power",
                    tint: .secondary,
                    isDisabled: !canAllOff,
                    hint: canAllOff
                        ? L10n.string("hint.quick.all_off")
                        : L10n.string("hint.quick.all_off_disabled")
                ) {
                    if appModel.pairedUnitsPoweredOnCount >= 2 {
                        popoverState.showingAllOffConfirmation = true
                    } else {
                        appModel.turnAllOff()
                    }
                }
            }
        } else if appModel.units.count == 1, let onlyUnit = appModel.units.first {
            let onlyState = appModel.unitStates[onlyUnit.id]
            let canControl = onlyState?.isReachable == true && onlyState?.snapshot?.isPaired == true
            let isOn = canControl && (onlyState?.displayedState?.power == true)
            let faultReason = onlyState?.displayedState?.activeHardwareFaultCode.map {
                L10n.format("safety.hardware_fault_blocked", $0)
            }
            let heatConflict = appModel.modeConflictReason(for: onlyUnit.id, candidate: .heat)
            let coolConflict = appModel.modeConflictReason(for: onlyUnit.id, candidate: .cool)
            let quietTargetMode: ACMode = (onlyState?.displayedState?.mode == .dry)
                ? .cool
                : (onlyState?.displayedState?.mode ?? .cool)
            let quietConflict = appModel.modeConflictReason(for: onlyUnit.id, candidate: quietTargetMode)

            let comfortHeatTitle = DisplayFormatters.adaptLocalizedTemperatureProse(
                L10n.string("quick.comfort_heat"),
                locale: appModel.effectiveLocale,
                unit: appModel.temperatureUnit
            )
            let comfortHeatHint = DisplayFormatters.adaptLocalizedTemperatureProse(
                L10n.string("hint.quick.comfort_heat"),
                locale: appModel.effectiveLocale,
                unit: appModel.temperatureUnit
            )
            let comfortCoolTitle = DisplayFormatters.adaptLocalizedTemperatureProse(
                L10n.string("quick.comfort_cool"),
                locale: appModel.effectiveLocale,
                unit: appModel.temperatureUnit
            )
            let comfortCoolHint = DisplayFormatters.adaptLocalizedTemperatureProse(
                L10n.string("hint.quick.comfort_cool"),
                locale: appModel.effectiveLocale,
                unit: appModel.temperatureUnit
            )

            HStack(spacing: 6) {
                quickPillButton(
                    title: comfortHeatTitle,
                    symbol: "flame.fill",
                    tint: .orange,
                    isDisabled: !canControl || faultReason != nil || heatConflict != nil,
                    hint: faultReason ?? heatConflict ?? (canControl ? comfortHeatHint : L10n.string("hint.quick.unavailable"))
                ) {
                    appModel.applySingleUnitPreset(unitID: onlyUnit.id, power: true, mode: .heat, presetTemp: 22.0)
                }

                quickPillButton(
                    title: comfortCoolTitle,
                    symbol: "snowflake",
                    tint: .blue,
                    isDisabled: !canControl || faultReason != nil || coolConflict != nil,
                    hint: faultReason ?? coolConflict ?? (canControl ? comfortCoolHint : L10n.string("hint.quick.unavailable"))
                ) {
                    appModel.applySingleUnitPreset(unitID: onlyUnit.id, power: true, mode: .cool, presetTemp: 23.0)
                }

                quickPillButton(
                    title: L10n.string("quick.night_quiet"),
                    symbol: "moon.fill",
                    tint: .indigo,
                    isDisabled: !canControl || faultReason != nil || quietConflict != nil,
                    hint: faultReason ?? quietConflict ?? (canControl ? L10n.string("hint.quick.night_quiet") : L10n.string("hint.quick.unavailable"))
                ) {
                    let switchMode: ACMode? = (onlyState?.displayedState?.mode == .dry) ? .cool : nil
                    appModel.applySingleUnitPreset(unitID: onlyUnit.id, power: true, mode: switchMode, airFlow: .quiet, entrust: false)
                }

                quickPillButton(
                    title: L10n.string("quick.off"),
                    symbol: "power",
                    tint: .secondary,
                    isDisabled: !isOn,
                    hint: isOn ? L10n.string("hint.quick.off") : L10n.string("hint.quick.all_off_disabled")
                ) {
                    appModel.applySingleUnitPreset(unitID: onlyUnit.id, power: false)
                }
            }
        }
    }

    private func quickPillButton(
        title: String,
        symbol: String,
        tint: Color,
        isDisabled: Bool,
        hint: String,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 4) {
                Image(systemName: symbol)
                    .font(.caption2)
                    .foregroundStyle(isDisabled ? .secondary : tint)
                Text(title)
                    .font(.caption2.weight(.medium))
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }
            .frame(maxWidth: .infinity, minHeight: 26)
            .padding(.horizontal, 6)
            .background(RoundedRectangle(cornerRadius: 7).fill(Color.primary.opacity(0.055)))
            .overlay(RoundedRectangle(cornerRadius: 7).stroke(Color.primary.opacity(0.08), lineWidth: 1))
        }
        .buttonStyle(.plain)
        .disabled(isDisabled)
        .opacity(isDisabled ? 0.45 : 1.0)
        .hoverHint(hint)
    }

    private func relativeUpdatedText(now: Date) -> String {
        guard let last = appModel.lastGlobalRefresh else {
            return L10n.string("popover.syncing")
        }
        let seconds = max(0, Int(now.timeIntervalSince(last)))
        if seconds < 5 {
            return L10n.string("popover.updated_now")
        }
        return L10n.format("popover.updated_ago", seconds)
    }
}
