// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// DashboardWindowView.swift — Responsive Desktop Dashboard & First-Run Flow
//
// Adapts automatically to 0, 1, 2, or 3+ configured units:
//   - Malformed config.json guard: prominent error card with Open/Reload.
//   - Pending unverified DHCP IP changes (``): explicit approval banners.
//   - 0 units: localized onboarding with live hybrid discovery, editable room
//     names, outdoor-group picker, manual add sheet, and explicit config import.
//   - 1 unit: Tightly fitted single card with symmetrical 16 pt margins (480 pt default); hides "All Off".
//   - 2 units: Top-aligned 2-column HStack (16 pt outer padding + 16 pt gap; 880 pt default).
//   - 3+ units: Scrollable 2-column LazyVGrid (16 pt margins & gap).
// ============================================================================

import AppKit
import PolarBarCore
import SwiftUI
import UniformTypeIdentifiers

private struct DashboardContentHeightKey: PreferenceKey {
    static var defaultValue: CGFloat = 0

    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        value = max(value, nextValue())
    }
}

private final class DashboardUIState: ObservableObject {
    @Published var showingAllOffConfirmation = false
    @Published var showingManualAddSheet = false
    @Published var onboardingNames: [String: String] = [:]
    @Published var onboardingGroups: [String: String] = [:]
    @Published var onboardingCustomGroups: [String: String] = [:]
    @Published var importErrorBanner: String?
    @Published var measuredContentHeight: CGFloat? = nil
    @Published var maxVisibleContentHeight: CGFloat = 900
    @Published var louversExpandedByUnitID: [UUID: Bool] = [:]

    func louversBinding(for unitID: UUID, totalUnitCount: Int) -> Binding<Bool> {
        Binding(
            get: { [weak self] in
                self?.louversExpandedByUnitID[unitID] ?? (totalUnitCount <= 2)
            },
            set: { [weak self] newValue in
                self?.louversExpandedByUnitID[unitID] = newValue
            }
        )
    }
}

/// Primary desktop window displaying all configured AC units and onboarding.
public struct DashboardWindowView: View {
    @ObservedObject public var appModel: AppModel
    @StateObject private var uiState = DashboardUIState()
    @Environment(\.openWindow) private var openWindow

    public init(appModel: AppModel) {
        self.appModel = appModel
    }

    public var body: some View {
        Group {
            if appModel.requiresRiskDisclaimerAcceptance {
                RiskDisclaimerGateView(appModel: appModel)
            } else if let configError = appModel.configLoadError {
                malformedConfigView(errorMessage: configError)
            } else if appModel.units.isEmpty {
                onboardingView
            } else {
                unitGridView
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .background(Color(nsColor: .windowBackgroundColor))
        .background(
            DashboardWindowSizer(
                unitCount: appModel.units.count,
                isOnboardingOrError: appModel.requiresRiskDisclaimerAcceptance || appModel.units.isEmpty || appModel.configLoadError != nil,
                measuredContentHeight: uiState.measuredContentHeight,
                onMaxVisibleContentHeight: { [weak uiState] maxH in
                    guard let uiState else { return }
                    if abs(uiState.maxVisibleContentHeight - maxH) > 1.0 {
                        uiState.maxVisibleContentHeight = maxH
                    }
                }
            )
        )
        .navigationTitle(L10n.appTitle)
        .environment(\.locale, appModel.effectiveLocale)
        .toolbar {
            ToolbarItemGroup(placement: .automatic) {
                if !appModel.requiresRiskDisclaimerAcceptance {
                    Button {
                        Task { await appModel.refreshAll() }
                    } label: {
                        Label(L10n.string("toolbar.refresh_all"), systemImage: "arrow.clockwise")
                    }
                    .toolbarHoverHint(L10n.string("hint.toolbar.refresh_all"))

                    let switchableGroups = appModel.switchableActiveGroupIDs()
                    if !switchableGroups.isEmpty {
                        Menu {
                            ForEach(switchableGroups, id: \.self) { groupID in
                                let activeMode = appModel.activeGroupMode(for: groupID)
                                Section("\(L10n.string("details.group")): \(groupID)") {
                                    ForEach(ACMode.uiOrder.filter { $0 != .auto }) { mode in
                                        let isAlreadyActive = (activeMode == mode)
                                        Button {
                                            Task { await appModel.switchActiveGroupMode(groupID: groupID, to: mode) }
                                        } label: {
                                            if isAlreadyActive {
                                                Label(mode.localizedName, systemImage: "checkmark")
                                            } else {
                                                Text(mode.localizedName)
                                            }
                                        }
                                        .disabled(isAlreadyActive)
                                    }
                                }
                            }
                        } label: {
                            Label(L10n.string("toolbar.group_mode"), systemImage: "rectangle.3.group")
                        }
                        .toolbarHoverHint(L10n.string("hint.toolbar.group_mode"))
                    }

                    if appModel.units.count >= 2 {
                        Button {
                            if appModel.pairedUnitsPoweredOnCount >= 2 {
                                uiState.showingAllOffConfirmation = true
                            } else {
                                appModel.turnAllOff()
                            }
                        } label: {
                            Label(
                                appModel.pairedUnitsPoweredOnCount >= 2
                                    ? L10n.string("toolbar.all_off_confirm")
                                    : L10n.string("toolbar.all_off"),
                                systemImage: "power"
                            )
                        }
                        .disabled(!appModel.anyPairedUnitPoweredOn)
                        .toolbarHoverHint(
                            appModel.anyPairedUnitPoweredOn
                                ? L10n.string("hint.toolbar.all_off")
                                : L10n.string("hint.toolbar.all_off_disabled")
                        )
                    }

                    #if DEBUG
                    Button {
                        appModel.presentWindow(id: "diagnostics", using: openWindow)
                    } label: {
                        Label(L10n.string("toolbar.debug_logs"), systemImage: "ladybug")
                    }
                    .toolbarHoverHint(L10n.string("hint.toolbar.diagnostics"))
                    #endif

                    Button {
                        appModel.presentWindow(id: "settings", using: openWindow)
                    } label: {
                        Label(L10n.string("toolbar.settings"), systemImage: "gearshape")
                    }
                    .toolbarHoverHint(L10n.string("hint.toolbar.settings"))
                }
            }
        }
        .confirmationDialog(
            L10n.string("toolbar.all_off_confirm_title"),
            isPresented: $uiState.showingAllOffConfirmation,
            titleVisibility: .visible
        ) {
            Button(L10n.string("toolbar.all_off"), role: .destructive) {
                appModel.turnAllOff()
            }
        }
        .sheet(isPresented: $uiState.showingManualAddSheet) {
            UnitEditorSheet(appModel: appModel)
        }
    }

    private func malformedConfigView(errorMessage: String) -> some View {
        VStack(spacing: 16) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 40))
                .foregroundStyle(.orange)

            Text(L10n.string("config.error_title"))
                .font(.title2.weight(.semibold))

            Text(errorMessage)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .textSelection(.enabled)
                .frame(maxWidth: 560)

            HStack(spacing: 12) {
                Button(L10n.string("config.open_file")) {
                    appModel.openConfigFile()
                }
                .buttonStyle(.borderedProminent)
                .hoverHint(L10n.string("hint.config.open_file"))

                Button(L10n.string("config.reload")) {
                    appModel.reloadConfigFromDisk()
                }
                .buttonStyle(.bordered)
                .hoverHint(L10n.string("hint.config.reload"))
            }
        }
        .padding(32)
    }

    private var onboardingView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(L10n.string("onboarding.welcome"))
                        .font(.title.weight(.semibold))
                    Text(L10n.string("onboarding.subtitle"))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }

                HStack(spacing: 10) {
                    if appModel.isScanningNetwork {
                        ProgressView().controlSize(.small)
                        Text(L10n.string("onboarding.searching"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .hoverHint(L10n.string("hint.onboarding.scan"))
                    } else {
                        Button {
                            appModel.startNetworkDiscovery()
                        } label: {
                            Label(L10n.string("onboarding.scan_again"), systemImage: "dot.radiowaves.left.and.right")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!appModel.isCustomDiscoverySubnetValid)
                        .hoverHint(L10n.string("hint.onboarding.scan"))
                    }

                    Spacer()

                    Button(L10n.string("onboarding.add_manual")) {
                        uiState.showingManualAddSheet = true
                    }
                    .hoverHint(L10n.string("hint.onboarding.add_manual"))

                    Button(L10n.string("settings.import_config")) {
                        importConfigViaPanel()
                    }
                    .hoverHint(L10n.string("hint.settings.import_config"))

                    Button(L10n.string("onboarding.open_config")) {
                        appModel.openConfigFile()
                    }
                    .hoverHint(L10n.string("hint.onboarding.open_config"))
                }

                TextField(
                    L10n.string("discovery.custom_subnet_placeholder"),
                    text: $appModel.customDiscoverySubnet
                )
                .textFieldStyle(.roundedBorder)
                .hoverHint(L10n.string("hint.discovery.custom_subnet"))

                if !appModel.isCustomDiscoverySubnetValid {
                    Text(L10n.string("discovery.custom_subnet_invalid"))
                        .font(.caption)
                        .foregroundStyle(.red)
                }

                if let importErr = uiState.importErrorBanner {
                    HStack(spacing: 8) {
                        Text(importErr)
                            .font(.caption)
                            .foregroundStyle(.red)
                        Spacer()
                        Button {
                            uiState.importErrorBanner = nil
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.borderless)
                        .hoverHint(L10n.string("hint.dismiss_banner"))
                    }
                }

                if !appModel.discoveredUnits.isEmpty {
                    Text(L10n.string("onboarding.group_help"))
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    VStack(spacing: 10) {
                        ForEach(appModel.discoveredUnits) { device in
                            onboardingDeviceRow(device)
                        }
                    }
                }
            }
            .padding(28)
            .frame(maxWidth: 680)
        }
        .frame(maxWidth: .infinity)
    }

    private func onboardingDeviceRow(_ device: DiscoveredDevice) -> some View {
        let nameBinding = Binding<String>(
            get: { uiState.onboardingNames[device.id] ?? device.name },
            set: { uiState.onboardingNames[device.id] = $0 }
        )
        let groupChoice = uiState.onboardingGroups[device.id] ?? "standalone"
        let groupBinding = Binding<String>(
            get: { uiState.onboardingGroups[device.id] ?? "standalone" },
            set: { uiState.onboardingGroups[device.id] = $0 }
        )
        let customGroupBinding = Binding<String>(
            get: { uiState.onboardingCustomGroups[device.id] ?? "" },
            set: { uiState.onboardingCustomGroups[device.id] = $0 }
        )
        let customTag = "__custom__"

        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                TextField(L10n.string("onboarding.room_placeholder"), text: nameBinding)
                    .textFieldStyle(.roundedBorder)
                    .hoverHint(L10n.string("hint.onboarding.room_name"))

                HStack(spacing: 8) {
                    Text(verbatim: DisplayFormatters.endpoint(scheme: device.scheme, host: device.host, port: device.port))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    if device.scheme == "http" {
                        Text(L10n.string("settings.discovery.http_badge"))
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.orange)
                    }
                    Text(verbatim: "ID: \(device.airconId)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }

            VStack(alignment: .trailing, spacing: 4) {
                Picker(L10n.string("onboarding.group_label"), selection: groupBinding) {
                    ForEach(appModel.availableOutdoorGroups, id: \.self) { gid in
                        if gid == "main" {
                            Text(L10n.string("onboarding.group_main")).tag(gid)
                        } else if gid == "standalone" {
                            Text(L10n.string("onboarding.group_standalone")).tag(gid)
                        } else {
                            Text(gid).tag(gid)
                        }
                    }
                    Text(L10n.string("editor.group.custom_option")).tag(customTag)
                }
                .frame(width: 150)
                .hoverHint(L10n.string("hint.editor.group_custom"))

                if groupChoice == customTag {
                    TextField(L10n.string("editor.group.custom_placeholder"), text: customGroupBinding)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 150)
                }
            }

            Button(L10n.string("onboarding.add")) {
                let chosenName = (uiState.onboardingNames[device.id] ?? device.name)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                let rawGroup = (groupChoice == customTag)
                    ? (uiState.onboardingCustomGroups[device.id] ?? "")
                    : groupChoice
                let sanitizedGroup = EndpointSecurityValidator.sanitizeDisplayLabel(rawGroup)
                let config = ACUnitConfig(
                    name: chosenName.isEmpty ? device.name : chosenName,
                    host: device.host,
                    port: device.port,
                    scheme: device.scheme,
                    airconId: device.airconId,
                    outdoorGroupID: sanitizedGroup.isEmpty ? "standalone" : sanitizedGroup
                )
                _ = appModel.addDiscoveredUnit(config, tlsFingerprint: device.tlsFingerprint)
            }
            .buttonStyle(.borderedProminent)
            .hoverHint(L10n.string("hint.onboarding.add"))
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.primary.opacity(0.08), lineWidth: 1))
    }

    private var unitCardsContent: some View {
        VStack(spacing: DashboardLayoutMetrics.interCardSpacing) {
            if let recoveryNotice = appModel.identityRecoveryNotice {
                HStack(spacing: 10) {
                    Image(systemName: "key.fill")
                        .foregroundStyle(.orange)
                    Text(recoveryNotice)
                        .font(.subheadline)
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
                .padding(12)
                .background(RoundedRectangle(cornerRadius: 10).fill(Color.orange.opacity(0.12)))
            }

            if let removed = appModel.recentlyRemovedUnit {
                HStack(spacing: 10) {
                    Text(L10n.format("unit.removed_undo", removed.name))
                        .font(.subheadline)
                    Spacer()
                    Button(L10n.string("action.undo")) {
                        appModel.undoLastRemovedUnit()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .hoverHint(L10n.string("hint.undo_removed"))
                }
                .padding(12)
                .background(RoundedRectangle(cornerRadius: 10).fill(Color.accentColor.opacity(0.12)))
            }

            if let identified = appModel.activeHomeKitIdentify {
                HStack(spacing: 10) {
                    Image(systemName: "wave.3.right.circle.fill")
                        .font(.title3)
                        .foregroundStyle(.blue)
                    Text(L10n.format("homekit.identify.active_banner", identified.name))
                        .font(.subheadline.weight(.semibold))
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
                .padding(12)
                .background(RoundedRectangle(cornerRadius: 10).fill(Color.blue.opacity(0.13)))
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.blue.opacity(0.45), lineWidth: 1.5))
            }

            ForEach(Array(appModel.pendingHostChanges.values)) { pending in
                HStack(spacing: 10) {
                    Image(systemName: pending.tlsFingerprintMismatch ? "exclamationmark.shield.fill" : "network.badge.shield.half.filled")
                        .foregroundStyle(pending.tlsFingerprintMismatch ? .red : .orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(L10n.format("dhcp.pending_banner", pending.unitName, pending.oldHost, pending.newHost))
                            .font(.subheadline)
                        if pending.tlsFingerprintMismatch,
                           let exp = pending.expectedFingerprintPrefix,
                           let act = pending.actualFingerprintPrefix {
                            Text(L10n.format("dhcp.cert_mismatch_warning", exp, act))
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.red)
                        }
                    }
                    Spacer()
                    Button(L10n.string("dhcp.apply")) {
                        Task { await appModel.approvePendingHostChange(for: pending.unitID) }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .hoverHint(L10n.string("hint.dhcp.apply"))

                    Button(L10n.string("dhcp.dismiss")) {
                        appModel.dismissPendingHostChange(for: pending.unitID)
                    }
                    .controlSize(.small)
                    .hoverHint(L10n.string("hint.dhcp.dismiss"))
                }
                .padding(12)
                .background(RoundedRectangle(cornerRadius: 10).fill((pending.tlsFingerprintMismatch ? Color.red : Color.orange).opacity(0.12)))
                .overlay(RoundedRectangle(cornerRadius: 10).stroke((pending.tlsFingerprintMismatch ? Color.red : Color.orange).opacity(0.35), lineWidth: 1))
            }

            if appModel.units.count == 1, let onlyUnit = appModel.units.first {
                let st = appModel.unitStates[onlyUnit.id] ?? UnitViewState(config: onlyUnit)
                let isIdentified = (appModel.activeHomeKitIdentify?.unitID == onlyUnit.id)
                UnitDetailCardView(
                    unitState: st,
                    totalUnitCount: 1,
                    appModel: appModel,
                    louversExpandedBinding: uiState.louversBinding(for: onlyUnit.id, totalUnitCount: 1)
                )
                    .overlay(
                        RoundedRectangle(cornerRadius: 14)
                            .stroke(isIdentified ? Color.blue : Color.clear, lineWidth: 2.5)
                    )
                    .frame(
                        minWidth: DashboardLayoutMetrics.minCardWidth,
                        idealWidth: 448,
                        maxWidth: .infinity
                    )
            } else if appModel.units.count == 2 {
                HStack(alignment: .top, spacing: DashboardLayoutMetrics.interCardSpacing) {
                    ForEach(appModel.units) { unit in
                        let st = appModel.unitStates[unit.id] ?? UnitViewState(config: unit)
                        let isIdentified = (appModel.activeHomeKitIdentify?.unitID == unit.id)
                        UnitDetailCardView(
                            unitState: st,
                            totalUnitCount: 2,
                            appModel: appModel,
                            louversExpandedBinding: uiState.louversBinding(for: unit.id, totalUnitCount: 2)
                        )
                            .overlay(
                                RoundedRectangle(cornerRadius: 14)
                                    .stroke(isIdentified ? Color.blue : Color.clear, lineWidth: 2.5)
                            )
                            .frame(
                                minWidth: DashboardLayoutMetrics.minCardWidth,
                                idealWidth: 416,
                                maxWidth: .infinity
                            )
                    }
                }
            } else {
                let twoCols = [
                    GridItem(.flexible(minimum: DashboardLayoutMetrics.minCardWidth, maximum: .infinity), spacing: DashboardLayoutMetrics.interCardSpacing, alignment: .top),
                    GridItem(.flexible(minimum: DashboardLayoutMetrics.minCardWidth, maximum: .infinity), spacing: DashboardLayoutMetrics.interCardSpacing, alignment: .top)
                ]
                LazyVGrid(columns: twoCols, spacing: DashboardLayoutMetrics.interCardSpacing) {
                    ForEach(appModel.units) { unit in
                        let st = appModel.unitStates[unit.id] ?? UnitViewState(config: unit)
                        let isIdentified = (appModel.activeHomeKitIdentify?.unitID == unit.id)
                        UnitDetailCardView(
                            unitState: st,
                            totalUnitCount: appModel.units.count,
                            appModel: appModel,
                            louversExpandedBinding: uiState.louversBinding(for: unit.id, totalUnitCount: appModel.units.count)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 14)
                                .stroke(isIdentified ? Color.blue : Color.clear, lineWidth: 2.5)
                        )
                    }
                }
            }
        }
        // Symmetrical 16 pt outer padding on all 4 sides matches the 16 pt inter-card gap.
        .padding(DashboardLayoutMetrics.outerPadding)
        .background(
            GeometryReader { proxy in
                Color.clear
                    .preference(key: DashboardContentHeightKey.self, value: proxy.size.height)
            }
        )
    }

    @ViewBuilder
    private var unitGridView: some View {
        let shouldScroll = DashboardLayoutMetrics.usesScrollContainer(
            forUnitCount: appModel.units.count,
            measuredContentHeight: uiState.measuredContentHeight ?? 0,
            maxVisibleContentHeight: uiState.maxVisibleContentHeight
        )

        Group {
            if shouldScroll {
                ScrollView {
                    unitCardsContent
                }
            } else {
                unitCardsContent
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .onPreferenceChange(DashboardContentHeightKey.self) { height in
            guard height > 1 else { return }
            if abs((uiState.measuredContentHeight ?? 0) - height) > 0.5 {
                uiState.measuredContentHeight = height
            }
        }
    }

    private func importConfigViaPanel() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.resolvesAliases = false
        if panel.runModal() == .OK, let selectedURL = panel.url {
            do {
                try appModel.importConfig(from: selectedURL)
                uiState.importErrorBanner = nil
            } catch {
                uiState.importErrorBanner = error.localizedDescription
            }
        }
    }
}
