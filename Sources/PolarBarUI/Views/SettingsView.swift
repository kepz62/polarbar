// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// SettingsView.swift — Unified 3-Tab Settings Window (`⌘,`)
//
// Fully localized 3-tab Settings window (`620×560`) with security/safety UX:
//   1. Geräte / Units: Safe delete confirmation ("Entkoppeln & Entfernen" to
//      prevent hardware 4-slot leaks, ), pending DHCP IP change approvals
//, hybrid LAN discovery, and explicit config import/open/reveal.
//   2. Allgemein / General: Live language switcher, menu bar temps, polling, Dock.
//   3. Kopplung & Diagnose / Pairing & Diagnostics: Redacted identity display,
//      mutually exclusive Pair/Unpair, "Neues Gerätezertifikat vertrauen…",
//      accurate Cloud + Local 4-slot inspector, and Debug Console / Wire log.
// ============================================================================

import AppKit
import PolarBarCore
import SwiftUI
import UniformTypeIdentifiers

private final class SettingsUIState: ObservableObject {
    @Published var selectedTab: SettingsTabID = .units
    @Published var showingAddSheet = false
    @Published var prefillDiscoveryDevice: DiscoveredDevice?
    @Published var editingUnit: ACUnitConfig?
    @Published var pendingUnpairUnit: ACUnitConfig?
    @Published var pendingRemoveUnit: ACUnitConfig?
    @Published var pendingTrustCertUnit: ACUnitConfig?
    @Published var showingUnpairAllConfirmation = false
    @Published var isUnpairingAll = false
    @Published var importErrorBanner: String?
}

private struct SlotDisplayEntry {
    let text: String
    let isThisMac: Bool
    let isCloud: Bool
    let isEmpty: Bool
}

/// Unified settings window hosted under scene ID `"settings"` (`⌘,`).
public struct SettingsView: View {
    @ObservedObject public var appModel: AppModel
    @StateObject private var uiState = SettingsUIState()
    @Environment(\.openWindow) private var openWindow

    public init(appModel: AppModel) {
        self.appModel = appModel
    }

    public var body: some View {
        Group {
            if appModel.requiresRiskDisclaimerAcceptance {
                RiskDisclaimerGateView(appModel: appModel)
            } else {
                settingsTabsContent
            }
        }
        .navigationTitle(L10n.settingsTitle)
        .environment(\.locale, appModel.effectiveLocale)
        .onAppear {
            consumeRequestedSettingsTabIfNeeded()
        }
        .onChange(of: appModel.requestedSettingsTab) { _, _ in
            consumeRequestedSettingsTabIfNeeded()
        }
    }

    private func consumeRequestedSettingsTabIfNeeded() {
        if let requested = appModel.requestedSettingsTab {
            uiState.selectedTab = requested
            appModel.requestedSettingsTab = nil
        }
    }

    private var settingsTabsContent: some View {
        TabView(selection: $uiState.selectedTab) {
            unitsTab
                .tabItem {
                    Label(L10n.string("settings.tab.units"), systemImage: "air.conditioner.horizontal")
                }
                .tag(SettingsTabID.units)

            generalTab
                .tabItem {
                    Label(L10n.string("settings.tab.general"), systemImage: "slider.horizontal.3")
                }
                .tag(SettingsTabID.general)

            pairingTab
                .tabItem {
                    Label(L10n.string("settings.tab.pairing"), systemImage: "lock.shield")
                }
                .tag(SettingsTabID.pairing)

            HomeKitSettingsTabView(appModel: appModel)
                .tabItem {
                    Label(L10n.string("settings.tab.homekit"), systemImage: "homekit")
                }
                .tag(SettingsTabID.homeKit)

            aboutTab
                .tabItem {
                    Label(L10n.string("settings.tab.about"), systemImage: "info.circle")
                }
                .tag(SettingsTabID.about)
        }
        .padding(16)
        .sheet(isPresented: $uiState.showingAddSheet) {
            UnitEditorSheet(appModel: appModel)
        }
        .sheet(item: $uiState.prefillDiscoveryDevice) { discovered in
            UnitEditorSheet(appModel: appModel, prefill: discovered)
        }
        .sheet(item: $uiState.editingUnit) { unit in
            UnitEditorSheet(appModel: appModel, editing: unit)
        }
        .confirmationDialog(
            L10n.string("pairing.unpair_confirm_title"),
            isPresented: Binding(
                get: { uiState.pendingUnpairUnit != nil },
                set: { if !$0 { uiState.pendingUnpairUnit = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let target = uiState.pendingUnpairUnit {
                Button(L10n.string("pairing.unpair"), role: .destructive) {
                    Task { await appModel.unpairUnit(target.id) }
                    uiState.pendingUnpairUnit = nil
                }
            }
        } message: {
            if let target = uiState.pendingUnpairUnit {
                Text(L10n.format("pairing.unpair_confirm_message", target.name))
            }
        }
        .confirmationDialog(
            L10n.string("settings.units.delete_title"),
            isPresented: Binding(
                get: { uiState.pendingRemoveUnit != nil },
                set: { if !$0 { uiState.pendingRemoveUnit = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let target = uiState.pendingRemoveUnit {
                let st = appModel.unitStates[target.id]
                let isSharedSlot = (st?.snapshot?.usesSharedAccountSlot == true) || appModel.isSharedSlotUnit(target.airconId)
                let canUnpairFirst = (st?.snapshot?.isPaired == true && st?.isReachable == true)
                    || (isSharedSlot && appModel.isAirconIdLocallyPaired(target.airconId))
                if canUnpairFirst {
                    Button(L10n.string("settings.units.unpair_and_remove"), role: .destructive) {
                        Task { _ = await appModel.unpairAndRemoveUnit(target.id) }
                        uiState.pendingRemoveUnit = nil
                    }
                }
                Button(L10n.string("settings.units.remove_only"), role: canUnpairFirst ? nil : .destructive) {
                    appModel.removeUnit(target.id)
                    uiState.pendingRemoveUnit = nil
                }
            }
        } message: {
            if let target = uiState.pendingRemoveUnit {
                let st = appModel.unitStates[target.id]
                let isSharedSlot = (st?.snapshot?.usesSharedAccountSlot == true) || appModel.isSharedSlotUnit(target.airconId)
                if isSharedSlot {
                    if (st?.snapshot?.isPaired == true) || appModel.isAirconIdLocallyPaired(target.airconId) {
                        Text(L10n.format("settings.units.delete_shared_slot_message", target.name))
                    } else {
                        Text(L10n.format("settings.units.delete_confirm_generic", target.name))
                    }
                } else if st?.snapshot?.isPaired == true && st?.isReachable == true {
                    Text(L10n.format("settings.units.delete_message", target.name))
                } else if appModel.isAirconIdLocallyPaired(target.airconId) {
                    Text(L10n.format("settings.units.delete_offline_paired_message", target.name))
                } else {
                    Text(L10n.format("settings.units.delete_confirm_generic", target.name))
                }
            }
        }
        .confirmationDialog(
            L10n.string("settings.units.unpair_failed_title"),
            isPresented: Binding(
                get: { appModel.failedUnpairRemovalUnit != nil },
                set: { if !$0 { appModel.dismissFailedUnpairRemovalUnit() } }
            ),
            titleVisibility: .visible
        ) {
            if let target = appModel.failedUnpairRemovalUnit {
                Button(L10n.string("settings.units.force_remove"), role: .destructive) {
                    appModel.removeUnit(target.id)
                    appModel.dismissFailedUnpairRemovalUnit()
                }
            }
        } message: {
            if let target = appModel.failedUnpairRemovalUnit {
                Text(L10n.format("settings.units.unpair_failed_message", target.name))
            }
        }
        .confirmationDialog(
            L10n.string("settings.tls.trust_title"),
            isPresented: Binding(
                get: { uiState.pendingTrustCertUnit != nil },
                set: { if !$0 { uiState.pendingTrustCertUnit = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let target = uiState.pendingTrustCertUnit {
                Button(L10n.string("settings.tls.trust_confirm"), role: .destructive) {
                    Task { await appModel.trustNewCertificate(for: target.id) }
                    uiState.pendingTrustCertUnit = nil
                }
            }
        } message: {
            if let target = uiState.pendingTrustCertUnit {
                Text(L10n.format("settings.tls.trust_message", target.name))
            }
        }
        .confirmationDialog(
            L10n.string("pairing.unpair_all_confirm_title"),
            isPresented: $uiState.showingUnpairAllConfirmation,
            titleVisibility: .visible
        ) {
            Button(L10n.string("pairing.unpair_all_button"), role: .destructive) {
                Task {
                    uiState.isUnpairingAll = true
                    defer { uiState.isUnpairingAll = false }
                    _ = await appModel.unpairAllUnits()
                }
            }
        } message: {
            Text(L10n.string("pairing.unpair_all_confirm_message"))
        }
        .onDisappear {
            appModel.stopNetworkDiscovery(origin: .settings)
        }
    }

    // MARK: - Tab 1: Units & config.json

    private var unitsTab: some View {
        Form {
            if let recoveryNotice = appModel.identityRecoveryNotice {
                Section {
                    HStack(spacing: 8) {
                        Image(systemName: "key.fill")
                            .foregroundStyle(.orange)
                        Text(recoveryNotice)
                            .font(.caption)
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
                }
            }

            if let removed = appModel.recentlyRemovedUnit {
                Section {
                    HStack(spacing: 8) {
                        Text(L10n.format("unit.removed_undo", removed.name))
                            .font(.caption)
                        Spacer()
                        Button(L10n.string("action.undo")) {
                            appModel.undoLastRemovedUnit()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .hoverHint(L10n.string("hint.undo_removed"))
                    }
                }
            }

            if let configError = appModel.configLoadError {
                Section(L10n.string("config.error_title")) {
                    Text(configError)
                        .font(.caption.monospaced())
                        .foregroundStyle(.red)
                    HStack {
                        Button(L10n.string("config.open_file")) { appModel.openConfigFile() }
                            .hoverHint(L10n.string("hint.config.open_file"))
                        Button(L10n.string("config.reload")) { appModel.reloadConfigFromDisk() }
                            .hoverHint(L10n.string("hint.config.reload"))
                    }
                }
            }

            if !appModel.pendingHostChanges.isEmpty {
                Section(L10n.string("settings.tab.units")) {
                    ForEach(Array(appModel.pendingHostChanges.values)) { pending in
                        HStack(spacing: 8) {
                            Image(systemName: pending.tlsFingerprintMismatch ? "exclamationmark.shield.fill" : "network.badge.shield.half.filled")
                                .foregroundStyle(pending.tlsFingerprintMismatch ? .red : .orange)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(L10n.format("dhcp.pending_banner", pending.unitName, pending.oldHost, pending.newHost))
                                    .font(.caption)
                                if pending.tlsFingerprintMismatch,
                                   let exp = pending.expectedFingerprintPrefix,
                                   let act = pending.actualFingerprintPrefix {
                                    Text(L10n.format("dhcp.cert_mismatch_warning", exp, act))
                                        .font(.caption2.weight(.semibold))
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
                    }
                }
            }

            Section(L10n.string("settings.tab.units")) {
                if appModel.units.isEmpty {
                    Text(L10n.string("settings.units.empty"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(appModel.units) { unit in
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(unit.name)
                                    .font(.subheadline.weight(.medium))
                                Text(verbatim: "\(DisplayFormatters.endpoint(scheme: unit.scheme, host: unit.host, port: unit.port)) · \(unit.outdoorGroupID)")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            .hoverHint(L10n.string("hint.settings.unit_row"))

                            Spacer()

                            Button(L10n.string("settings.units.edit")) {
                                uiState.editingUnit = unit
                            }
                            .controlSize(.small)
                            .hoverHint(L10n.string("hint.settings.edit_unit"))

                            Button(role: .destructive) {
                                uiState.pendingRemoveUnit = unit
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                            .hoverHint(L10n.string("hint.settings.remove_unit"))
                            .accessibilityLabel(L10n.string("settings.units.remove"))
                        }
                    }
                }

                Button {
                    uiState.showingAddSheet = true
                } label: {
                    Label(L10n.string("onboarding.add_manual"), systemImage: "plus")
                }
                .disabled(appModel.configLoadError != nil)
                .hoverHint(L10n.string("hint.onboarding.add_manual"))
            }

            Section(L10n.string("settings.discovery.section")) {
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

                HStack {
                    if appModel.isScanningNetwork {
                        ProgressView().controlSize(.small)
                        Text(L10n.string("onboarding.searching"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .hoverHint(L10n.string("hint.settings.discovery_scan"))
                        Spacer()
                        Button(L10n.string("settings.discovery.stop")) {
                            appModel.stopNetworkDiscovery(origin: .settings)
                        }
                        .hoverHint(L10n.string("hint.settings.discovery_stop"))
                    } else {
                        Button(L10n.string("onboarding.scan_again")) {
                            appModel.startNetworkDiscovery(origin: .settings)
                        }
                        .disabled(!appModel.isCustomDiscoverySubnetValid)
                        .hoverHint(L10n.string("hint.settings.discovery_scan"))
                        Spacer()
                    }
                }

                ForEach(appModel.discoveredUnits) { discovered in
                    let sameEndpointConfigured = appModel.units.contains {
                        $0.host.caseInsensitiveCompare(discovered.host) == .orderedSame && $0.port == discovered.port
                    }
                    let matchedAirconUnit = appModel.units.first {
                        !discovered.airconId.isEmpty
                            && $0.airconId.caseInsensitiveCompare(discovered.airconId) == .orderedSame
                    }

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(discovered.name)
                                    .font(.subheadline.weight(.medium))
                                if discovered.scheme == "http" {
                                    Text(L10n.string("settings.discovery.http_badge"))
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.orange)
                                }
                            }
                            Text(verbatim: "\(DisplayFormatters.endpoint(scheme: discovered.scheme, host: discovered.host, port: discovered.port)) · ID \(discovered.airconId)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if sameEndpointConfigured {
                            Text(L10n.string("settings.discovery.configured"))
                                .font(.caption)
                                .foregroundStyle(.green)
                                .hoverHint(L10n.string("hint.settings.discovered_configured"))
                        } else if let matchedUnit = matchedAirconUnit {
                            Button(L10n.string("settings.discovery.adopt_ip")) {
                                Task { await appModel.applyDiscoveredHost(discovered, for: matchedUnit.id) }
                            }
                            .controlSize(.small)
                            .buttonStyle(.borderedProminent)
                            .hoverHint(L10n.string("hint.settings.adopt_ip"))
                        } else {
                            Button(L10n.string("onboarding.add")) {
                                uiState.prefillDiscoveryDevice = discovered
                            }
                            .controlSize(.small)
                            .disabled(appModel.configLoadError != nil)
                            .hoverHint(L10n.string("hint.settings.discovered_add"))
                        }
                    }
                }
            }

            Section("config.json") {
                Text(verbatim: appModel.configStore.fileURL.path)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .hoverHint(L10n.string("hint.settings.config_path"))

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

                HStack(spacing: 10) {
                    Button(L10n.string("config.open_file")) { appModel.openConfigFile() }
                        .hoverHint(L10n.string("hint.config.open_file"))
                    Button(L10n.string("config.reveal_finder")) { appModel.revealConfigInFinder() }
                        .hoverHint(L10n.string("hint.config.reveal_finder"))
                    Button(L10n.string("config.reload")) { appModel.reloadConfigFromDisk() }
                        .hoverHint(L10n.string("hint.config.reload"))
                    Button(L10n.string("settings.import_config")) { importConfigViaPanel() }
                        .hoverHint(L10n.string("hint.settings.import_config"))
                }

                if appModel.hasConfigImportBackup {
                    Button(L10n.string("settings.undo_import")) {
                        do {
                            try appModel.undoLastConfigImport()
                            uiState.importErrorBanner = nil
                        } catch {
                            uiState.importErrorBanner = error.localizedDescription
                        }
                    }
                    .controlSize(.small)
                    .hoverHint(L10n.string("hint.settings.undo_import"))
                }
            }
        }
        .formStyle(.grouped)
    }

    // MARK: - Tab 2: General Preferences

    private var generalTab: some View {
        Form {
            Section(L10n.string("settings.tab.general")) {
                Picker(L10n.string("settings.language"), selection: $appModel.language) {
                    Text(L10n.string("settings.language.de")).tag(AppLanguage.de)
                    Text(L10n.string("settings.language.en")).tag(AppLanguage.en)
                    Text(L10n.string("settings.language.ja")).tag(AppLanguage.ja)
                    Text(L10n.string("settings.language.system")).tag(AppLanguage.system)
                }
                .hoverHint(L10n.string("hint.settings.language"))

                Picker(L10n.string("settings.general.temp_unit"), selection: $appModel.temperatureUnit) {
                    Text(L10n.string("settings.general.temp_unit.celsius")).tag(TemperatureDisplayUnit.celsius)
                    Text(L10n.string("settings.general.temp_unit.fahrenheit")).tag(TemperatureDisplayUnit.fahrenheit)
                    Text(L10n.string("settings.general.temp_unit.system")).tag(TemperatureDisplayUnit.system)
                }
                .hoverHint(L10n.string("hint.settings.temp_unit"))

                Picker(L10n.string("settings.general.menubar_style"), selection: $appModel.menuBarStyle) {
                    Text(L10n.string("settings.general.menubar_style.smart")).tag(MenuBarDisplayStyle.smart)
                    Text(L10n.string("settings.general.menubar_style.room_stack")).tag(MenuBarDisplayStyle.roomStack)
                    Text(L10n.string("settings.general.menubar_style.compact_count")).tag(MenuBarDisplayStyle.compactCount)
                    Text(L10n.string("settings.general.menubar_style.icon_only")).tag(MenuBarDisplayStyle.iconOnly)
                }
                .hoverHint(L10n.string("hint.settings.menubar_style"))

                Picker(L10n.string("settings.general.polling_interval"), selection: $appModel.pollingInterval) {
                    Text(L10n.string("settings.general.poll_10s")).tag(10)
                    Text(L10n.string("settings.general.poll_15s")).tag(15)
                    Text(L10n.string("settings.general.poll_30s")).tag(30)
                }
                .hoverHint(L10n.string("hint.settings.polling_interval"))

                Toggle(L10n.string("settings.general.always_dock"), isOn: $appModel.alwaysShowInDock)
                    .hoverHint(L10n.string("hint.settings.always_dock"))
            }
        }
        .formStyle(.grouped)
    }

    // MARK: - Tab 3: Pairing & Diagnostics

    private var pairingTab: some View {
        Form {
            Section(L10n.string("settings.identity.section")) {
                HStack {
                    Text(verbatim: "operatorId:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(verbatim: appModel.maskedCredential(appModel.operatorId))
                        .font(.caption.monospaced())
                    Spacer()
                    Button(L10n.string("settings.identity.copy")) {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(appModel.operatorId, forType: .string)
                    }
                    .controlSize(.mini)
                    .hoverHint(L10n.string("hint.settings.copy_operator_id"))
                }
                .hoverHint(L10n.string("hint.settings.operator_id"))

                HStack {
                    Text(verbatim: "deviceId:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(verbatim: appModel.maskedCredential(appModel.deviceId))
                        .font(.caption.monospaced())
                }
                .hoverHint(L10n.string("hint.settings.device_id"))
            }

            Section(L10n.string("settings.pairing.section")) {
                ForEach(appModel.units) { unit in
                    let st = appModel.unitStates[unit.id] ?? UnitViewState(config: unit)
                    let rowPres = SettingsPairingRowPresentation(unitState: st, language: appModel.language)

                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(unit.name) (\(unit.host))")
                                    .font(.subheadline.weight(.medium))
                                Text("\(rowPres.statusText) · \(rowPres.slotsText)")
                                    .font(.caption)
                                    .foregroundStyle(rowPres.isPaired ? .green : .secondary)
                            }
                            .hoverHint(rowPres.slotsOverviewHint)

                            Spacer()

                            if st.snapshot == nil {
                                Button(L10n.string("popover.menu.refresh")) {
                                    Task { await appModel.refresh(unitID: unit.id) }
                                }
                                .controlSize(.small)
                                .disabled(st.isLoading)
                                .hoverHint(L10n.string("hint.settings.refresh_unit"))
                            }

                            if rowPres.showsPairButton {
                                Button(L10n.pairingPairNow) {
                                    Task { await appModel.pairUnit(unit.id) }
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .disabled(rowPres.pairButtonDisabled)
                                .hoverHint(rowPres.pairButtonHint)
                            }

                            if rowPres.showsUnpairButton {
                                Button(L10n.pairingUnpair, role: .destructive) {
                                    uiState.pendingUnpairUnit = unit
                                }
                                .controlSize(.small)
                                .disabled(rowPres.unpairButtonDisabled)
                                .hoverHint(rowPres.unpairButtonHint)
                            }
                        }

                        let isPinMismatch: Bool = {
                            if case .tlsCertificateMismatch = st.reachabilityIssue { return true }
                            return false
                        }()
                        if unit.scheme == "https" && (appModel.hasStoredTLSPin(for: unit) || isPinMismatch) {
                            HStack {
                                Button(L10n.string("settings.tls.trust_new")) {
                                    uiState.pendingTrustCertUnit = unit
                                }
                                .buttonStyle(.borderless)
                                .font(.caption)
                                .hoverHint(L10n.string("hint.settings.trust_new_cert"))
                                Spacer()
                            }
                        }

                        if st.isSyncing {
                            HStack(spacing: 6) {
                                ProgressView().controlSize(.small)
                                Text(st.statusBanner ?? L10n.string("pairing.in_progress"))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .hoverHint(L10n.string("hint.sync_spinner"))
                        }

                        if let err = st.lastError, !err.isEmpty {
                            Text(err)
                                .font(.caption)
                                .foregroundStyle(.red)
                                .textSelection(.enabled)
                        }

                        if let snapshot = st.snapshot {
                            let slots = slotDescriptions(for: snapshot, unit: unit)
                            if !slots.isEmpty {
                                VStack(alignment: .leading, spacing: 2) {
                                    ForEach(Array(slots.enumerated()), id: \.offset) { index, entry in
                                        Text(L10n.format("slot.line", index + 1, entry.text))
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(entry.isThisMac ? Color.green : Color.secondary)
                                            .textSelection(.enabled)
                                            .hoverHint(
                                                rowPres.slotEntryHint(
                                                    isThisMac: entry.isThisMac,
                                                    isCloud: entry.isCloud,
                                                    isEmpty: entry.isEmpty
                                                )
                                            )
                                    }
                                }
                                .padding(6)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.04)))
                            }
                        }
                    }
                    .padding(.vertical, 2)
                }

                let hasAnyPairedOrTracked = appModel.units.contains { unit in
                    let st = appModel.unitStates[unit.id]
                    return (st?.snapshot?.isPaired == true)
                        || appModel.isAirconIdLocallyPaired(unit.airconId)
                        || (st?.snapshot == nil && unit.airconId.isEmpty)
                }
                if !appModel.units.isEmpty {
                    HStack(spacing: 10) {
                        Button(L10n.string("pairing.unpair_all_button"), role: .destructive) {
                            uiState.showingUnpairAllConfirmation = true
                        }
                        .disabled(!hasAnyPairedOrTracked || uiState.isUnpairingAll)
                        .hoverHint(L10n.string("hint.pairing.unpair_all"))

                        if uiState.isUnpairingAll {
                            ProgressView().controlSize(.small)
                        }

                        if let feedback = appModel.unpairAllFeedback, !feedback.isEmpty {
                            Text(feedback)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                }
            }

            #if DEBUG
            Section(L10n.diagnosticsTitle) {
                Toggle(L10n.string("settings.verbose_logging"), isOn: $appModel.verboseWireLogging)
                    .hoverHint(L10n.string("hint.settings.verbose_logging"))
                HStack(spacing: 10) {
                    Button(L10n.diagnosticsTitle) {
                        appModel.presentWindow(id: "diagnostics", using: openWindow)
                    }
                    .hoverHint(L10n.string("hint.settings.open_diagnostics"))

                    Button(L10n.string("settings.reveal_log")) {
                        appModel.revealLogFileInFinder()
                    }
                    .hoverHint(L10n.string("hint.settings.reveal_log"))
                }
            }
            #endif
        }
        .formStyle(.grouped)
    }

    // MARK: - Tab 5: About & Legal

    private var aboutTab: some View {
        let versionString = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "0.9.0"
        return ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 14) {
                    if let appIcon = NSApplication.shared.applicationIconImage {
                        Image(nsImage: appIcon)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 56, height: 56)
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text(L10n.appTitle)
                            .font(.title2.weight(.bold))
                        Text(L10n.format("about.version_format", versionString))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Text(L10n.string("about.attribution_body"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(12)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(Color(nsColor: .controlBackgroundColor))
                )

                VStack(alignment: .leading, spacing: 4) {
                    Text(L10n.string("about.license_heading"))
                        .font(.subheadline.weight(.semibold))
                    Text(L10n.string("about.license_body"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(Color(nsColor: .controlBackgroundColor))
                )

                sourcesAttributionCard

                LegalDisclaimerSectionsView()
            }
            .padding(.vertical, 4)
        }
    }

    private var sourcesAttributionCard: some View {
        let bundledDocURL = Bundle.main.url(forResource: "ACKNOWLEDGMENTS", withExtension: "md")
        let sections = SourceAttributionCatalog.sections(registry: .shared)

        return VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: "books.vertical.fill")
                    .font(.subheadline)
                    .foregroundStyle(Color.accentColor)
                Text(L10n.string("about.sources_heading"))
                    .font(.subheadline.weight(.semibold))
                Spacer()
                if let bundledDocURL {
                    Button(L10n.string("about.sources_open_doc")) {
                        NSWorkspace.shared.open(bundledDocURL)
                    }
                    .controlSize(.small)
                    .hoverHint(L10n.string("hint.about.open_doc"))
                }
            }

            Text(L10n.string("about.sources_intro"))
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            ForEach(sections, id: \.category.id) { section in
                VStack(alignment: .leading, spacing: 8) {
                    Text(L10n.string(section.category.titleLocalizationKey))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.primary)
                        .padding(.top, 2)

                    ForEach(section.items) { item in
                        sourceAttributionRow(item)
                    }
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
    }

    private func sourceAttributionRow(_ item: SourceAttribution) -> some View {
        let totalLinkChars = item.links.reduce(0) { $0 + $1.label.count }
        let stackLinksVertically = item.links.count > 1 && totalLinkChars > 52

        return VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(verbatim: item.title)
                    .font(.caption.weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 6)
                Text(verbatim: item.licenseOrKindBadge)
                    .font(.system(.caption2, design: .monospaced).weight(.medium))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(
                        Capsule(style: .continuous)
                            .fill(Color.primary.opacity(0.06))
                    )
            }

            Text(verbatim: item.authorsOrIssuer)
                .font(.caption2)
                .foregroundStyle(.secondary)

            Text(L10n.string(item.summaryLocalizationKey))
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if !item.links.isEmpty {
                if stackLinksVertically {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(item.links) { link in
                            sourceLinkView(link)
                        }
                    }
                    .padding(.top, 2)
                } else {
                    HStack(spacing: 12) {
                        ForEach(item.links) { link in
                            sourceLinkView(link)
                        }
                    }
                    .padding(.top, 2)
                }
            }
        }
        .padding(9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color.primary.opacity(0.035))
        )
    }

    private func sourceLinkView(_ link: SourceAttributionLink) -> some View {
        Link(destination: link.url) {
            HStack(spacing: 4) {
                Image(systemName: "arrow.up.right.square")
                Text(verbatim: link.label)
            }
            .font(.caption2.monospaced())
        }
        .hoverHint(L10n.format("hint.about.open_link", link.url.absoluteString))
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

    private func slotDescriptions(for snapshot: UnitSnapshot, unit: ACUnitConfig) -> [SlotDisplayEntry] {
        guard let maxSlots = ACConnectorRegistry.shared
            .capabilities(for: unit, state: snapshot.state)
            .pairingModel
            .maxSlots,
            maxSlots > 0 else {
            return []
        }
        let nonEmptyCloudRemotes = snapshot.remoteList
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let usesSharedSlot = snapshot.usesSharedAccountSlot
        let inCloud = nonEmptyCloudRemotes.contains {
            $0.caseInsensitiveCompare(appModel.operatorId) == .orderedSame
        }

        var result: [SlotDisplayEntry] = []
        if usesSharedSlot && snapshot.isPaired && snapshot.numOfAccount > 0 {
            if let primaryCloudSlot = nonEmptyCloudRemotes.first {
                result.append(SlotDisplayEntry(
                    text: L10n.format("slot.shared_cloud_and_mac", appModel.maskedCredential(primaryCloudSlot)),
                    isThisMac: true,
                    isCloud: true,
                    isEmpty: false
                ))
                for extraCloud in nonEmptyCloudRemotes.dropFirst() {
                    result.append(SlotDisplayEntry(
                        text: L10n.format("slot.foreign_cloud", appModel.maskedCredential(extraCloud)),
                        isThisMac: false,
                        isCloud: true,
                        isEmpty: false
                    ))
                }
                let extraLocalCount = max(0, snapshot.numOfAccount - nonEmptyCloudRemotes.count)
                for _ in 0..<extraLocalCount {
                    result.append(SlotDisplayEntry(
                        text: L10n.string("slot.other_local_hidden"),
                        isThisMac: false,
                        isCloud: false,
                        isEmpty: false
                    ))
                }
            } else {
                result.append(SlotDisplayEntry(
                    text: L10n.format("slot.this_mac_local", appModel.maskedCredential(appModel.deviceId)),
                    isThisMac: true,
                    isCloud: false,
                    isEmpty: false
                ))
                let extraLocalCount = max(0, snapshot.numOfAccount - 1)
                for _ in 0..<extraLocalCount {
                    result.append(SlotDisplayEntry(
                        text: L10n.string("slot.other_local_hidden"),
                        isThisMac: false,
                        isCloud: false,
                        isEmpty: false
                    ))
                }
            }
            while result.count < maxSlots {
                result.append(SlotDisplayEntry(
                    text: L10n.string("slot.empty"),
                    isThisMac: false,
                    isCloud: false,
                    isEmpty: true
                ))
            }
            return Array(result.prefix(maxSlots))
        }

        for uuid in nonEmptyCloudRemotes {
            let masked = appModel.maskedCredential(uuid)
            if uuid.caseInsensitiveCompare(appModel.operatorId) == .orderedSame {
                result.append(SlotDisplayEntry(
                    text: L10n.format("slot.this_mac_cloud", masked),
                    isThisMac: true,
                    isCloud: true,
                    isEmpty: false
                ))
            } else {
                result.append(SlotDisplayEntry(
                    text: L10n.format("slot.foreign_cloud", masked),
                    isThisMac: false,
                    isCloud: true,
                    isEmpty: false
                ))
            }
        }

        let localAccountCount = max(0, snapshot.numOfAccount - nonEmptyCloudRemotes.count)
        for i in 0..<localAccountCount {
            if i == 0 && snapshot.isPaired && !inCloud {
                result.append(SlotDisplayEntry(
                    text: L10n.format("slot.this_mac_local", appModel.maskedCredential(appModel.operatorId)),
                    isThisMac: true,
                    isCloud: false,
                    isEmpty: false
                ))
            } else {
                result.append(SlotDisplayEntry(
                    text: L10n.string("slot.other_local_hidden"),
                    isThisMac: false,
                    isCloud: false,
                    isEmpty: false
                ))
            }
        }

        while result.count < maxSlots {
            result.append(SlotDisplayEntry(
                text: L10n.string("slot.empty"),
                isThisMac: false,
                isCloud: false,
                isEmpty: true
            ))
        }
        return Array(result.prefix(maxSlots))
    }
}
