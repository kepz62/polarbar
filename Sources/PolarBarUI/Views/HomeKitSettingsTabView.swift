// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HomeKitSettingsTabView.swift — 4th Settings Tab ("HomeKit")
//
// Presents Apple Home (HAP-IP R2) Bridge controls & SSH CLI (`polarbar`) path
// strictly following specification & ``:
//   - Toggle `homeKitEnabled` + `preventSleepWhenHomeKitActive`
//   - Live status pill (`Disabled` / `Ready to Pair` / `Paired with N Controllers`)
//   - CoreImage `CIQRCodeGenerator` (`X-HM://`) + monospaced `XXX-XX-XXX` PIN
//     when unpaired; masks PIN (`•••-••-•••`) & hides QR behind explicit
//     "Show Setup Code" toggle once paired (``)
//   - Always-available "Reset HomeKit Pairings…" confirmation dialog while
//     `homeKitEnabled == true` (so 100-attempt `MaxTries` lockouts are always
//     recoverable)
//   - Bridged accessory summary (indoor HeaterCooler / TemperatureSensor +
//     per-condenser Outdoor TemperatureSensors) + `polarbar` CLI path helper
// ============================================================================

import AppKit
import CoreImage
import CoreImage.CIFilterBuiltins
import PolarBarCore
import SwiftUI

private final class HomeKitTabUIState: ObservableObject {
    @Published var revealCodeWhilePaired = false
    @Published var showingResetConfirmation = false
    @Published var copiedPINFeedback = false
    @Published var copiedCLIFeedback = false
    var pinFeedbackGeneration = 0
    var cliFeedbackGeneration = 0
}

/// Fourth Settings tab (`SettingsTab.homeKit`) configuring HomeKit Bridge and CLI helpers.
public struct HomeKitSettingsTabView: View {
    @ObservedObject public var appModel: AppModel
    @StateObject private var uiState = HomeKitTabUIState()

    public init(appModel: AppModel) {
        self.appModel = appModel
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if let identified = appModel.activeHomeKitIdentify {
                    identifyBanner(for: identified)
                }
                bridgeControlsSection
                if appModel.homeKitEnabled {
                    pairingSection
                    bridgedAccessoriesSection
                }
                cliHelperSection
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.vertical, 4)
        }
        .onChange(of: appModel.homeKitPairedControllerCount) { _, newCount in
            if newCount == 0 {
                uiState.revealCodeWhilePaired = false
            }
        }
        .confirmationDialog(
            L10n.string("homekit.reset.confirm_title"),
            isPresented: $uiState.showingResetConfirmation,
            titleVisibility: .visible
        ) {
            Button(L10n.string("homekit.reset.button"), role: .destructive) {
                uiState.revealCodeWhilePaired = false
                appModel.resetHomeKitPairings()
            }
            Button(L10n.string("editor.cancel"), role: .cancel) {}
        } message: {
            Text(L10n.string("homekit.reset.confirm_message"))
        }
    }

    private var bridgeControlsSection: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                Toggle(L10n.string("homekit.enable_toggle"), isOn: $appModel.homeKitEnabled)
                    .toggleStyle(.switch)
                    .hoverHint(L10n.string("hint.homekit.enable_toggle"))

                statusBadge

                if let err = appModel.homeKitStatusError, !err.isEmpty {
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                }

                Toggle(L10n.string("homekit.prevent_sleep_toggle"), isOn: $appModel.preventSleepWhenHomeKitActive)
                    .disabled(!appModel.homeKitEnabled)
                    .hoverHint(L10n.string("hint.homekit.prevent_sleep_toggle"))

                Toggle(L10n.string("homekit.expose_outdoor_toggle"), isOn: $appModel.homeKitExposeOutdoorSensors)
                    .disabled(!appModel.homeKitEnabled)
                    .hoverHint(L10n.string("hint.homekit.expose_outdoor_toggle"))

                Text(L10n.string("homekit.noncommercial_notice"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }

    private var statusBadge: some View {
        let isEnabled = appModel.homeKitEnabled
        let pairedCount = appModel.homeKitPairedControllerCount
        let connectedCount = appModel.homeKitConnectedControllerCount

        let color: Color = {
            if !isEnabled { return .secondary }
            if appModel.appInstanceLockBlocked { return .red }
            if let err = appModel.homeKitStatusError, !err.isEmpty { return .red }
            if appModel.homeKitListeningPort == nil { return .orange }
            return pairedCount > 0 ? .green : .orange
        }()

        let text: String = {
            if !isEnabled {
                return L10n.string("homekit.status.disabled")
            }
            if appModel.appInstanceLockBlocked {
                return L10n.string("homekit.status.lock_blocked")
            }
            if let err = appModel.homeKitStatusError, !err.isEmpty {
                return L10n.format("homekit.status.error", err)
            }
            guard let port = appModel.homeKitListeningPort else {
                return L10n.string("homekit.status.starting")
            }
            if pairedCount > 0 {
                return L10n.format("homekit.status.paired", pairedCount, connectedCount)
            }
            return L10n.format("homekit.status.unpaired", String(port))
        }()

        return HStack(spacing: 8) {
            Circle()
                .fill(color)
                .frame(width: 8, height: 8)
            Text(text)
                .font(.caption.weight(.medium))
                .foregroundStyle(.primary)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(color.opacity(0.12), in: Capsule())
    }

    private var pairingSection: some View {
        let isPaired = appModel.homeKitPairedControllerCount > 0
        let shouldShowSecret = !isPaired || uiState.revealCodeWhilePaired

        return GroupBox(label: Text(L10n.string("homekit.setup.title"))) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .top, spacing: 16) {
                    if shouldShowSecret, let qrImage = renderQRCode(from: appModel.homeKitSetupURI) {
                        Image(nsImage: qrImage)
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 112, height: 112)
                            .padding(6)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: 8))
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .stroke(Color.secondary.opacity(0.2), lineWidth: 1)
                            )
                    } else {
                        RoundedRectangle(cornerRadius: 8)
                            .fill(Color.secondary.opacity(0.08))
                            .frame(width: 124, height: 124)
                            .overlay {
                                Image(systemName: "lock.fill")
                                    .font(.title2)
                                    .foregroundStyle(.secondary)
                            }
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text(shouldShowSecret ? appModel.homeKitSetupCode : "•••-••-•••")
                            .font(.system(size: 22, weight: .semibold, design: .monospaced))
                            .textSelection(.enabled)

                        HStack(spacing: 8) {
                            if shouldShowSecret {
                                Button(uiState.copiedPINFeedback ? "✓" : L10n.string("homekit.setup.copy_pin")) {
                                    NSPasteboard.general.clearContents()
                                    NSPasteboard.general.setString(appModel.homeKitSetupCode, forType: .string)
                                    uiState.pinFeedbackGeneration &+= 1
                                    let gen = uiState.pinFeedbackGeneration
                                    uiState.copiedPINFeedback = true
                                    Task { @MainActor in
                                        try? await Task.sleep(for: .seconds(1.5))
                                        guard !Task.isCancelled, uiState.pinFeedbackGeneration == gen else { return }
                                        uiState.copiedPINFeedback = false
                                    }
                                }
                                .hoverHint(L10n.string("hint.homekit.copy_pin"))
                            }

                            if isPaired {
                                Button(
                                    uiState.revealCodeWhilePaired
                                        ? L10n.string("homekit.setup.hide_pin")
                                        : L10n.string("homekit.setup.reveal_pin")
                                ) {
                                    uiState.revealCodeWhilePaired.toggle()
                                }
                                .hoverHint(L10n.string("hint.homekit.reveal_pin"))
                            }
                        }

                        Text(L10n.string("homekit.setup.instructions"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                Divider()

                // Always enabled whenever `homeKitEnabled == true` so 100-attempt `MaxTries` lockouts are recoverable.
                HStack {
                    Button(L10n.string("homekit.reset.button"), role: .destructive) {
                        uiState.showingResetConfirmation = true
                    }
                    .hoverHint(L10n.string("hint.homekit.reset_button"))
                    Spacer()
                    // Keep `c#` ungrouped regardless of locale (e.g. `ja_JP` groups integers >= 1000).
                    Text(verbatim: "c# \(String(appModel.homeKitConfigurationNumber))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }

    private func identifyBanner(for identified: HomeKitBridgedAccessoryInfo) -> some View {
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
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.blue.opacity(0.13)))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.blue.opacity(0.45), lineWidth: 1.5))
    }

    private var bridgedAccessoriesSection: some View {
        let accessories = appModel.bridgedHomeKitAccessories()
        let activeAID = appModel.activeHomeKitIdentify?.aid

        return GroupBox(label: Text(L10n.format("homekit.accessories.section_title", accessories.count))) {
            VStack(alignment: .leading, spacing: 8) {
                if !accessories.isEmpty {
                    Text(L10n.string("homekit.accessories.pairing_order_hint"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                ForEach(accessories) { item in
                    let isIdentified = (activeAID == item.aid)
                    let symbolName: String = {
                        switch item.kind {
                        case .indoorHeaterCooler: return "air.conditioner.horizontal"
                        case .indoorTempSensor: return "thermometer"
                        case .outdoorTempSensor: return "sun.max"
                        case .bridge: return "network"
                        }
                    }()
                    let typeLabel: String = {
                        switch item.kind {
                        case .indoorHeaterCooler: return L10n.string("homekit.accessory.heater_cooler")
                        case .indoorTempSensor, .outdoorTempSensor: return L10n.string("homekit.accessory.temp_sensor")
                        case .bridge: return HAPAccessoryDatabase.bridgeModel
                        }
                    }()

                    HStack(spacing: 8) {
                        if let idx = item.setupOrderIndex {
                            Text(verbatim: "#\(idx)")
                                .font(.caption2.monospacedDigit().weight(.semibold))
                                .foregroundStyle(isIdentified ? Color.white : Color.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(
                                    Capsule().fill(isIdentified ? Color.blue : Color.primary.opacity(0.08))
                                )
                        }
                        Image(systemName: symbolName)
                            .foregroundStyle(isIdentified ? .blue : .secondary)
                        Text(item.name)
                            .font(.caption.weight(isIdentified ? .bold : .medium))
                        if isIdentified {
                            Label(L10n.string("homekit.identify.badge"), systemImage: "wave.3.right")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.blue)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(Color.blue.opacity(0.15)))
                        }
                        Spacer()
                        Text(typeLabel)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 5)
                    .background(
                        RoundedRectangle(cornerRadius: 7)
                            .fill(isIdentified ? Color.blue.opacity(0.12) : Color.clear)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 7)
                            .stroke(isIdentified ? Color.blue.opacity(0.5) : Color.clear, lineWidth: 1.5)
                    )
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }

    private var cliHelperSection: some View {
        let binaryPath = resolvedCLIExecutableCommand()
        return GroupBox(label: Text(L10n.string("homekit.cli.section_title"))) {
            HStack(spacing: 8) {
                Text(binaryPath)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .lineLimit(2)
                Spacer()
                Button(uiState.copiedCLIFeedback ? "✓" : L10n.string("homekit.cli.copy_command")) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(binaryPath, forType: .string)
                    uiState.cliFeedbackGeneration &+= 1
                    let gen = uiState.cliFeedbackGeneration
                    uiState.copiedCLIFeedback = true
                    Task { @MainActor in
                        try? await Task.sleep(for: .seconds(1.5))
                        guard !Task.isCancelled, uiState.cliFeedbackGeneration == gen else { return }
                        uiState.copiedCLIFeedback = false
                    }
                }
                .hoverHint(L10n.string("hint.homekit.copy_cli"))
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }

    private func resolvedCLIExecutableCommand() -> String {
        let bundled = Bundle.main.bundleURL
            .appendingPathComponent("Contents/MacOS/polarbar")
            .path
        if FileManager.default.isExecutableFile(atPath: bundled) {
            return "\"\(bundled)\" status"
        }
        return "\"/Applications/PolarBar.app/Contents/MacOS/polarbar\" status"
    }

    private func renderQRCode(from payload: String) -> NSImage? {
        guard !payload.isEmpty else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(payload.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 6, y: 6))
        let rep = NSCIImageRep(ciImage: scaled)
        let img = NSImage(size: rep.size)
        img.addRepresentation(rep)
        return img
    }
}
