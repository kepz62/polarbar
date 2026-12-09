// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// SharedControlViews.swift — Reusable Hover Hints & HVAC Control Pills
//
// Provides shared SwiftUI infrastructure and subviews consumed by both
// UnitDetailCardView and UnitCompactCardView:
//   - View.hoverHint(_:): Universal macOS tooltip helper that safely works
//     even on disabled controls and read-only telemetry labels.
//   - ModeButtonPill: Semantic mode tile with monochrome OFF outline,
//     Multi-Split lock badge + conflict hover hint, and Direct Mode click.
//   - FanSpeedPillRow: 5-pill custom HStack ("Auto | 1 | 2 | 3 | 4") replacing
//     macOS segmented Pickers that clip or omit per-segment tooltips.
//   - LouverPillRow: Proportional horizontal/vertical louver pill strips with
//     3D-Auto dimming support and per-vane hover hints.
//   - UnitDetailsPopoverView: Compact inspector popover with per-row tooltips.
// ============================================================================

import PolarBarCore
import SwiftUI

public extension View {
    /// Attaches an instant, non-blocking custom AppKit hover tooltip when `text`
    /// is non-empty, using a pass-through `NSTrackingArea` overlay so read-only
    /// labels, telemetry badges, and `.disabled(...)` controls reliably reveal
    /// explanatory hints on hover.
    ///
    /// Note: Keep `.disabled(...)` on the inner view *before* `.hoverHint(...)`,
    /// and use `.toolbarHoverHint(_:)` strictly on native window titlebar
    /// `ToolbarItemGroup` items and the NSStatusBar `MenuBarLabelView`.
    @ViewBuilder
    func hoverHint(_ text: String?) -> some View {
        if let text, !text.isEmpty {
            self
                .contentShape(Rectangle())
                .overlay {
                    HoverHintTrackingOverlay(text: text)
                }
        } else {
            self
        }
    }

    /// Native `.help(text)` wrapper reserved exclusively for system-chrome
    /// hosts where embedded `NSViewRepresentable` overlays cannot mount
    /// (`ToolbarItemGroup` items and `MenuBarExtra` status bar label).
    @ViewBuilder
    func toolbarHoverHint(_ text: String?) -> some View {
        if let text, !text.isEmpty {
            self.help(text)
        } else {
            self
        }
    }
}

/// Local ObservableObject storing hover state (replaces `@State` under CLT SDK).
private final class HoverButtonState: ObservableObject {
    @Published var isHovered = false
}

/// Interactive pill button for selecting one `ACMode` on a unit card.
struct ModeButtonPill: View {
    let mode: ACMode
    let isSelected: Bool
    let usesActiveTint: Bool
    let tint: Color
    let canControl: Bool
    let conflictReason: String?
    let hint: String
    let showIcon: Bool
    let action: () -> Void

    @StateObject private var hoverState = HoverButtonState()

    var body: some View {
        let isBlocked = conflictReason != nil
        let isDisabled = !canControl || isBlocked
        let activeBackground: Color = {
            if isSelected && usesActiveTint {
                return tint.opacity(0.20)
            }
            if isSelected && !usesActiveTint {
                return Color.primary.opacity(0.08)
            }
            return Color.primary.opacity(hoverState.isHovered && !isDisabled ? 0.09 : 0.045)
        }()

        let borderColor: Color = {
            if isSelected && usesActiveTint {
                return tint
            }
            if isSelected && !usesActiveTint {
                return Color.primary.opacity(0.16)
            }
            return Color.clear
        }()

        let foregroundColor: Color = {
            if isBlocked {
                return .secondary
            }
            if isSelected && usesActiveTint {
                return tint
            }
            return .primary
        }()

        Button(action: action) {
            ZStack(alignment: .topTrailing) {
                VStack(spacing: 3) {
                    if showIcon {
                        Image(systemName: mode.sfSymbolName)
                            .font(.caption)
                    }
                    Text(mode.localizedName)
                        .font(.caption.weight(isSelected ? .semibold : .regular))
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                }
                .frame(maxWidth: .infinity, minHeight: showIcon ? 36 : 26)
                .padding(.horizontal, 4)
                .background(RoundedRectangle(cornerRadius: 7).fill(activeBackground))
                .overlay(RoundedRectangle(cornerRadius: 7).stroke(borderColor, lineWidth: 1.25))
                .foregroundStyle(foregroundColor)

                if isBlocked {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 8, weight: .bold))
                        .foregroundStyle(.secondary)
                        .padding(3)
                }
            }
        }
        .buttonStyle(.plain)
        .disabled(isDisabled)
        .opacity(isBlocked ? 0.55 : (canControl ? 1.0 : 0.5))
        .onHover { hoverState.isHovered = $0 }
        .hoverHint(hint)
        .accessibilityLabel(mode.localizedName)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}

/// Custom 5-pill fan speed row (`Auto | 1 | 2 | 3 | 4`) with rich per-pill hover hints.
struct FanSpeedPillRow: View {
    let selectedSpeed: FanSpeed
    let usesActiveTint: Bool
    let activeTint: Color
    let canControl: Bool
    var allowsManualFanSpeed: Bool = true
    let hintForSpeed: (FanSpeed) -> String
    let onSelect: (FanSpeed) -> Void

    var body: some View {
        HStack(spacing: 4) {
            ForEach(FanSpeed.allCases) { speed in
                let pillEnabled = canControl && (allowsManualFanSpeed || speed == .auto)
                FanSpeedPillButton(
                    speed: speed,
                    isSelected: selectedSpeed == speed,
                    usesActiveTint: usesActiveTint,
                    activeTint: activeTint,
                    isEnabled: pillEnabled,
                    baseCanControl: canControl,
                    hint: hintForSpeed(speed),
                    action: { onSelect(speed) }
                )
            }
        }
    }
}

private struct FanSpeedPillButton: View {
    let speed: FanSpeed
    let isSelected: Bool
    let usesActiveTint: Bool
    let activeTint: Color
    let isEnabled: Bool
    let baseCanControl: Bool
    let hint: String
    let action: () -> Void

    @StateObject private var hoverState = HoverButtonState()

    var body: some View {
        let fill: Color = {
            if isSelected && usesActiveTint {
                return activeTint.opacity(0.20)
            }
            if isSelected && !usesActiveTint {
                return Color.primary.opacity(0.08)
            }
            return Color.primary.opacity(hoverState.isHovered && isEnabled ? 0.09 : 0.045)
        }()

        let border: Color = {
            if isSelected && usesActiveTint {
                return activeTint
            }
            if isSelected && !usesActiveTint {
                return Color.primary.opacity(0.16)
            }
            return Color.clear
        }()

        Button(action: action) {
            Text(speed.shortLabel)
                .font(.caption.weight(isSelected ? .semibold : .regular))
                .lineLimit(1)
                .frame(maxWidth: .infinity, minHeight: 26)
                .padding(.horizontal, speed == .auto ? 6 : 2)
                .background(RoundedRectangle(cornerRadius: 6).fill(fill))
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(border, lineWidth: 1.25))
                .foregroundStyle(isSelected && usesActiveTint ? activeTint : .primary)
        }
        .buttonStyle(.plain)
        .disabled(!isEnabled)
        .opacity(!baseCanControl ? 0.5 : (isEnabled ? 1.0 : 0.45))
        .onHover { hoverState.isHovered = $0 }
        .hoverHint(hint)
        .accessibilityLabel(speed.tooltip)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}

/// Proportional pill strip for vertical (`0...4`) or horizontal (`0...7`) louvers.
struct LouverPillRow: View {
    let values: [Int]
    let selectedValue: Int
    let usesActiveTint: Bool
    let activeTint: Color
    let canControl: Bool
    let dimmedFor3DAuto: Bool
    let labelForValue: (Int) -> String
    let isWideLabel: (Int) -> Bool
    let hintForValue: (Int) -> String
    let onSelect: (Int) -> Void

    var body: some View {
        HStack(spacing: 4) {
            ForEach(values, id: \.self) { value in
                LouverPillButton(
                    title: labelForValue(value),
                    isWide: isWideLabel(value),
                    isSelected: selectedValue == value,
                    usesActiveTint: usesActiveTint,
                    activeTint: activeTint,
                    canControl: canControl,
                    hint: hintForValue(value),
                    action: { onSelect(value) }
                )
            }
        }
        .opacity(dimmedFor3DAuto ? 0.45 : (canControl ? 1.0 : 0.5))
    }
}

private struct LouverPillButton: View {
    let title: String
    let isWide: Bool
    let isSelected: Bool
    let usesActiveTint: Bool
    let activeTint: Color
    let canControl: Bool
    let hint: String
    let action: () -> Void

    @StateObject private var hoverState = HoverButtonState()

    var body: some View {
        let fill: Color = {
            if isSelected && usesActiveTint {
                return activeTint.opacity(0.20)
            }
            if isSelected && !usesActiveTint {
                return Color.primary.opacity(0.08)
            }
            return Color.primary.opacity(hoverState.isHovered && canControl ? 0.09 : 0.045)
        }()

        let border: Color = {
            if isSelected && usesActiveTint {
                return activeTint
            }
            if isSelected && !usesActiveTint {
                return Color.primary.opacity(0.16)
            }
            return Color.clear
        }()

        Button(action: action) {
            Text(title)
                .font(.caption2.weight(isSelected ? .semibold : .regular))
                .lineLimit(1)
                .minimumScaleFactor(0.85)
                .frame(minWidth: isWide ? 52 : 28, maxWidth: .infinity, minHeight: 24)
                .padding(.horizontal, 4)
                .background(RoundedRectangle(cornerRadius: 6).fill(fill))
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(border, lineWidth: 1))
                .foregroundStyle(isSelected && usesActiveTint ? activeTint : .primary)
        }
        .buttonStyle(.plain)
        .disabled(!canControl)
        .onHover { hoverState.isHovered = $0 }
        .hoverHint(hint)
        .accessibilityLabel(title)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}

/// Technical diagnostics popover opened from the `Gerätedetails` info button.
struct UnitDetailsPopoverView: View {
    let unitState: UnitViewState
    let presentation: UnitCardPresentation

    var body: some View {
        let snapshot = unitState.snapshot

        VStack(alignment: .leading, spacing: 8) {
            Text(L10n.string("details.button"))
                .font(.headline)

            Divider()

            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 6) {
                GridRow {
                    Text(L10n.string("details.endpoint"))
                        .foregroundStyle(.secondary)
                        .hoverHint(presentation.endpointDetailHint)
                    Text(verbatim: presentation.endpointString)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .hoverHint(presentation.endpointDetailHint)
                }
                GridRow {
                    Text(L10n.string("details.aircon_id"))
                        .foregroundStyle(.secondary)
                        .hoverHint(presentation.airconIdDetailHint)
                    Text(verbatim: unitState.config.airconId.isEmpty ? "—" : unitState.config.airconId)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .hoverHint(presentation.airconIdDetailHint)
                }
                GridRow {
                    Text(L10n.string("details.firmware"))
                        .foregroundStyle(.secondary)
                        .hoverHint(presentation.firmwareDetailHint)
                    if let snapshot {
                        let connectorName = ACConnectorRegistry.shared.connector(for: unitState.config.connectorID).displayName
                        let fwType = snapshot.firmType ?? connectorName
                        let wVer = snapshot.wirelessFirmVer ?? "?"
                        let mVer = snapshot.mcuFirmVer ?? "?"
                        Text(verbatim: "\(fwType) \(wVer) / \(mVer)")
                            .font(.caption.monospaced())
                            .hoverHint(presentation.firmwareDetailHint)
                    } else {
                        Text("—")
                            .hoverHint(presentation.firmwareDetailHint)
                    }
                }
                GridRow {
                    Text(L10n.string("details.group"))
                        .foregroundStyle(.secondary)
                        .hoverHint(presentation.outdoorGroupDetailHint)
                    Text(verbatim: unitState.config.outdoorGroupID)
                        .font(.caption.monospaced())
                        .hoverHint(presentation.outdoorGroupDetailHint)
                }
                GridRow {
                    Text(L10n.string("details.pairing"))
                        .foregroundStyle(.secondary)
                        .hoverHint(presentation.pairingDetailHint)
                    Text(snapshot?.isPaired == true ? L10n.pairingPaired : L10n.pairingUnpaired)
                        .foregroundStyle(snapshot?.isPaired == true ? .green : .orange)
                        .hoverHint(presentation.pairingDetailHint)
                }
                GridRow {
                    Text(L10n.string("details.slots"))
                        .foregroundStyle(.secondary)
                        .hoverHint(presentation.slotsDetailHint)
                    let maxSlots = presentation.capabilities.pairingModel.maxSlots
                    let slotsDisplay = snapshot.flatMap { snap in
                        maxSlots.map { "\(snap.numOfAccount) / \($0)" }
                    } ?? "—"
                    Text(verbatim: slotsDisplay)
                        .monospacedDigit()
                        .hoverHint(presentation.slotsDetailHint)
                }
                GridRow {
                    Text(L10n.string("details.last_source"))
                        .foregroundStyle(.secondary)
                        .hoverHint(presentation.lastSourceDetailHint)
                    Text(presentation.lastSourceText)
                        .hoverHint(presentation.lastSourceDetailHint)
                }
            }
            .font(.caption)
        }
        .padding(14)
        .frame(minWidth: 300)
    }
}

private final class ReachabilityTrustDialogState: ObservableObject {
    @Published var showTrustConfirmation = false
}

/// Inline reachability cause + reconnect action + conditional TOFU mismatch review button (`§11.3 #2`).
struct ReachabilityIssueBanner: View {
    let unitState: UnitViewState
    let presentation: UnitCardPresentation
    @ObservedObject var appModel: AppModel
    var compact: Bool = false

    @StateObject private var dialogState = ReachabilityTrustDialogState()

    var body: some View {
        let issue = presentation.reachabilityIssue
        let summaryText = issue?.localizedSummary(language: appModel.language) ?? L10n.statusUnreachable

        VStack(alignment: .leading, spacing: compact ? 6 : 8) {
            HStack(alignment: .center, spacing: 8) {
                if unitState.isLoading {
                    ProgressView()
                        .controlSize(.small)
                } else {
                    Image(systemName: "wifi.exclamationmark")
                        .font(compact ? .caption : .subheadline)
                        .foregroundStyle(.orange)
                }

                Text(unitState.isLoading ? L10n.string("popover.syncing") : summaryText)
                    .font(compact ? .caption2 : .caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)

                Spacer()

                Button(L10n.string("reachability.retry")) {
                    Task { await appModel.refresh(unitID: unitState.id) }
                }
                .buttonStyle(.bordered)
                .controlSize(compact ? .mini : .small)
                .disabled(unitState.isLoading)
                .hoverHint(L10n.string("hint.reachability.retry"))
            }

            if case .tlsCertificateMismatch(let expectedPrefix, let actualPrefix) = issue {
                Button {
                    dialogState.showTrustConfirmation = true
                } label: {
                    Label(L10n.string("reachability.trust_review"), systemImage: "checkmark.shield")
                        .font(compact ? .caption2.weight(.semibold) : .caption.weight(.semibold))
                }
                .buttonStyle(.borderedProminent)
                .controlSize(compact ? .mini : .small)
                .tint(.orange)
                .hoverHint(L10n.string("hint.reachability.trust_review"))
                .confirmationDialog(
                    L10n.string("reachability.tls_mismatch_dialog_title"),
                    isPresented: $dialogState.showTrustConfirmation,
                    titleVisibility: .visible
                ) {
                    Button(L10n.string("settings.tls.trust_confirm"), role: .destructive) {
                        Task { await appModel.trustNewCertificate(for: unitState.id) }
                    }
                } message: {
                    Text(L10n.format("reachability.tls_mismatch_dialog_message", expectedPrefix, actualPrefix))
                }
            }
        }
        .padding(compact ? 8 : 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 8).fill(Color.orange.opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.orange.opacity(0.25), lineWidth: 1))
    }
}
