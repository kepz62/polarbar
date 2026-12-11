// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// UnitDetailCardView.swift — Desktop Dashboard Unit Card (minWidth 385 pt)
//
// Full-featured HVAC card for DashboardWindowView:
//   - Hero status subtitle + rich context-aware hover hints everywhere
//   - Inline header sync spinner + Gerätedetails info popover
//   - 2x2 equal-height telemetry grid with Dark Mode 0.065/0.09 contrast
//   - Muted monochrome OFF state + Direct Mode click while OFF
//   - Adaptive Louvers & Airflow disclosure (expanded <= 2 units, collapsed 3+)
//   - Live TimelineView write-lock countdown
// ============================================================================

import PolarBarCore
import SwiftUI

private final class DetailCardUIState: ObservableObject {
    @Published var showDetailsPopover = false
    @Published var louversExpanded: Bool

    init(unitCount: Int) {
        self.louversExpanded = unitCount <= 2
    }
}

/// Full desktop HVAC control card for `DashboardWindowView`.
public struct UnitDetailCardView: View {
    public let unitState: UnitViewState
    public let totalUnitCount: Int
    @ObservedObject public var appModel: AppModel
    @StateObject private var uiState: DetailCardUIState
    private let louversExpandedBinding: Binding<Bool>?

    public init(
        unitState: UnitViewState,
        totalUnitCount: Int,
        appModel: AppModel,
        louversExpandedBinding: Binding<Bool>? = nil
    ) {
        self.unitState = unitState
        self.totalUnitCount = totalUnitCount
        self.appModel = appModel
        self.louversExpandedBinding = louversExpandedBinding
        _uiState = StateObject(wrappedValue: DetailCardUIState(unitCount: totalUnitCount))
    }

    public var body: some View {
        let presentation = appModel.cardPresentation(for: unitState.id)
        let state = unitState.displayedState
        let activeTint = presentation.modeTint(for: presentation.currentMode)

        VStack(alignment: .leading, spacing: 10) {
            // Card Header
            HStack(alignment: .center, spacing: 8) {
                Circle()
                    .fill(statusDotColor(state: state))
                    .frame(width: 10, height: 10)
                    .hoverHint(presentation.statusDotHint)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(unitState.config.name)
                            .font(.title3.weight(.semibold))
                            .lineLimit(1)

                        if unitState.isSyncing {
                            ProgressView()
                                .controlSize(.small)
                                .scaleEffect(0.8)
                                .hoverHint(presentation.syncSpinnerHint)
                        }
                    }

                    HStack(spacing: 4) {
                        if let sym = presentation.heroSymbolName {
                            Image(systemName: sym)
                                .font(.caption)
                        }
                        if presentation.hasCompressorProtectionCountdown {
                            TimelineView(.periodic(from: .now, by: 1)) { context in
                                let liveSubstate = appModel.operatingSubstate(for: unitState.id, now: context.date)
                                Text(presentation.heroSubtitle(for: liveSubstate))
                                    .lineLimit(1)
                            }
                        } else {
                            Text(presentation.heroSubtitle)
                                .lineLimit(1)
                        }
                    }
                    .font(.caption)
                    .foregroundStyle(presentation.heroIsWarning ? .orange : .secondary)
                    .monospacedDigit()
                }
                .hoverHint(presentation.heroSubtitleHint)

                Spacer()

                Button {
                    uiState.showDetailsPopover.toggle()
                } label: {
                    Image(systemName: "info.circle")
                        .font(.body)
                        .frame(minWidth: 28, minHeight: 28)
                }
                .buttonStyle(.borderless)
                .hoverHint(presentation.detailsButtonHint)
                .accessibilityLabel(L10n.string("details.button"))
                .popover(isPresented: $uiState.showDetailsPopover, arrowEdge: .bottom) {
                    UnitDetailsPopoverView(unitState: unitState, presentation: presentation)
                }

                Toggle(L10n.powerOn, isOn: Binding(
                    get: { state?.power ?? false },
                    set: { newPower in
                        appModel.setPower(newPower, for: unitState.id)
                    }
                ))
                .toggleStyle(.switch)
                .labelsHidden()
                .disabled(!presentation.canControl || state == nil)
                .opacity(presentation.canControl ? 1.0 : 0.5)
                .hoverHint(presentation.powerToggleHint)
                .accessibilityLabel("\(unitState.config.name) \(L10n.powerOn)/\(L10n.powerOff)")
            }

            Divider()

            let pairingRowPres = SettingsPairingRowPresentation(unitState: unitState, language: appModel.language)
            if unitState.isReachable, unitState.snapshot != nil, pairingRowPres.showsPairButton {
                HStack(spacing: 10) {
                    HStack(spacing: 8) {
                        Image(systemName: "lock.fill")
                            .foregroundStyle(.orange)
                        Text(pairingRowPres.calloutText)
                            .font(.caption.weight(.semibold))
                            .lineLimit(2)
                    }
                    .hoverHint(presentation.pairingCalloutHint)

                    Spacer()
                    if unitState.isSyncing {
                        ProgressView()
                            .controlSize(.small)
                            .hoverHint(presentation.syncSpinnerHint)
                    } else {
                        Button(L10n.pairingPairNow) {
                            Task { await appModel.pairUnit(unitState.id) }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(pairingRowPres.pairButtonDisabled)
                        .hoverHint(pairingRowPres.pairButtonHint)
                    }
                }
                .padding(10)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.orange.opacity(0.12)))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.orange.opacity(0.35), lineWidth: 1))
            }

            if let state {
                // 2x2 Equal-Height Telemetry Grid
                let gridCols = [
                    GridItem(.flexible(), spacing: 6),
                    GridItem(.flexible(), spacing: 6)
                ]
                LazyVGrid(columns: gridCols, spacing: 6) {
                    TelemetryBadge(
                        title: L10n.telemetryIndoor,
                        value: state.indoorTemp.map { DisplayFormatters.temperature($0, locale: appModel.effectiveLocale, unit: appModel.temperatureUnit) } ?? "—",
                        icon: "thermometer.medium",
                        tint: .primary,
                        hint: presentation.indoorTelemetryHint
                    )
                    TelemetryBadge(
                        title: L10n.telemetryOutdoor,
                        value: state.outdoorTemp.map { DisplayFormatters.temperature($0, locale: appModel.effectiveLocale, unit: appModel.temperatureUnit) } ?? "—",
                        icon: "cloud.sun",
                        tint: .secondary,
                        hint: presentation.outdoorTelemetryHint
                    )
                    TelemetryBadge(
                        title: L10n.telemetryCompressor,
                        value: presentation.compressorBadgeValue,
                        icon: state.compressorRunning ? "bolt.fill" : "pause.circle",
                        tint: state.compressorRunning ? .green : .secondary,
                        hint: presentation.compressorTelemetryHint
                    )
                    TelemetryBadge(
                        title: L10n.telemetryEnergy,
                        value: state.runCycleKWh.map { DisplayFormatters.energyKWh($0, locale: appModel.effectiveLocale) } ?? "—",
                        icon: "leaf.fill",
                        tint: .teal,
                        hint: presentation.energyTelemetryHint
                    )
                }

                if let errorCode = state.errorCode {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.octagon.fill")
                        Text(
                            errorCode.uppercased().hasPrefix("M")
                                ? L10n.format("status.mode_conflict_standby", errorCode)
                                : L10n.format("status.hardware_fault", errorCode)
                        )
                        .font(.subheadline.weight(.semibold))
                    }
                    .foregroundStyle(.red)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 8).fill(Color.red.opacity(0.10)))
                    .hoverHint(presentation.errorBannerHint(errorCode: errorCode))
                } else if presentation.hasCompressorProtectionCountdown {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let liveSubstate = appModel.operatingSubstate(for: unitState.id, now: context.date)
                        if let callout = presentation.behaviorCallout(for: liveSubstate) {
                            behaviorCalloutRow(callout)
                        }
                    }
                } else if let callout = presentation.behaviorCallout {
                    behaviorCalloutRow(callout)
                }

                // Target Temperature / Preset / Fan-Only row (minHeight 34)
                HStack {
                    HStack(spacing: 6) {
                        Text(presentation.setpointLabel)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.secondary)
                            .hoverHint(presentation.setpointHint)
                        if let badgeText = presentation.vacantOrFrostBadgeText {
                            Text(badgeText)
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(Color.blue.opacity(0.14)))
                                .foregroundStyle(.blue)
                                .hoverHint(presentation.setpointHint)
                        }
                    }
                    Spacer()

                    if presentation.showsTemperatureSteppers {
                        let stdRange = presentation.capabilities.standardSetpointRange
                        let step = presentation.capabilities.setpointStepCelsius > 0 ? presentation.capabilities.setpointStepCelsius : 0.5
                        HStack(spacing: 14) {
                            Button {
                                appModel.mutateUnit(unitState.id) {
                                    $0.presetTemp = $0.presetTemp > stdRange.upperBound
                                        ? stdRange.upperBound
                                        : max(stdRange.lowerBound, $0.presetTemp - step)
                                }
                            } label: {
                                Image(systemName: "minus.circle.fill")
                                    .font(.title2)
                                    .frame(minWidth: 28, minHeight: 28)
                            }
                            .buttonStyle(.plain)
                            .disabled(!presentation.canControl || state.presetTemp <= stdRange.lowerBound)
                            .opacity(presentation.canControl ? 1.0 : 0.5)
                            .hoverHint(presentation.decrementTempHint)

                            Text(DisplayFormatters.temperature(state.presetTemp, locale: appModel.effectiveLocale, unit: appModel.temperatureUnit))
                                .font(.system(size: 24, weight: .semibold, design: .rounded))
                                .monospacedDigit()
                                .frame(minWidth: 96)
                                .hoverHint(presentation.setpointHint)

                            Button {
                                appModel.mutateUnit(unitState.id) {
                                    $0.presetTemp = $0.presetTemp < stdRange.lowerBound
                                        ? stdRange.lowerBound
                                        : min(stdRange.upperBound, $0.presetTemp + step)
                                }
                            } label: {
                                Image(systemName: "plus.circle.fill")
                                    .font(.title2)
                                    .frame(minWidth: 28, minHeight: 28)
                            }
                            .buttonStyle(.plain)
                            .disabled(!presentation.canControl || state.presetTemp >= stdRange.upperBound)
                            .opacity(presentation.canControl ? 1.0 : 0.5)
                            .hoverHint(presentation.incrementTempHint)
                        }
                    } else {
                        Text(presentation.fanOnlyText)
                            .font(.title3.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .frame(minHeight: 34)
                            .hoverHint(presentation.fanOnlyHint)
                    }
                }
                .frame(minHeight: 34)

                // Mode pills
                HStack(spacing: 6) {
                    ForEach(ACMode.uiOrder) { mode in
                        ModeButtonPill(
                            mode: mode,
                            isSelected: state.mode == mode,
                            usesActiveTint: presentation.usesActiveModeTint,
                            tint: presentation.modeTint(for: mode),
                            canControl: presentation.canControl,
                            conflictReason: presentation.modeConflictReasons[mode],
                            hint: presentation.modeHint(for: mode),
                            showIcon: true,
                            action: { appModel.selectMode(mode, for: unitState.id) }
                        )
                    }
                }

                // Custom 5-pill Fan Speed row
                FanSpeedPillRow(
                    selectedSpeed: state.airFlow,
                    usesActiveTint: presentation.usesActiveModeTint,
                    activeTint: activeTint,
                    canControl: presentation.canControl,
                    allowsManualFanSpeed: presentation.allowsManualFanSpeed,
                    hintForSpeed: { presentation.fanSpeedHint(for: $0) },
                    onSelect: { speed in
                        appModel.mutateUnit(unitState.id) { $0.airFlow = speed }
                    }
                )

                // Louvers & Airflow disclosure (expanded <= 2 units, collapsed 3+)
                DisclosureGroup(isExpanded: louversExpandedBinding ?? $uiState.louversExpanded) {
                    VStack(alignment: .leading, spacing: 7) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(L10n.louverUDTitle)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.secondary)
                                .hoverHint(presentation.louverUDHeaderHint)
                            LouverPillRow(
                                values: Array(0...4),
                                selectedValue: state.windUD,
                                usesActiveTint: presentation.usesActiveModeTint,
                                activeTint: activeTint,
                                canControl: presentation.canControl,
                                dimmedFor3DAuto: presentation.manualLouversDimmed,
                                labelForValue: { ACState.windUDShortLabel($0) },
                                isWideLabel: { $0 == 0 },
                                hintForValue: { presentation.louverUDHint(for: $0) },
                                onSelect: { idx in
                                    appModel.mutateUnit(unitState.id) { $0.windUD = idx }
                                }
                            )
                        }

                        if presentation.supportsHorizontalVane {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(L10n.louverLRTitle)
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(.secondary)
                                    .hoverHint(presentation.louverLRHeaderHint)
                                LouverPillRow(
                                    values: Array(0...7),
                                    selectedValue: state.windLR,
                                    usesActiveTint: presentation.usesActiveModeTint,
                                    activeTint: activeTint,
                                    canControl: presentation.canControl,
                                    dimmedFor3DAuto: presentation.manualLouversDimmed,
                                    labelForValue: { ACState.windLRShortLabel($0) },
                                    isWideLabel: { $0 == 0 || $0 == 6 || $0 == 7 },
                                    hintForValue: { presentation.louverLRHint(for: $0) },
                                    onSelect: { idx in
                                        appModel.mutateUnit(unitState.id) { $0.windLR = idx }
                                    }
                                )
                            }
                        }

                        if presentation.manualLouversDimmed {
                            Text(L10n.louverAuto3DHint)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .hoverHint(presentation.entrust3DAutoHint)
                        }

                        HStack(spacing: 20) {
                            Toggle(L10n.toggle3DAuto, isOn: Binding(
                                get: { state.entrust },
                                set: { newVal in
                                    appModel.mutateUnit(unitState.id) { $0.entrust = newVal }
                                }
                            ))
                            .toggleStyle(.switch)
                            .controlSize(.small)
                            .disabled(!presentation.canControl || !presentation.supports3DAuto)
                            .opacity((presentation.canControl && presentation.supports3DAuto) ? 1.0 : 0.5)
                            .hoverHint(presentation.entrust3DAutoHint)

                            Toggle(L10n.toggleSelfClean, isOn: Binding(
                                get: { state.selfClean },
                                set: { newVal in
                                    appModel.mutateUnit(unitState.id) { $0.selfClean = newVal }
                                }
                            ))
                            .toggleStyle(.switch)
                            .controlSize(.small)
                            .disabled(!presentation.canControl || !presentation.supportsSelfClean)
                            .opacity((presentation.canControl && presentation.supportsSelfClean) ? 1.0 : 0.5)
                            .hoverHint(presentation.activeSelfCleanHint)
                        }
                        .font(.caption)
                    }
                    .padding(.top, 5)
                } label: {
                    Text(L10n.louverDisclosure)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                        .hoverHint(presentation.louverDisclosureHint)
                }
            } else {
                ReachabilityIssueBanner(
                    unitState: unitState,
                    presentation: presentation,
                    appModel: appModel,
                    compact: false
                )
                .frame(minHeight: 140)
            }

            if state != nil && !unitState.isReachable {
                ReachabilityIssueBanner(
                    unitState: unitState,
                    presentation: presentation,
                    appModel: appModel,
                    compact: false
                )
            }

            // Gate the 1 Hz live countdown timer behind active external lock state
            // so steady-state cards do not tear down AppKit hover tracking areas.
            if presentation.hasActiveLockCountdown {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    if let lockText = presentation.lockNotice(at: context.date) {
                        bannerRow(text: lockText, isWarning: true, hint: presentation.lockBannerHint, onDismiss: nil)
                    }
                }
            }

            if let notice = unitState.noticeBanner {
                bannerRow(text: notice, isWarning: false, hint: L10n.string("hint.notice_banner"), onDismiss: nil)
            } else if let banner = unitState.statusBanner {
                bannerRow(
                    text: banner,
                    isWarning: !unitState.isReachable,
                    hint: presentation.heroSubtitleHint,
                    onDismiss: { appModel.dismissStatusBanner(for: unitState.id) }
                )
            }
        }
        .padding(14)
        .frame(minWidth: 385)
        .background(
            RoundedRectangle(cornerRadius: 14)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private func behaviorCalloutRow(_ callout: HardwareBehaviorCallout) -> some View {
        let accent: Color = callout.isWarmAccent ? .orange : .accentColor
        return HStack(spacing: 6) {
            Image(systemName: callout.symbolName)
                .font(.caption)
                .foregroundStyle(accent)
            Text(callout.text)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 7).fill(accent.opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 7).stroke(accent.opacity(0.18), lineWidth: 1))
        .hoverHint(callout.hint)
    }

    private func bannerRow(text: String, isWarning: Bool, hint: String, onDismiss: (() -> Void)?) -> some View {
        HStack(spacing: 6) {
            Image(systemName: isWarning ? "exclamationmark.triangle.fill" : "info.circle")
            Text(text)
                .lineLimit(2)
            if let onDismiss {
                Spacer()
                Button(action: onDismiss) {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
                .hoverHint(L10n.string("hint.dismiss_banner"))
            }
        }
        .font(.caption)
        .foregroundStyle(isWarning ? Color.orange : Color.secondary)
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.05)))
        .hoverHint(hint)
    }

    private func statusDotColor(state: ACState?) -> Color {
        guard unitState.isReachable, let state else {
            return .red.opacity(0.8)
        }
        if state.compressorRunning {
            return .green
        }
        return state.power ? .blue : .secondary.opacity(0.5)
    }
}

private struct TelemetryBadge: View {
    let title: String
    let value: String
    let icon: String
    let tint: Color
    let hint: String

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 4) {
                Image(systemName: icon)
                    .font(.caption2)
                    .foregroundStyle(tint)
                Text(title)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Text(value)
                .font(.caption.weight(.semibold))
                .monospacedDigit()
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, minHeight: 34, alignment: .leading)
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(Color.primary.opacity(0.065))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(Color.primary.opacity(0.09), lineWidth: 1)
        )
        .hoverHint(hint)
    }
}
