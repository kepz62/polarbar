// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// UnitCompactCardView.swift — Menu Bar Popover Compact Unit Card (412 pt)
//
// Displays one AC unit inside MenuBarPopoverView using UnitCardPresentation:
//   - Hero status subtitle + non-bouncing inline sync spinner + hover hints
//   - Read-only pairing callout when unpaired
//   - Muted monochrome OFF state + Direct Mode click while OFF
//   - Custom 5-pill fan row and proportional louvers (no fixed 220 pt frame)
// ============================================================================

import PolarBarCore
import SwiftUI

private final class CompactCardState: ObservableObject {
    @Published var showVanes = false
    @Published var showDetailsPopover = false
}

/// Compact HVAC control card designed for the 412 pt menu bar popover.
public struct UnitCompactCardView: View {
    public let unitState: UnitViewState
    @ObservedObject public var appModel: AppModel
    @StateObject private var viewState = CompactCardState()

    public init(unitState: UnitViewState, appModel: AppModel) {
        self.unitState = unitState
        self.appModel = appModel
    }

    public var body: some View {
        let presentation = appModel.cardPresentation(for: unitState.id)
        let state = unitState.displayedState
        let activeTint = presentation.modeTint(for: presentation.currentMode)

        VStack(alignment: .leading, spacing: 10) {
            // Header row with inline non-bouncing sync spinner and Power switch
            HStack(spacing: 8) {
                Circle()
                    .fill(statusDotColor(state: state))
                    .frame(width: 8, height: 8)
                    .hoverHint(presentation.statusDotHint)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(unitState.config.name)
                            .font(.headline)
                            .lineLimit(1)

                        if unitState.isSyncing {
                            ProgressView()
                                .controlSize(.small)
                                .scaleEffect(0.75)
                                .hoverHint(presentation.syncSpinnerHint)
                        }
                    }

                    HStack(spacing: 4) {
                        if let sym = presentation.heroSymbolName {
                            Image(systemName: sym)
                                .font(.caption2)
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
                    viewState.showDetailsPopover.toggle()
                } label: {
                    Image(systemName: "info.circle")
                        .font(.subheadline)
                        .frame(minWidth: 24, minHeight: 24)
                }
                .buttonStyle(.borderless)
                .hoverHint(presentation.detailsButtonHint)
                .accessibilityLabel(L10n.string("details.button"))
                .popover(isPresented: $viewState.showDetailsPopover, arrowEdge: .bottom) {
                    UnitDetailsPopoverView(unitState: unitState, presentation: presentation)
                }

                Toggle("", isOn: Binding(
                    get: { state?.power ?? false },
                    set: { newPower in
                        appModel.setPower(newPower, for: unitState.id)
                    }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(!presentation.canControl || state == nil)
                .opacity(presentation.canControl ? 1.0 : 0.5)
                .hoverHint(presentation.powerToggleHint)
                .accessibilityLabel("\(unitState.config.name) \(L10n.powerOn)/\(L10n.powerOff)")
            }

            let pairingRowPres = SettingsPairingRowPresentation(unitState: unitState, language: appModel.language)
            if unitState.isReachable, unitState.snapshot != nil, pairingRowPres.showsPairButton {
                HStack(spacing: 8) {
                    HStack(spacing: 6) {
                        Image(systemName: "lock.fill")
                            .font(.caption)
                            .foregroundStyle(.orange)
                        Text(pairingRowPres.calloutText)
                            .font(.caption2)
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
                        .controlSize(.mini)
                        .disabled(pairingRowPres.pairButtonDisabled)
                        .hoverHint(pairingRowPres.pairButtonHint)
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 6)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.orange.opacity(0.12)))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.orange.opacity(0.35), lineWidth: 1))
            }

            if let state {
                if let errorCode = state.errorCode {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.octagon.fill")
                            .font(.caption2)
                        Text(
                            errorCode.uppercased().hasPrefix("M")
                                ? L10n.format("status.mode_conflict_standby", errorCode)
                                : L10n.format("status.hardware_fault", errorCode)
                        )
                        .font(.caption2.weight(.semibold))
                    }
                    .foregroundStyle(.red)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 5)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.red.opacity(0.10)))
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

                // Zero-shift setpoint row (minHeight 34)
                HStack(spacing: 12) {
                    if presentation.showsTemperatureSteppers {
                        let stdRange = presentation.capabilities.standardSetpointRange
                        let step = presentation.capabilities.setpointStepCelsius > 0 ? presentation.capabilities.setpointStepCelsius : 0.5
                        Button {
                            appModel.mutateUnit(unitState.id) {
                                $0.presetTemp = $0.presetTemp > stdRange.upperBound
                                    ? stdRange.upperBound
                                    : max(stdRange.lowerBound, $0.presetTemp - step)
                            }
                        } label: {
                            Image(systemName: "minus.circle.fill")
                                .font(.title3)
                                .frame(minWidth: 28, minHeight: 28)
                        }
                        .buttonStyle(.plain)
                        .disabled(!presentation.canControl || state.presetTemp <= stdRange.lowerBound)
                        .opacity(presentation.canControl ? 1.0 : 0.5)
                        .hoverHint(presentation.decrementTempHint)

                        Spacer()

                        VStack(spacing: 0) {
                            Text(presentation.vacantOrFrostBadgeText ?? presentation.setpointLabel)
                                .font(.caption2)
                                .foregroundStyle(presentation.vacantOrFrostBadgeText != nil ? .blue : .secondary)
                            Text(DisplayFormatters.temperature(state.presetTemp, locale: appModel.effectiveLocale, unit: appModel.temperatureUnit))
                                .font(.title3.weight(.semibold))
                                .monospacedDigit()
                        }
                        .hoverHint(presentation.setpointHint)

                        Spacer()

                        Button {
                            appModel.mutateUnit(unitState.id) {
                                $0.presetTemp = $0.presetTemp < stdRange.lowerBound
                                    ? stdRange.lowerBound
                                    : min(stdRange.upperBound, $0.presetTemp + step)
                            }
                        } label: {
                            Image(systemName: "plus.circle.fill")
                                .font(.title3)
                                .frame(minWidth: 28, minHeight: 28)
                        }
                        .buttonStyle(.plain)
                        .disabled(!presentation.canControl || state.presetTemp >= stdRange.upperBound)
                        .opacity(presentation.canControl ? 1.0 : 0.5)
                        .hoverHint(presentation.incrementTempHint)
                    } else {
                        Spacer()
                        Text(presentation.fanOnlyText)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .hoverHint(presentation.fanOnlyHint)
                        Spacer()
                    }
                }
                .frame(minHeight: 34)

                // Mode pills (monochrome when OFF; direct mode click powers ON)
                HStack(spacing: 4) {
                    ForEach(ACMode.uiOrder) { mode in
                        ModeButtonPill(
                            mode: mode,
                            isSelected: state.mode == mode,
                            usesActiveTint: presentation.usesActiveModeTint,
                            tint: presentation.modeTint(for: mode),
                            canControl: presentation.canControl,
                            conflictReason: presentation.modeConflictReasons[mode],
                            hint: presentation.modeHint(for: mode),
                            showIcon: false,
                            action: { appModel.selectMode(mode, for: unitState.id) }
                        )
                    }
                }

                // Custom 5-pill Fan speed row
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

                // Louvers, 3D-Auto & Self-Clean disclosure
                DisclosureGroup(isExpanded: $viewState.showVanes) {
                    VStack(alignment: .leading, spacing: 8) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(L10n.louverUDTitle)
                                .font(.caption2)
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
                                    .font(.caption2)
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

                        HStack(spacing: 14) {
                            Toggle(L10n.toggle3DAuto, isOn: Binding(
                                get: { state.entrust },
                                set: { newVal in
                                    appModel.mutateUnit(unitState.id) { $0.entrust = newVal }
                                }
                            ))
                            .toggleStyle(.switch)
                            .controlSize(.mini)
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
                            .controlSize(.mini)
                            .disabled(!presentation.canControl || !presentation.supportsSelfClean)
                            .opacity((presentation.canControl && presentation.supportsSelfClean) ? 1.0 : 0.5)
                            .hoverHint(presentation.activeSelfCleanHint)
                        }
                        .font(.caption)
                    }
                    .padding(.top, 6)
                } label: {
                    HStack(spacing: 6) {
                        Text(L10n.louverDisclosure)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(presentation.louverSummaryText)
                            .font(.caption2.weight(state.entrust && presentation.supports3DAuto ? .semibold : .regular))
                            .foregroundStyle(state.entrust && presentation.supports3DAuto && presentation.usesActiveModeTint ? activeTint : .secondary)
                    }
                    .hoverHint(presentation.louverDisclosureHint)
                }
            } else {
                ReachabilityIssueBanner(
                    unitState: unitState,
                    presentation: presentation,
                    appModel: appModel,
                    compact: true
                )
            }

            if state != nil && !unitState.isReachable {
                ReachabilityIssueBanner(
                    unitState: unitState,
                    presentation: presentation,
                    appModel: appModel,
                    compact: true
                )
            }

            // Gate the 1 Hz countdown behind active external lock state so
            // steady-state cards keep hover tracking stable.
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
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 12)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private func behaviorCalloutRow(_ callout: HardwareBehaviorCallout) -> some View {
        let accent: Color = callout.isWarmAccent ? .orange : .accentColor
        return HStack(spacing: 6) {
            Image(systemName: callout.symbolName)
                .font(.caption2)
                .foregroundStyle(accent)
            Text(callout.text)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 6).fill(accent.opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 6).stroke(accent.opacity(0.18), lineWidth: 1))
        .hoverHint(callout.hint)
    }

    private func bannerRow(text: String, isWarning: Bool, hint: String, onDismiss: (() -> Void)?) -> some View {
        HStack(spacing: 6) {
            Image(systemName: isWarning ? "exclamationmark.triangle.fill" : "info.circle")
                .font(.caption2)
            Text(text)
                .font(.caption2)
                .lineLimit(2)
            if let onDismiss {
                Spacer()
                Button(action: onDismiss) {
                    Image(systemName: "xmark.circle.fill")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
                .hoverHint(L10n.string("hint.dismiss_banner"))
            }
        }
        .foregroundStyle(isWarning ? Color.orange : Color.secondary)
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.05)))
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
