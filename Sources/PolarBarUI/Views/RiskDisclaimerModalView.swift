// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// RiskDisclaimerModalView.swift — First-Launch Risk Gate & Legal Notice Cards
//
// Renders the mandatory first-launch hardware-risk, zero-warranty, and
// non-affiliation acknowledgment view (`RiskDisclaimerGateView`) as well as
// the reusable `LegalDisclaimerSectionsView` displayed inside Settings -> About.
// ============================================================================

import AppKit
import PolarBarCore
import SwiftUI

/// Reusable three-card legal notice block shared by the First-Launch Gate and Settings -> About & Legal.
public struct LegalDisclaimerSectionsView: View {
    public init() {}

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            disclaimerCard(
                icon: "person.crop.circle.badge.exclamationmark",
                tint: .blue,
                heading: L10n.string("disclaimer.affiliation_heading"),
                bodyText: L10n.string("disclaimer.affiliation_body")
            )

            disclaimerCard(
                icon: "flame.fill",
                tint: .orange,
                heading: L10n.string("disclaimer.risk_heading"),
                bodyText: L10n.string("disclaimer.risk_body")
            )

            disclaimerCard(
                icon: "exclamationmark.shield.fill",
                tint: .red,
                heading: L10n.string("disclaimer.liability_heading"),
                bodyText: L10n.string("disclaimer.liability_body")
            )
        }
    }

    private func disclaimerCard(icon: String, tint: Color, heading: String, bodyText: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .font(.title3)
                .foregroundStyle(tint)
                .frame(width: 24)
                .padding(.top, 2)

            VStack(alignment: .leading, spacing: 4) {
                Text(heading)
                    .font(.subheadline.weight(.semibold))
                Text(bodyText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(tint.opacity(0.25), lineWidth: 1)
        )
    }
}

/// Full-window mandatory first-launch acknowledgment gate blocking all hardware/network access until accepted.
public struct RiskDisclaimerGateView: View {
    @ObservedObject public var appModel: AppModel

    public init(appModel: AppModel) {
        self.appModel = appModel
    }

    public var body: some View {
        VStack(spacing: 0) {
            HStack {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.title2)
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.string("disclaimer.title"))
                        .font(.headline)
                    Text(L10n.string("disclaimer.subtitle"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Picker("", selection: $appModel.language) {
                    Text(L10n.string("settings.language.en")).tag(AppLanguage.en)
                    Text(L10n.string("settings.language.de")).tag(AppLanguage.de)
                    Text(L10n.string("settings.language.ja")).tag(AppLanguage.ja)
                    Text(L10n.string("settings.language.system")).tag(AppLanguage.system)
                }
                .labelsHidden()
                .frame(width: 140)
            }
            .padding(18)

            Divider()

            ScrollView {
                LegalDisclaimerSectionsView()
                    .padding(18)
            }

            Divider()

            HStack(spacing: 12) {
                Button(role: .destructive) {
                    NSApplication.shared.terminate(nil)
                } label: {
                    Text(L10n.string("disclaimer.decline_quit_button"))
                }

                Spacer()

                Button {
                    appModel.acceptRiskDisclaimer()
                } label: {
                    Text(L10n.string("disclaimer.accept_button"))
                        .fontWeight(.semibold)
                }
                .buttonStyle(.borderedProminent)
            }
            .padding(16)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .environment(\.locale, appModel.effectiveLocale)
    }
}
