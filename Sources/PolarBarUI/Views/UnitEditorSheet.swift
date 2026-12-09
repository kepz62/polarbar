// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// UnitEditorSheet.swift — Hardened Vertical Unit Add/Edit Sheet
//
// Full-width vertical Form with `.roundedBorder` text fields for adding or
// editing an ACUnitConfig:
//   - Validates host/port/scheme via `EndpointSecurityValidator` (``).
//   - Rejects duplicate `(host, port)` endpoints (``).
//   - Displays an explicit unencrypted-HTTP warning when `scheme == "http"` (``).
//   - Never uses `@State` macros; local draft lives in an `ObservableObject`.
// ============================================================================

import PolarBarCore
import SwiftUI

private final class UnitEditorDraft: ObservableObject {
    static let customGroupTag = "__custom__"

    @Published var name: String
    @Published var host: String
    @Published var portText: String
    @Published var scheme: String
    @Published var groupChoice: String
    @Published var customGroupText: String

    let existingUnit: ACUnitConfig?
    let prefillAirconId: String
    let prefillTLSFingerprint: String?

    init(existingUnit: ACUnitConfig?, prefill: DiscoveredDevice? = nil, availableGroups: [String]) {
        self.existingUnit = existingUnit
        if let existing = existingUnit {
            self.name = existing.name
            self.host = existing.host
            self.portText = String(existing.port)
            self.scheme = existing.scheme
            self.prefillAirconId = existing.airconId
            self.prefillTLSFingerprint = nil
            let matched = availableGroups.first {
                $0.caseInsensitiveCompare(existing.outdoorGroupID) == .orderedSame
            }
            if let matched {
                self.groupChoice = matched
                self.customGroupText = ""
            } else {
                self.groupChoice = Self.customGroupTag
                self.customGroupText = existing.outdoorGroupID
            }
        } else if let prefill {
            self.name = prefill.name
            self.host = prefill.host
            self.portText = String(prefill.port)
            self.scheme = prefill.scheme
            self.prefillAirconId = prefill.airconId
            self.prefillTLSFingerprint = prefill.tlsFingerprint
            self.groupChoice = "standalone"
            self.customGroupText = ""
        } else {
            let defaultConnector = ACConnectorRegistry.shared.connector(for: ACConnectorRegistry.defaultConnectorID)
            self.name = ""
            self.host = ""
            self.portText = String(defaultConnector.defaultPort)
            self.scheme = defaultConnector.defaultScheme
            self.prefillAirconId = ""
            self.prefillTLSFingerprint = nil
            self.groupChoice = "standalone"
            self.customGroupText = ""
        }
    }

    var parsedPort: Int? {
        Int(portText.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    var trimmedHost: String {
        host.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var resolvedOutdoorGroupID: String {
        let raw = (groupChoice == Self.customGroupTag) ? customGroupText : groupChoice
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "standalone" : trimmed
    }

    var isValidEndpoint: Bool {
        guard (try? EndpointSecurityValidator.validateHost(trimmedHost)) != nil,
              let port = parsedPort,
              (try? EndpointSecurityValidator.validatePort(port)) != nil else {
            return false
        }
        return true
    }

    func buildConfig() -> ACUnitConfig {
        let validHost = trimmedHost
        let sanitizedName = EndpointSecurityValidator.sanitizeDisplayLabel(name)
        let defaultPort = ACConnectorRegistry.shared.connector(
            for: existingUnit?.connectorID ?? ACConnectorRegistry.defaultConnectorID
        ).defaultPort
        let validPort = parsedPort.flatMap { (1...65535).contains($0) ? $0 : nil } ?? defaultPort
        let sanitizedGroup = EndpointSecurityValidator.sanitizeDisplayLabel(resolvedOutdoorGroupID)
        let resolvedGroup = sanitizedGroup.isEmpty ? "standalone" : sanitizedGroup

        if var updated = existingUnit {
            updated.name = sanitizedName.isEmpty ? validHost : sanitizedName
            updated.host = validHost
            updated.port = validPort
            updated.scheme = scheme
            updated.outdoorGroupID = resolvedGroup
            return updated
        }

        return ACUnitConfig(
            name: sanitizedName.isEmpty ? validHost : sanitizedName,
            host: validHost,
            port: validPort,
            scheme: scheme,
            airconId: prefillAirconId,
            outdoorGroupID: resolvedGroup
        )
    }
}

/// Vertical sheet for creating or editing an `ACUnitConfig`.
public struct UnitEditorSheet: View {
    @ObservedObject public var appModel: AppModel
    @Environment(\.dismiss) private var dismiss
    @StateObject private var draft: UnitEditorDraft

    public init(appModel: AppModel, editing unit: ACUnitConfig? = nil, prefill: DiscoveredDevice? = nil) {
        self.appModel = appModel
        _draft = StateObject(
            wrappedValue: UnitEditorDraft(
                existingUnit: unit,
                prefill: prefill,
                availableGroups: appModel.availableOutdoorGroups
            )
        )
    }

    public var body: some View {
        let isDuplicate = draft.parsedPort.map {
            appModel.hasDuplicateEndpoint(host: draft.trimmedHost, port: $0, excluding: draft.existingUnit?.id)
        } ?? false
        let isDuplicateAirconId = !draft.prefillAirconId.isEmpty
            && appModel.hasDuplicateAirconId(draft.prefillAirconId, excluding: draft.existingUnit?.id)
        let canSave = draft.isValidEndpoint && !isDuplicate && !isDuplicateAirconId
        let pickerGroups = appModel.availableOutdoorGroups

        VStack(spacing: 0) {
            HStack {
                Text(draft.existingUnit == nil ? L10n.string("onboarding.add_manual") : draft.existingUnit!.name)
                    .font(.headline)
                Spacer()
            }
            .padding()

            Divider()

            Form {
                TextField(L10n.string("editor.room_name"), text: $draft.name)
                    .textFieldStyle(.roundedBorder)
                    .hoverHint(L10n.string("hint.editor.room_name"))

                TextField(L10n.string("editor.host"), text: $draft.host)
                    .textFieldStyle(.roundedBorder)
                    .hoverHint(L10n.string("hint.editor.host"))

                TextField(L10n.string("editor.port"), text: $draft.portText)
                    .textFieldStyle(.roundedBorder)
                    .hoverHint(L10n.string("hint.editor.port"))

                Picker(L10n.string("editor.protocol"), selection: $draft.scheme) {
                    Text(verbatim: "https").tag("https")
                    Text(verbatim: "http").tag("http")
                }
                .hoverHint(L10n.string("hint.editor.protocol"))

                if draft.scheme == "http" {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Text(L10n.string("editor.http_warning"))
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                    .hoverHint(L10n.string("hint.editor.http_warning"))
                }

                Picker(L10n.string("onboarding.group_label"), selection: $draft.groupChoice) {
                    ForEach(pickerGroups, id: \.self) { group in
                        if group == "main" {
                            Text(L10n.string("onboarding.group_main")).tag(group)
                        } else if group == "standalone" {
                            Text(L10n.string("onboarding.group_standalone")).tag(group)
                        } else {
                            Text(group).tag(group)
                        }
                    }
                    Text(L10n.string("editor.group.custom_option")).tag(UnitEditorDraft.customGroupTag)
                }
                .hoverHint(L10n.string("hint.editor.group_custom"))

                if draft.groupChoice == UnitEditorDraft.customGroupTag {
                    TextField(L10n.string("editor.group.custom_placeholder"), text: $draft.customGroupText)
                        .textFieldStyle(.roundedBorder)
                        .hoverHint(L10n.string("hint.editor.group_custom"))
                }

                Text(L10n.string("onboarding.group_help"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                if isDuplicate {
                    Text(L10n.string("editor.duplicate_endpoint"))
                        .font(.caption)
                        .foregroundStyle(.red)
                }
                if isDuplicateAirconId {
                    Text(L10n.format("config.duplicate_aircon_id", draft.prefillAirconId))
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }
            .formStyle(.grouped)

            Divider()

            HStack {
                Button(L10n.string("editor.cancel"), role: .cancel) {
                    dismiss()
                }
                .hoverHint(L10n.string("hint.editor.cancel"))

                Spacer()

                Button(draft.existingUnit == nil ? L10n.string("onboarding.add") : L10n.string("editor.save")) {
                    let config = draft.buildConfig()
                    let ok: Bool
                    if draft.existingUnit != nil {
                        ok = appModel.updateUnit(config)
                    } else if let fp = draft.prefillTLSFingerprint {
                        ok = appModel.addDiscoveredUnit(config, tlsFingerprint: fp)
                    } else {
                        ok = appModel.addUnit(config)
                    }
                    if ok {
                        dismiss()
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!canSave)
                .hoverHint(
                    canSave
                        ? L10n.string("hint.editor.save")
                        : L10n.string("hint.editor.save_disabled")
                )
            }
            .padding()
        }
        .frame(width: 440, height: 430)
        .environment(\.locale, appModel.effectiveLocale)
    }
}
