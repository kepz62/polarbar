// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// DiagnosticsWindowView.swift — Live Debug Console & Wire Trace Viewer
//
// Wrapped in NavigationStack with native `.searchable` (single search bar) and
// single-pass `filteredEntries` evaluation per body render. Displays live
// DiagnosticLogEntry records with expandable JSON wire payloads, 100% L10n
// localization, and universal hover hints across every control and log row.
// ============================================================================

import AppKit
import PolarBarCore
import SwiftUI

private enum DiagnosticsFilterMode: String, CaseIterable, Identifiable {
    case all
    case warningsAndErrors
    case pairingOnly

    var id: String { rawValue }

    var localizedTitle: String {
        switch self {
        case .all: return L10n.string("diagnostics.filter.all")
        case .warningsAndErrors: return L10n.string("diagnostics.filter.warnings_errors")
        case .pairingOnly: return L10n.string("diagnostics.filter.pairing")
        }
    }
}

private final class DiagnosticsFilterState: ObservableObject {
    @Published var selectedHost: String = "ALL"
    @Published var filterMode: DiagnosticsFilterMode = .all
    @Published var searchText: String = ""
    @Published var expandedEntryIDs: Set<UUID> = []
    @Published var copiedBanner: Bool = false
    var copiedBannerToken: UInt64 = 0

    func toggleExpanded(_ id: UUID) {
        if expandedEntryIDs.contains(id) {
            expandedEntryIDs.remove(id)
        } else {
            expandedEntryIDs.insert(id)
        }
    }
}

/// Live diagnostic log console window (`id: "diagnostics"`).
public struct DiagnosticsWindowView: View {
    @ObservedObject public var appModel: AppModel
    @StateObject private var filterState = DiagnosticsFilterState()

    private let timeFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss.SSS"
        return df
    }()

    public init(appModel: AppModel) {
        self.appModel = appModel
    }

    public var body: some View {
        Group {
            if appModel.requiresRiskDisclaimerAcceptance {
                RiskDisclaimerGateView(appModel: appModel)
            } else {
                diagnosticsBody
            }
        }
        .navigationTitle(L10n.diagnosticsTitle)
        .environment(\.locale, appModel.effectiveLocale)
    }

    private var diagnosticsBody: some View {
        let entries = computeFilteredEntries()

        return NavigationStack {
            VStack(spacing: 0) {
                HStack(spacing: 10) {
                    Picker(L10n.string("diagnostics.unit_picker"), selection: $filterState.selectedHost) {
                        Text(L10n.string("diagnostics.all_units")).tag("ALL")
                        ForEach(appModel.units) { unit in
                            Text("\(unit.name) (\(unit.host))").tag(unit.host)
                        }
                    }
                    .frame(maxWidth: 240)
                    .hoverHint(L10n.string("hint.diagnostics.unit_picker"))

                    Picker(L10n.string("diagnostics.filter"), selection: $filterState.filterMode) {
                        ForEach(DiagnosticsFilterMode.allCases) { mode in
                            Text(mode.localizedTitle).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 320)
                    .hoverHint(L10n.string("hint.diagnostics.filter"))

                    Spacer()
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)

                Divider()

                if entries.isEmpty {
                    ContentUnavailableView(
                        L10n.string("diagnostics.empty_title"),
                        systemImage: "ladybug",
                        description: Text(L10n.string("diagnostics.empty_description"))
                    )
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 6) {
                            ForEach(entries.reversed()) { entry in
                                DiagnosticRowView(
                                    entry: entry,
                                    timeString: timeFormatter.string(from: entry.timestamp),
                                    isExpanded: filterState.expandedEntryIDs.contains(entry.id),
                                    onToggle: {
                                        if entry.wirePayload != nil {
                                            filterState.toggleExpanded(entry.id)
                                        }
                                    }
                                )
                            }
                        }
                        .padding(12)
                    }
                }

                Divider()

                HStack(spacing: 12) {
                    Toggle(L10n.string("settings.verbose_logging"), isOn: $appModel.verboseWireLogging)
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        .font(.caption)
                        .hoverHint(L10n.string("hint.diagnostics.verbose_logging"))

                    Spacer()

                    if filterState.copiedBanner {
                        Text(L10n.string("diagnostics.copied_banner"))
                            .font(.caption)
                            .foregroundStyle(.green)
                    }

                    Text(verbatim: "\(entries.count) / \(appModel.diagnosticLogs.count)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                        .hoverHint(L10n.string("hint.diagnostics.entry_count"))
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(Color(nsColor: .windowBackgroundColor))
            }
            .searchable(text: $filterState.searchText, prompt: L10n.string("diagnostics.search_prompt"))
            .toolbar {
                ToolbarItemGroup(placement: .automatic) {
                    Button {
                        Task { await appModel.refreshAll() }
                    } label: {
                        Label(L10n.string("diagnostics.test_now"), systemImage: "arrow.clockwise")
                    }
                    .toolbarHoverHint(L10n.string("hint.diagnostics.test_now"))

                    Button {
                        let report = appModel.buildDiagnosticsReport()
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(report, forType: .string)
                        filterState.copiedBannerToken &+= 1
                        let token = filterState.copiedBannerToken
                        filterState.copiedBanner = true
                        Task { @MainActor in
                            try? await Task.sleep(for: .seconds(2.5))
                            guard filterState.copiedBannerToken == token else { return }
                            filterState.copiedBanner = false
                        }
                    } label: {
                        Label(L10n.string("diagnostics.copy_report"), systemImage: "doc.on.doc")
                    }
                    .toolbarHoverHint(L10n.string("hint.diagnostics.copy_report"))

                    Button {
                        appModel.revealLogFileInFinder()
                    } label: {
                        Label(L10n.string("diagnostics.reveal_log"), systemImage: "folder")
                    }
                    .toolbarHoverHint(L10n.string("hint.diagnostics.reveal_log"))

                    Button(role: .destructive) {
                        appModel.clearDiagnosticLogs()
                    } label: {
                        Label(L10n.string("diagnostics.clear"), systemImage: "trash")
                    }
                    .toolbarHoverHint(L10n.string("hint.diagnostics.clear"))
                }
            }
        }
        .onChange(of: appModel.units) { _, newUnits in
            if filterState.selectedHost != "ALL",
               !newUnits.contains(where: { $0.host == filterState.selectedHost }) {
                filterState.selectedHost = "ALL"
            }
        }
    }

    private func computeFilteredEntries() -> [DiagnosticLogEntry] {
        let query = filterState.searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        return appModel.diagnosticLogs.filter { entry in
            if filterState.selectedHost != "ALL", entry.unitHost != filterState.selectedHost {
                return false
            }

            switch filterState.filterMode {
            case .all:
                break
            case .warningsAndErrors:
                if entry.level != .warning && entry.level != .error {
                    return false
                }
            case .pairingOnly:
                if entry.category != "pairing" && !entry.message.lowercased().contains("pair") {
                    return false
                }
            }

            if !query.isEmpty {
                let haystack = [
                    entry.category,
                    entry.unitHost ?? "",
                    entry.message,
                    entry.wirePayload ?? ""
                ].joined(separator: " ").lowercased()
                if !haystack.contains(query) {
                    return false
                }
            }
            return true
        }
    }
}

private struct DiagnosticRowView: View {
    let entry: DiagnosticLogEntry
    let timeString: String
    let isExpanded: Bool
    let onToggle: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .top, spacing: 6) {
                Text(verbatim: timeString)
                    .foregroundStyle(.secondary)

                Text(verbatim: "[\(entry.level.tag)]")
                    .fontWeight(.semibold)
                    .foregroundStyle(levelColor)
                    .frame(width: 54, alignment: .leading)

                Text(verbatim: "[\(entry.category)]")
                    .foregroundStyle(.secondary)

                if let host = entry.unitHost {
                    Text(verbatim: "[\(host)]")
                        .foregroundStyle(Color.accentColor)
                }

                Text(entry.message)
                    .foregroundStyle(entry.level == .error ? .red : .primary)
                    .textSelection(.enabled)

                Spacer()

                if entry.wirePayload != nil {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .font(.system(.caption, design: .monospaced))
            .contentShape(Rectangle())
            .onTapGesture(perform: onToggle)
            .hoverHint(entry.wirePayload != nil ? L10n.string("hint.diagnostics.row_expandable") : nil)

            if isExpanded, let payload = entry.wirePayload {
                Text(verbatim: payload)
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.05)))
            }
        }
        .padding(8)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(entry.level == .error ? Color.red.opacity(0.06) : Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(Color.primary.opacity(0.06), lineWidth: 1)
        )
    }

    private var levelColor: Color {
        switch entry.level {
        case .debug: return .secondary
        case .info: return .blue
        case .warning: return .orange
        case .error: return .red
        }
    }
}
