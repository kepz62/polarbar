// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// SettingsPairingRowPresentation.swift — Pairing Row Button & Status Model
//
// Enforces mutually exclusive Pair / Unpair button visibility so Settings
// never displays "Unpair" on an unpaired unit or "Pair Now" on an already
// paired unit, and disables actions cleanly when offline or slots are 4/4 full.
// Also provides pure, unit-tested hover hints explaining why buttons may be
// disabled and how hardware local/cloud account slots work.
// ============================================================================

import Foundation
import PolarBarCore

/// Pure presentation model for one unit row in Settings -> Pairing & Diagnostics.
public struct SettingsPairingRowPresentation: Equatable, Sendable {
    public let isPaired: Bool
    public let showsPairButton: Bool
    public let showsUnpairButton: Bool
    public let pairButtonDisabled: Bool
    public let unpairButtonDisabled: Bool
    public let statusText: String
    public let slotsText: String
    public let calloutText: String

    public let pairButtonHint: String
    public let unpairButtonHint: String
    public let slotsOverviewHint: String
    private let usesSharedSlot: Bool
    private let language: AppLanguage

    public init(unitState: UnitViewState, language: AppLanguage? = nil) {
        let lang = language ?? L10n.currentLanguage
        self.language = lang

        let snapshot = unitState.snapshot
        let paired = snapshot?.isPaired ?? false
        let usesSharedSlot = snapshot?.usesSharedAccountSlot ?? false
        self.usesSharedSlot = usesSharedSlot
        let slotsUsed = snapshot?.numOfAccount ?? 0
        let pairingModel = ACConnectorRegistry.shared
            .capabilities(for: unitState.config, state: unitState.displayedState)
            .pairingModel
        let maxSlotsOpt = pairingModel.maxSlots
        let maxSlots = maxSlotsOpt ?? Int.max
        let blockedBySlotLimit = !usesSharedSlot && slotsUsed >= maxSlots

        self.isPaired = paired || pairingModel == .none
        self.showsPairButton = !self.isPaired && pairingModel != .none
        self.showsUnpairButton = paired && pairingModel != .none
        self.pairButtonDisabled = !unitState.isReachable || unitState.isSyncing || snapshot == nil || blockedBySlotLimit
        self.unpairButtonDisabled = (!unitState.isReachable && !usesSharedSlot) || unitState.isSyncing

        func adaptSlotLimit(_ text: String) -> String {
            guard let maxSlotsOpt, maxSlotsOpt != 4 else { return text }
            return text
                .replacingOccurrences(of: "/4", with: "/\(maxSlotsOpt)")
                .replacingOccurrences(of: "/ 4", with: "/ \(maxSlotsOpt)")
                .replacingOccurrences(of: "4台", with: "\(maxSlotsOpt)台")
        }

        self.calloutText = adaptSlotLimit(L10n.format("pairing.callout", language: lang, slotsUsed))

        if snapshot != nil {
            self.statusText = self.isPaired
                ? L10n.string("pairing.paired", language: lang)
                : L10n.string("pairing.unpaired", language: lang)
            self.slotsText = maxSlotsOpt != nil
                ? adaptSlotLimit(L10n.format("pairing.slots_used", language: lang, slotsUsed))
                : "—"
        } else {
            self.statusText = L10n.string("status.unreachable", language: lang)
            self.slotsText = maxSlotsOpt != nil
                ? adaptSlotLimit(L10n.format("pairing.slots_used", language: lang, 0))
                : "—"
        }

        if !unitState.isReachable || snapshot == nil {
            self.pairButtonHint = L10n.string("hint.pairing.pair_unreachable", language: lang)
        } else if unitState.isSyncing {
            self.pairButtonHint = L10n.string("hint.pairing.pair_syncing", language: lang)
        } else if blockedBySlotLimit {
            self.pairButtonHint = L10n.string("hint.pairing.pair_full", language: lang)
        } else {
            self.pairButtonHint = L10n.string("hint.pairing.pair_enabled", language: lang)
        }

        self.unpairButtonHint = L10n.string("hint.pairing.unpair", language: lang)
        self.slotsOverviewHint = L10n.string("hint.pairing.slots_overview", language: lang)
    }

    /// Hover hint explaining one specific entry inside the 4-slot inspector box.
    public func slotEntryHint(isThisMac: Bool, isCloud: Bool, isEmpty: Bool) -> String {
        if isEmpty {
            return L10n.string("hint.pairing.slot_empty", language: language)
        }
        if isThisMac {
            if usesSharedSlot && isCloud {
                return L10n.string("hint.pairing.slot_shared_cloud_and_mac", language: language)
            }
            return L10n.string(
                isCloud ? "hint.pairing.slot_this_mac_cloud" : "hint.pairing.slot_this_mac_local",
                language: language
            )
        }
        return L10n.string(
            isCloud ? "hint.pairing.slot_foreign_cloud" : "hint.pairing.slot_other_local",
            language: language
        )
    }
}
