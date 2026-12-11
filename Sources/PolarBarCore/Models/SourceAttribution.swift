// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// SourceAttribution.swift — Modular Technical & Community Attribution Catalog
//
// Provides structured, Sendable source citations for external community
// interoperability projects, published HVAC technical/safety manuals, Apple
// HomeKit non-commercial protocol references, and IETF RFCs without leaking
// connector-specific protocol details into PolarBarUI.
// ============================================================================

import Foundation

/// High-level domain grouping for technical, safety, and community attributions.
public enum SourceAttributionCategory: String, CaseIterable, Sendable, Identifiable {
    case protocolAndFirmware
    case hardwareAndSafety
    case homeKitAndStandards

    public var id: String { rawValue }

    /// Localization key for the category section heading in Settings -> About & Legal.
    public var titleLocalizationKey: String {
        switch self {
        case .protocolAndFirmware:
            return "about.sources.category.protocol"
        case .hardwareAndSafety:
            return "about.sources.category.hardware"
        case .homeKitAndStandards:
            return "about.sources.category.standards"
        }
    }
}

/// Clickable external reference link attached to a `SourceAttribution`.
public struct SourceAttributionLink: Equatable, Sendable, Identifiable {
    public let id: String
    public let label: String
    public let url: URL

    public init(label: String, url: URL) {
        self.id = "\(label)|\(url.absoluteString)"
        self.label = label
        self.url = url
    }
}

/// Structured citation for an external project, manual series, or open specification.
public struct SourceAttribution: Equatable, Sendable, Identifiable {
    public let id: String
    public let category: SourceAttributionCategory
    public let title: String
    public let authorsOrIssuer: String
    public let licenseOrKindBadge: String
    public let summaryLocalizationKey: String
    public let links: [SourceAttributionLink]

    public init(
        id: String,
        category: SourceAttributionCategory,
        title: String,
        authorsOrIssuer: String,
        licenseOrKindBadge: String,
        summaryLocalizationKey: String,
        links: [SourceAttributionLink]
    ) {
        self.id = id
        self.category = category
        self.title = title
        self.authorsOrIssuer = authorsOrIssuer
        self.licenseOrKindBadge = licenseOrKindBadge
        self.summaryLocalizationKey = summaryLocalizationKey
        self.links = links
    }
}

/// Aggregates core platform attributions (HomeKit HAP-IP R2, HomeKitADK, IETF RFCs)
/// with connector-specific attributions dynamically queried from `ACConnectorRegistry`.
public enum SourceAttributionCatalog {
    /// Platform-wide HomeKit, cryptographic, and IETF standards citations.
    public static let coreAttributions: [SourceAttribution] = [
        SourceAttribution(
            id: "apple-hap-ip-r2",
            category: .homeKitAndStandards,
            title: "HomeKit Accessory Protocol Specification (Non-Commercial R2)",
            authorsOrIssuer: "Apple Inc.",
            licenseOrKindBadge: "HAP-IP R2",
            summaryLocalizationKey: "about.source.hap_spec.summary",
            links: [
                SourceAttributionLink(
                    label: "developer.apple.com/homekit",
                    url: URL(string: "https://developer.apple.com/homekit/")!
                )
            ]
        ),
        SourceAttribution(
            id: "apple-homekit-adk",
            category: .homeKitAndStandards,
            title: "Apple HomeKitADK & Homebridge fast-srp-hap",
            authorsOrIssuer: "Apple Inc. · Homebridge Contributors",
            licenseOrKindBadge: "Apache-2.0 · MIT",
            summaryLocalizationKey: "about.source.homekit_adk.summary",
            links: [
                SourceAttributionLink(
                    label: "apple/HomeKitADK",
                    url: URL(string: "https://github.com/apple/HomeKitADK")!
                ),
                SourceAttributionLink(
                    label: "homebridge/fast-srp-hap",
                    url: URL(string: "https://github.com/homebridge/fast-srp-hap")!
                )
            ]
        ),
        SourceAttribution(
            id: "ietf-rfcs",
            category: .homeKitAndStandards,
            title: "IETF RFC 5054, 5869, 7748, 8032, 8439, 9110/9112, 1918/4193/5737",
            authorsOrIssuer: "Internet Engineering Task Force (IETF)",
            licenseOrKindBadge: "IETF RFC",
            summaryLocalizationKey: "about.source.ietf_rfcs.summary",
            links: [
                SourceAttributionLink(
                    label: "rfc-editor.org",
                    url: URL(string: "https://www.rfc-editor.org/")!
                ),
                SourceAttributionLink(
                    label: "RFC 5054 (SRP-6a)",
                    url: URL(string: "https://www.rfc-editor.org/rfc/rfc5054")!
                )
            ]
        )
    ]

    /// Deduplicated ordered list of all connector and core attributions.
    public static func allAttributions(registry: ACConnectorRegistry = .shared) -> [SourceAttribution] {
        var seen = Set<String>()
        var result: [SourceAttribution] = []
        let combined = registry.registeredConnectors.flatMap(\.sourceAttributions) + coreAttributions
        for item in combined where seen.insert(item.id).inserted {
            result.append(item)
        }
        return result
    }

    /// Attributions grouped deterministically by `SourceAttributionCategory`.
    public static func sections(
        registry: ACConnectorRegistry = .shared
    ) -> [(category: SourceAttributionCategory, items: [SourceAttribution])] {
        let all = allAttributions(registry: registry)
        return SourceAttributionCategory.allCases.compactMap { category in
            let matching = all.filter { $0.category == category }
            return matching.isEmpty ? nil : (category, matching)
        }
    }
}
