// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// LocalizationAndFormattingTests.swift — Suite 3: L10n, Strings & Formatters
//
// Validates on-disk Resources/{de,en}.lproj/{Localizable,InfoPlist}.strings
// key parity, locale-invariant TCP port formatting, locale-sensitive decimal
// temperature & energy formatting, and thread-safe concurrent L10n access.
// ============================================================================

import Foundation
import Testing
@testable import PolarBarCore

@Suite("Localization & DisplayFormatters Tests")
struct LocalizationAndFormattingTests {
    private var resourcesRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Resources", isDirectory: true)
    }

    @Test("On-disk de.lproj, en.lproj, and ja.lproj Localizable.strings & InfoPlist.strings parse cleanly with equal key sets")
    func stringsFilesParity() throws {
        for tableName in ["Localizable.strings", "InfoPlist.strings"] {
            let deURL = resourcesRoot.appendingPathComponent("de.lproj/\(tableName)")
            let enURL = resourcesRoot.appendingPathComponent("en.lproj/\(tableName)")
            let jaURL = resourcesRoot.appendingPathComponent("ja.lproj/\(tableName)")

            let deData = try Data(contentsOf: deURL)
            let enData = try Data(contentsOf: enURL)
            let jaData = try Data(contentsOf: jaURL)

            let deDict = try #require(
                try PropertyListSerialization.propertyList(from: deData, format: nil) as? [String: String]
            )
            let enDict = try #require(
                try PropertyListSerialization.propertyList(from: enData, format: nil) as? [String: String]
            )
            let jaDict = try #require(
                try PropertyListSerialization.propertyList(from: jaData, format: nil) as? [String: String]
            )

            #expect(!deDict.isEmpty)
            #expect(Set(deDict.keys) == Set(enDict.keys))
            #expect(Set(deDict.keys) == Set(jaDict.keys))

            for (key, value) in deDict {
                #expect(!value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty de value for \(key)")
            }
            for (key, value) in enDict {
                #expect(!value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty en value for \(key)")
            }
            for (key, value) in jaDict {
                #expect(!value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty ja value for \(key)")
            }
        }
    }

    @Test("DisplayFormatters.endpoint never groups port digits under de_DE locale")
    func endpointNeverGroupsPort() {
        let formatted = DisplayFormatters.endpoint(scheme: "https", host: "192.0.2.10", port: 51443)
        #expect(formatted == "HTTPS · 192.0.2.10:51443")
        #expect(!formatted.contains("51.443"))
    }

    @Test("DisplayFormatters formats temperatures and kWh per active Locale")
    func temperatureAndEnergyRespectLocale() {
        let deLocale = Locale(identifier: "de_DE")
        let enLocale = Locale(identifier: "en_US")
        let jaLocale = Locale(identifier: "ja_JP")

        #expect(DisplayFormatters.temperature(25.2, locale: deLocale) == "25,2 °C")
        #expect(DisplayFormatters.temperature(-0.6, locale: deLocale) == "-0,6 °C")
        #expect(DisplayFormatters.energyKWh(0.25, locale: deLocale) == "0,25 kWh")

        #expect(DisplayFormatters.temperature(25.2, locale: enLocale) == "25.2 °C")
        #expect(DisplayFormatters.temperature(-0.6, locale: enLocale) == "-0.6 °C")
        #expect(DisplayFormatters.energyKWh(0.25, locale: enLocale) == "0.25 kWh")

        #expect(DisplayFormatters.temperature(25.2, locale: jaLocale) == "25.2 °C")
        #expect(DisplayFormatters.temperature(-0.6, locale: jaLocale) == "-0.6 °C")
        #expect(DisplayFormatters.energyKWh(0.25, locale: jaLocale) == "0.25 kWh")
    }

    @Test("L10n handles 50 concurrent language reads/writes without races")
    func concurrentLanguageSwitchStress() async {
        let previous = L10n.currentLanguage
        defer { L10n.currentLanguage = previous }

        await withTaskGroup(of: Void.self) { group in
            for idx in 0..<50 {
                group.addTask {
                    let languages: [AppLanguage] = [.de, .en, .ja]
                    L10n.currentLanguage = languages[idx % languages.count]
                    let title = L10n.appTitle
                    #expect(!title.isEmpty)
                    let msg = L10n.errorUnitNotPaired
                    #expect(!msg.isEmpty)
                }
            }
        }
    }
}
