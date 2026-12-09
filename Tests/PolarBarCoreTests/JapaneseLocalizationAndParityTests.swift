// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// JapaneseLocalizationAndParityTests.swift — Suite 25: Japanese (ja) Localization
//
// Strict RED -> GREEN -> REFACTOR TDD tests for Iteration 3.1.0:
//   1. 6-way key parity across `Resources/{de,en,ja}.lproj/Localizable.strings`
//      and `L10n.{de,en,ja}FallbackKeys`, plus 3-way `InfoPlist.strings` parity
//      with zero empty values and zero unresolved key lookups.
//   2. Authentic Japanese Kana/Kanji presence and canonical split-AC / Apple Home HIG
//      terminology (`冷房`, `暖房`, `除湿`, `送風`, `自動`, `3Dオート`, `内部クリーン`,
//      `予熱・ホットキープ`).
//   3. Automated printf format-specifier positional type-signature verification
//      across EVERY key in `de`, `en`, and `ja`, plus live `hint.menubar.summary`
//      word-order reversal (`"3台中1台"` via `%2$d`, `%1$d`, `%3$@`).
//   4. Ordered `AppLanguage.resolveSystemLanguageCode(preferredLanguages:)`,
//      `AppConfig` `"language": "ja"` Codable round-trip, and `ja_JP`
//      `DisplayFormatters` (`.` decimals + ungrouped `:51443` TCP port).
//   5. `UnitCardPresentation`, `SettingsPairingRowPresentation`,
//      `MenuBarSummaryPresentation`, and `MenuBarQuickMenuSpec` under `.ja`, plus
//      100% invariant-English `polarbar` CLI isolation when `language == .ja`.
// ============================================================================

import Foundation
import Testing
@testable import PolarBarCore
@testable import PolarBarUI

@Suite("Japanese (ja) Localization, Format-Specifier Safety & 6-Way Parity Tests")
struct JapaneseLocalizationAndParityTests {

    private var resourcesRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Resources", isDirectory: true)
    }

    private func loadStrings(lang: String, table: String) throws -> [String: String] {
        let url = resourcesRoot.appendingPathComponent("\(lang).lproj/\(table)")
        let data = try Data(contentsOf: url)
        return try #require(
            try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: String],
            "Failed parsing \(lang).lproj/\(table)"
        )
    }

    /// Parses printf placeholders (`%d`, `%@`, `%2$d`, `%.1f`, etc., skipping `%%`) into `[argIndex: typeChar]`.
    private func printfTypeSignature(for template: String) -> [Int: Character] {
        // Matches `%` followed by optional `N$`, optional flags/width/precision, and conversion char.
        let pattern = #"%([1-9][0-9]*\$)?[-+# 0]*([0-9]+)?(\.[0-9]+)?[%dDuUxXoOfFeEgGaAcCsSpn@]"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [:] }
        let nsRange = NSRange(template.startIndex..<template.endIndex, in: template)
        let matches = regex.matches(in: template, options: [], range: nsRange)

        var nextImplicit = 1
        var hasPositional = false
        var hasNonPositional = false
        var signature: [Int: Character] = [:]
        for m in matches {
            guard let fullRange = Range(m.range, in: template) else { continue }
            let token = String(template[fullRange])
            if token == "%%" { continue }
            guard let conv = token.last else { continue }
            let index: Int
            if m.range(at: 1).location != NSNotFound,
               let posRange = Range(m.range(at: 1), in: template) {
                hasPositional = true
                let digits = template[posRange].dropLast() // strip trailing "$"
                index = Int(digits) ?? nextImplicit
            } else {
                hasNonPositional = true
                index = nextImplicit
                nextImplicit += 1
            }
            signature[index] = conv
        }
        #expect(!(hasPositional && hasNonPositional), "Cannot mix positional (%N$) and non-positional printf specifiers: \(template)")
        return signature
    }

    private func containsJapaneseScript(_ text: String) -> Bool {
        text.range(of: #"[\p{Hiragana}\p{Katakana}\p{Han}]"#, options: .regularExpression) != nil
    }

    @Test("6-way Localizable.strings + 3-way InfoPlist.strings key parity, non-empty values, and zero unresolved keys")
    func sixWayKeyParityAndNonEmpty() throws {
        let deDisk = try loadStrings(lang: "de", table: "Localizable.strings")
        let enDisk = try loadStrings(lang: "en", table: "Localizable.strings")
        let jaDisk = try loadStrings(lang: "ja", table: "Localizable.strings")

        #expect(!deDisk.isEmpty)
        #expect(Set(deDisk.keys) == Set(enDisk.keys))
        #expect(Set(deDisk.keys) == Set(jaDisk.keys))
        #expect(Set(deDisk.keys) == L10n.deFallbackKeys)
        #expect(Set(enDisk.keys) == L10n.enFallbackKeys)
        #expect(Set(jaDisk.keys) == L10n.jaFallbackKeys)

        for key in deDisk.keys {
            let jaVal = jaDisk[key] ?? ""
            #expect(!jaVal.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty ja value for \(key)")
            let resolved = L10n.string(key, language: .ja)
            #expect(!resolved.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty L10n.ja value for \(key)")
            #expect(resolved != key, "Unresolved ja key: \(key)")
        }

        // InfoPlist.strings 3-way parity
        let deInfo = try loadStrings(lang: "de", table: "InfoPlist.strings")
        let enInfo = try loadStrings(lang: "en", table: "InfoPlist.strings")
        let jaInfo = try loadStrings(lang: "ja", table: "InfoPlist.strings")
        #expect(Set(deInfo.keys) == Set(enInfo.keys))
        #expect(Set(deInfo.keys) == Set(jaInfo.keys))
        #expect(jaInfo["CFBundleDisplayName"] == "PolarBar")
        #expect(jaInfo["CFBundleName"] == "PolarBar")
        #expect(containsJapaneseScript(jaInfo["NSLocalNetworkUsageDescription"] ?? ""))
    }

    @Test("Japanese translations use authentic Japanese HVAC terminology and cover all prose/UI keys")
    func authenticJapaneseTerminology() throws {
        let jaDisk = try loadStrings(lang: "ja", table: "Localizable.strings")

        // Canonical split-AC Japan terminology
        #expect(L10n.string("mode.auto", language: .ja) == "自動")
        #expect(L10n.string("mode.cool", language: .ja) == "冷房")
        #expect(L10n.string("mode.heat", language: .ja) == "暖房")
        #expect(L10n.string("mode.dry", language: .ja) == "除湿")
        #expect(L10n.string("mode.fan", language: .ja) == "送風")
        #expect(L10n.string("toggle.3d_auto", language: .ja) == "3Dオート")
        #expect(L10n.string("toggle.self_clean", language: .ja) == "内部クリーン")
        #expect(L10n.string("status.heating_warmstart", language: .ja) == "予熱・ホットキープ")
        #expect(L10n.string("settings.language.ja", language: .ja) == "日本語")
        #expect(L10n.string("settings.language.ja", language: .de) == "日本語")
        #expect(L10n.string("settings.language.ja", language: .en) == "日本語")

        let universalNonJapaneseKeys: Set<String> = [
            "fan.1", "fan.2", "fan.3", "fan.4",
            "settings.tab.homekit",
            "settings.language.de", "settings.language.en",
            "settings.protocol.http", "settings.protocol.https",
            "settings.group.main", "settings.group.standalone",
            "diagnostics.unit.all"
        ]

        for (key, value) in jaDisk where !universalNonJapaneseKeys.contains(key) {
            // Skip pure brand/numeric keys if identical across all languages; check all descriptive strings contain Japanese script.
            let enVal = L10n.string(key, language: .en)
            if value != enVal {
                #expect(containsJapaneseScript(value), "Expected Kana/Kanji in ja value for '\(key)': \(value)")
            }
            if key.hasPrefix("hint.") {
                #expect(containsJapaneseScript(value), "Hint '\(key)' must be Japanese: \(value)")
                #expect(value.count >= 15, "Japanese hint '\(key)' must be >= 15 chars: \(value)")
            }
        }
    }

    @Test("Every localization key preserves exact printf argument index and type signature across de, en, and ja")
    func printfFormatSpecifierParityAndLiveFormatting() throws {
        let deDisk = try loadStrings(lang: "de", table: "Localizable.strings")
        let enDisk = try loadStrings(lang: "en", table: "Localizable.strings")
        let jaDisk = try loadStrings(lang: "ja", table: "Localizable.strings")

        for key in deDisk.keys {
            let deSig = printfTypeSignature(for: deDisk[key] ?? "")
            let enSig = printfTypeSignature(for: enDisk[key] ?? "")
            let jaSig = printfTypeSignature(for: jaDisk[key] ?? "")

            #expect(deSig == enSig, "Format specifier mismatch de vs en for '\(key)'")
            #expect(enSig == jaSig, "Format specifier mismatch en vs ja for '\(key)': en=\(enSig), ja=\(jaSig)")
        }

        // Verify Japanese word-order reversal on hint.menubar.summary (`%2$d台中%1$d台...%3$@`).
        let summary = L10n.format("hint.menubar.summary", language: .ja, 1, 3, " (Ø 26 °C)")
        #expect(summary.contains("3台中1台"))
        #expect(!summary.contains("1台中3台"))
        #expect(summary.contains("(Ø 26 °C)"))

        // Live-format every multi-arg key safely with matching Swift arguments.
        let compressor = L10n.format("status.compressor_protection", language: .ja, 42)
        #expect(compressor.contains("42"))
        let slots = L10n.format("pairing.slots_used", language: .ja, 2)
        #expect(slots.contains("2 / 4"))
        let pairedHK = L10n.format("homekit.status.paired", language: .ja, 2, 1)
        #expect(pairedHK.contains("2") && pairedHK.contains("1"))
        let lockHint = L10n.format("hint.substate.compressor_protection", language: .ja, 95)
        #expect(lockHint.contains("95"))
        let endpoint = L10n.format("config.duplicate_endpoint", language: .ja, "192.0.2.10", 51443)
        #expect(endpoint.contains("192.0.2.10") && (endpoint.contains("51,443") || endpoint.contains("51443")))
    }

    @Test("AppLanguage.resolveSystemLanguageCode, AppConfig JSON 'ja' round-trip, and ja_JP DisplayFormatters behave per spec")
    func systemLanguageResolutionConfigRoundTripAndFormatters() throws {
        #expect(AppLanguage.resolveSystemLanguageCode(preferredLanguages: ["ja-JP", "en-US"]) == "ja")
        #expect(AppLanguage.resolveSystemLanguageCode(preferredLanguages: ["fr-FR", "ja-JP", "en-US"]) == "ja")
        #expect(AppLanguage.resolveSystemLanguageCode(preferredLanguages: ["zh-Hans", "en-GB"]) == "en")
        #expect(AppLanguage.resolveSystemLanguageCode(preferredLanguages: ["es-ES"]) == "en")

        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PB-Suite25-Config-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let configURL = dir.appendingPathComponent("config.json")
        let store = AppConfigStore(fileURL: configURL)
        try store.save(AppConfig(language: .ja, units: []))
        let rawText = try String(contentsOf: configURL, encoding: .utf8)
        #expect(rawText.contains(#""language" : "ja""#))
        let reloaded = try store.loadExisting()
        #expect(reloaded.language == .ja)

        let jaLocale = AppLanguage.ja.locale
        #expect(DisplayFormatters.temperature(25.2, locale: jaLocale) == "25.2 °C")
        #expect(DisplayFormatters.temperature(-0.6, locale: jaLocale) == "-0.6 °C")
        #expect(DisplayFormatters.energyKWh(0.25, locale: jaLocale) == "0.25 kWh")
        #expect(DisplayFormatters.endpoint(scheme: "https", host: "192.0.2.10", port: 51443) == "HTTPS · 192.0.2.10:51443")
    }

    @Test("All Presentation models, MenuBarQuickMenuSpec under .ja, and polarbar invariant-English CLI isolation under .ja")
    func presentationsQuickMenuAndInvariantEnglishCLIUnderJapanese() async throws {

        let unit = ACUnitConfig(
            id: UUID(),
            name: "Living Room",
            host: "192.0.2.99",
            airconId: "cc0000000099",
            outdoorGroupID: "main"
        )

        var coolingState = UnitViewState(config: unit)
        coolingState.isReachable = true
        coolingState.snapshot = UnitSnapshot(
            state: ACState(power: true, mode: .cool, presetTemp: 24.5, indoorTemp: 26.2, outdoorTemp: 31.0),
            airconId: unit.airconId,
            numOfAccount: 1,
            isPaired: true
        )
        coolingState.displayedState = coolingState.snapshot?.state

        let coolingPres = UnitCardPresentation(
            unitState: coolingState,
            operatingSubstate: .compressorProtection(remainingSeconds: 60),
            modeConflictReasons: [:],
            locale: AppLanguage.ja.locale,
            language: .ja
        )
        #expect(containsJapaneseScript(coolingPres.heroSubtitle))
        #expect(coolingPres.statusDotHint.count >= 15)
        #expect(coolingPres.compressorTelemetryHint.count >= 15)

        let barPres = MenuBarSummaryPresentation(
            units: [unit],
            unitStates: [unit.id: coolingState],
            showTempsInMenuBar: true,
            language: .ja
        )
        #expect(containsJapaneseScript(barPres.hoverHint))
        #expect(barPres.hoverHint.count >= 15)

        let pairingPres = SettingsPairingRowPresentation(unitState: coolingState, language: .ja)
        #expect(containsJapaneseScript(pairingPres.unpairButtonHint))
        #expect(pairingPres.unpairButtonHint.count >= 15)

        let quickNodes = MenuBarQuickMenuSpec.buildNodes(
            anyPairedUnitPoweredOn: true,
            pairedUnitsPoweredOnCount: 1,
            showTempsInMenuBar: true,
            alwaysShowInDock: false,
            pollingInterval: 15,
            language: .ja
        )
        let langMenu = quickNodes.first {
            if case .submenu(let t, _) = $0, t == L10n.string("settings.language", language: .ja) { return true }
            return false
        }
        #expect(langMenu != nil)

        // Verify polarbar CLI stays 100% invariant English even when config.json & L10n.currentLanguage are .ja (``)!
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PB-Suite25-CLI-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        let idURL = dir.appendingPathComponent("identity.json")
        try POSIXSafeFileIO.writeAtomicFile0600(
            try JSONEncoder().encode(AppIdentity(operatorId: opId, deviceId: "mac-aabbccddeeff", pairedAirconIds: [])),
            to: idURL
        )

        let configURL = dir.appendingPathComponent("config.json")
        try AppConfigStore(fileURL: configURL).save(AppConfig(language: .ja, units: [unit]))

        let dev = SimulatedACDevice(airconId: unit.airconId, localOperators: [], state: ACState(power: false, mode: .cool, presetTemp: 23.0))
        let runner = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: IdentityStore(fileURL: idURL, legacyDefaults: nil),
            transportFactory: { _ in dev },
            minRequestInterval: .zero,
            enforceRiskDisclaimer: false
        )

        let statusOut = await runner.run(arguments: ["polarbar", "status"], lockTimeoutSeconds: 1.0)
        #expect(statusOut.exitCode == 0)
        #expect(!containsJapaneseScript(statusOut.stdout))
        #expect(statusOut.stdout.contains("Living Room"))

        let rejectedOut = await runner.run(arguments: ["polarbar", "on", "Living Room", "--json"], lockTimeoutSeconds: 1.0)
        #expect(rejectedOut.exitCode == 2)
        #expect(!containsJapaneseScript(rejectedOut.stdout))
        #expect(!containsJapaneseScript(rejectedOut.stderr))
        #expect(rejectedOut.stdout.contains("not paired"))
    }
}
