// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// AppConfigStoreTests.swift — Suite 2: JSON Config Persistence & Repo Hygiene
//
// Tests first-run config.json creation, optional seed import, minimal hand-
// written JSON decoding + UUID stabilization, non-destructive malformed-JSON
// safety, polling interval normalization, and source-tree hygiene.
// ============================================================================

import Foundation
import Testing
@testable import PolarBarCore

@Suite("AppConfigStore & Source Hygiene Tests")
struct AppConfigStoreTests {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolarBarAppConfigTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("First-run creates empty units config with system language, unaccepted disclaimer, and unescaped JSON")
    func firstRunCreation() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let target = dir.appendingPathComponent("config.json")
        let store = AppConfigStore(fileURL: target, seedFileURLs: [])
        let config = try store.load()

        #expect(config.schemaVersion == 2)
        #expect(config.language == .system)
        #expect(config.riskDisclaimerAccepted == false)
        #expect(config.menuBarStyle == .smart)
        #expect(config.pollingIntervalSeconds == 15)
        #expect(config.alwaysShowInDock == false)
        #expect(config.verboseWireLogging == false)
        #expect(config.units.isEmpty)

        let raw = try String(contentsOf: target, encoding: .utf8)
        #expect(raw.hasSuffix("\n"))
        #expect(!raw.contains("\\/"))
    }

    @Test("Imports valid seed config.json on first run when target is missing")
    func seedImportOnFirstRun() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let seed = dir.appendingPathComponent("seed.json")
        let target = dir.appendingPathComponent("nested/config.json")
        let seedJSON = """
        {
          "language": "en",
          "pollingIntervalSeconds": 10,
          "units": [
            {
              "name": "Test Room",
              "host": "192.0.2.10"
            }
          ]
        }
        """
        try seedJSON.write(to: seed, atomically: true, encoding: .utf8)

        let store = AppConfigStore(fileURL: target, seedFileURLs: [seed])
        let loaded = try store.load()

        #expect(loaded.language == .en)
        #expect(loaded.pollingIntervalSeconds == 10)
        #expect(loaded.units.count == 1)
        #expect(loaded.units[0].name == "Test Room")
        #expect(loaded.units[0].host == "192.0.2.10")
        #expect(loaded.units[0].port == 51443)
        #expect(loaded.units[0].scheme == "https")
        #expect(loaded.units[0].outdoorGroupID == "main")
        #expect(FileManager.default.fileExists(atPath: target.path))
    }

    @Test("Minimal hand-written JSON decodes defaults and stabilizes missing unit UUIDs")
    func minimalJSONAndUUIDStabilization() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let target = dir.appendingPathComponent("config.json")
        let minimal = """
        {
          "pollingIntervalSeconds": 99,
          "units": [
            {
              "name": "Guest Room",
              "host": "192.0.2.20"
            }
          ]
        }
        """
        try minimal.write(to: target, atomically: true, encoding: .utf8)

        let store = AppConfigStore(fileURL: target, seedFileURLs: [])
        let firstLoad = try store.load()
        #expect(firstLoad.pollingIntervalSeconds == 15)
        #expect(firstLoad.units.count == 1)
        let generatedID = firstLoad.units[0].id

        // Second load must return the stabilized UUID persisted on disk.
        let secondLoad = try store.load()
        #expect(secondLoad.units[0].id == generatedID)
    }

    @Test("Malformed config.json throws and leaves broken bytes 100% untouched on disk")
    func malformedJSONIsNonDestructive() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let target = dir.appendingPathComponent("config.json")
        let brokenBytes = Data("{ \"units\": [ { \"name\": \"Broken\", ".utf8)
        try brokenBytes.write(to: target)

        let store = AppConfigStore(fileURL: target, seedFileURLs: [])
        #expect(throws: AppConfigError.self) {
            _ = try store.load()
        }

        let afterBytes = try Data(contentsOf: target)
        #expect(afterBytes == brokenBytes)
    }

    @Test("Migrates legacy showTempsInMenuBar JSON to smart/iconOnly and round-trips all MenuBarDisplayStyle cases")
    func menuBarDisplayStyleMigrationAndRoundTrip() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let falseURL = dir.appendingPathComponent("legacy-false.json")
        try POSIXSafeFileIO.writeAtomicFile0600(Data(#"{"showTempsInMenuBar": false}"#.utf8), to: falseURL)
        let loadedFalse = try AppConfigStore(fileURL: falseURL).load()
        #expect(loadedFalse.menuBarStyle == .iconOnly)

        let trueURL = dir.appendingPathComponent("legacy-true.json")
        try POSIXSafeFileIO.writeAtomicFile0600(Data(#"{"showTempsInMenuBar": true}"#.utf8), to: trueURL)
        let loadedTrue = try AppConfigStore(fileURL: trueURL).load()
        #expect(loadedTrue.menuBarStyle == .smart)

        for style in MenuBarDisplayStyle.allCases {
            let roundTripURL = dir.appendingPathComponent("style-\(style.rawValue).json")
            let store = AppConfigStore(fileURL: roundTripURL)
            try store.save(AppConfig(menuBarStyle: style))
            let rawJSON = try String(contentsOf: roundTripURL, encoding: .utf8)
            #expect(rawJSON.contains("\"menuBarStyle\" : \"\(style.rawValue)\""))
            #expect(!rawJSON.contains("showTempsInMenuBar"))
            let reloaded = try store.loadExisting()
            #expect(reloaded.menuBarStyle == style)
        }
    }

    @Test("Sources and Tests contain zero hardcoded personal IPs, MACs, UUIDs, or room names")
    func sourceHygieneScan() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // PolarBarCoreTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // repo root

        // Construct forbidden patterns dynamically so this file itself contains no literal matches.
        let forbiddenTokens = [
            "192" + ".168.",
            "907" + "abe",
            "954" + "EBB",
            "Arbeits" + "zimmer",
            "Schlaf" + "zimmer"
        ]

        for folderName in ["Sources", "Tests"] {
            let folderURL = repoRoot.appendingPathComponent(folderName, isDirectory: true)
            guard let enumerator = FileManager.default.enumerator(
                at: folderURL,
                includingPropertiesForKeys: nil
            ) else {
                Issue.record("Could not enumerate \(folderURL.path)")
                continue
            }

            for case let fileURL as URL in enumerator where fileURL.pathExtension == "swift" {
                let contents = try String(contentsOf: fileURL, encoding: .utf8)
                for token in forbiddenTokens {
                    #expect(
                        !contents.localizedCaseInsensitiveContains(token),
                        "Forbidden hardcoded token '\(token)' found in \(fileURL.path)"
                    )
                }
            }
        }
    }
}
