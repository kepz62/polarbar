// swift-tools-version: 6.0
// SPDX-License-Identifier: Apache-2.0

// ============================================================================
// Package.swift — PolarBar (v0.9.0)
//
// Architecture Overview:
//   - PolarBarCore: Vendor-agnostic climate domain models, modular AC device
//     connectors, local LAN discovery, config & identity stores, Apple HomeKit
//     HAP-IP R2 bridge, local UNIX-socket IPC, CLI engine, and Multi-Split
//     refrigerant safety planner. Zero SwiftUI imports.
//   - PolarBarUI: Testable @MainActor AppModel coordinator, deterministic UI
//     presentation models, and SwiftUI views. Separated from @main so unit
//     tests can instantiate and drive AppModel without @main linker collisions.
//   - PolarBarApp: Thin @main SwiftUI App entry point producing the
//     PolarBarApp executable binary for build/PolarBar.app.
//   - PolarBarCLI: Headless `polarbar` command-line executable target.
//   - PolarBarCoreTests: Comprehensive Swift Testing suites covering
//     PolarBarCore, modular connectors, and PolarBarUI.
//
// Zero external dependencies: strictly Apple system frameworks only.
// ============================================================================

import Foundation
import PackageDescription

/// CommandLineTools-only macOS installations store libTestingMacros.dylib under
/// a testing subdirectory that SwiftPM's default build graph may omit.
/// Guard injection strictly to active CommandLineTools toolchains so full
/// Xcode.app installations never experience compiler/macro ABI mismatches.
let cltRoot = "/Library/Developer/CommandLineTools"
let cltTestingPluginPath = "\(cltRoot)/usr/lib/swift/host/plugins/testing"
let activeDeveloperDir: String = {
    if let envDir = ProcessInfo.processInfo.environment["DEVELOPER_DIR"], !envDir.isEmpty {
        return envDir
    }
    if let linked = try? FileManager.default.destinationOfSymbolicLink(atPath: "/var/db/xcode_select_link"), !linked.isEmpty {
        return linked
    }
    return FileManager.default.fileExists(atPath: "/Applications/Xcode.app/Contents/Developer")
        ? "/Applications/Xcode.app/Contents/Developer"
        : cltRoot
}()
let usesCLTTestingPlugin = activeDeveloperDir.hasPrefix(cltRoot)
    && FileManager.default.fileExists(atPath: cltTestingPluginPath)

let package = Package(
    name: "PolarBar",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "PolarBarCore",
            targets: ["PolarBarCore"]
        ),
        .library(
            name: "PolarBarUI",
            targets: ["PolarBarUI"]
        ),
        .executable(
            name: "PolarBarApp",
            targets: ["PolarBarApp"]
        ),
        .executable(
            name: "polarbar",
            targets: ["PolarBarCLI"]
        )
    ],
    targets: [
        .target(
            name: "PolarBarCore",
            path: "Sources/PolarBarCore"
        ),
        .target(
            name: "PolarBarUI",
            dependencies: ["PolarBarCore"],
            path: "Sources/PolarBarUI"
        ),
        .executableTarget(
            name: "PolarBarApp",
            dependencies: ["PolarBarCore", "PolarBarUI"],
            path: "Sources/PolarBarApp"
        ),
        .executableTarget(
            name: "PolarBarCLI",
            dependencies: ["PolarBarCore"],
            path: "Sources/PolarBarCLI"
        ),
        .testTarget(
            name: "PolarBarCoreTests",
            dependencies: ["PolarBarCore", "PolarBarUI"],
            path: "Tests/PolarBarCoreTests",
            swiftSettings: usesCLTTestingPlugin
                ? [.unsafeFlags(["-plugin-path", cltTestingPluginPath])]
                : []
        )
    ],
    swiftLanguageModes: [.v5]
)
