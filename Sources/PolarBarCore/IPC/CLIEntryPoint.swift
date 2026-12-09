// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// CLIEntryPoint.swift — Synchronous Exit-Code Entrypoint Helper for `polarbar`
//
// Invoked cleanly from `PolarBarCLI` (zero `AppKit` or `SwiftUI` imports!) so
// `polarbar` operates seamlessly over headless SSH sessions.
// ============================================================================

import Darwin
import Foundation

/// Top-level runner invoked by `PolarBarCLI`'s `@main`.
public enum CLIEntryPoint {
    public static func runMain(arguments: [String] = CommandLine.arguments) async -> Int32 {
        _ = Darwin.signal(SIGPIPE, SIG_IGN)
        let runner = StandaloneCLIRunner()
        let outcome = await runner.run(arguments: arguments)
        if !outcome.stdout.isEmpty, let data = outcome.stdout.data(using: .utf8) {
            writeAllSafely(data, to: FileHandle.standardOutput)
        }
        if !outcome.stderr.isEmpty, let data = outcome.stderr.data(using: .utf8) {
            writeAllSafely(data, to: FileHandle.standardError)
        }
        return outcome.exitCode
    }

    /// Writes `data` cleanly without raising Obj-C `NSFileHandleOperationException` on closed pipes (``).
    public static func writeAllSafely(_ data: Data, to handle: FileHandle) {
        _ = Darwin.signal(SIGPIPE, SIG_IGN)
        do {
            try handle.write(contentsOf: data)
        } catch {
            // Swallow broken-pipe (`EPIPE`) when downstream pipeline reader closes early.
        }
    }
}
