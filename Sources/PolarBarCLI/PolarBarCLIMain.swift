// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// PolarBarCLIMain.swift — Headless `polarbar` Executable Entrypoint (``)
//
// Strictly imports ONLY `Foundation` and `PolarBarCore` (zero `AppKit` or
// `SwiftUI` linkage verified by `otool -L`) for headless macOS SSH usage.
// ============================================================================

import Darwin
import Foundation
import PolarBarCore

@main
struct PolarBarCLIMain {
    static func main() async {
        _ = Darwin.signal(SIGPIPE, SIG_IGN)
        let code = await CLIEntryPoint.runMain(arguments: CommandLine.arguments)
        Foundation.exit(code)
    }
}
