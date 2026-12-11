// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// CLIArgumentParser.swift — Strict `polarbar` Subcommand & Regex Validator
//
// Parses the ultra-conservative `polarbar` CLI surface:
//   - status [<unit>] [--json]
//   - on <unit> [--json]
//   - off <unit> [--json]
//   - all-off [--json]
//   - heat <unit> [<temp>] [--json]
//   - cool <unit> [<temp>] [--json]
//   - temp <unit> <temp> [--json]
//   - --help | -h | --version
//
// Rejects non-decimal temperature literals (`0x16p0`, `+22`, `nan`, `inf`, `,`),
// non-0.5 °C steps, out-of-range values (< 18.0 / > 30.0), ambiguous unit
// prefixes, and ANY admin/pairing/discovery command with exit code `64`.
// ============================================================================

import Foundation

/// Parsed conservative CLI action.
public enum CLIAction: Equatable, Sendable {
    case status
    case on
    case off
    case allOff
    case heat(tempCelsius: Double?)
    case cool(tempCelsius: Double?)
    case temp(Double)

    public var ipcCommand: ControlIPCCommand {
        switch self {
        case .status: return .status
        case .on: return .on
        case .off: return .off
        case .allOff: return .allOff
        case .heat: return .heat
        case .cool: return .cool
        case .temp: return .temp
        }
    }

    public var tempCelsius: Double? {
        switch self {
        case .heat(let t), .cool(let t): return t
        case .temp(let t): return t
        case .status, .on, .off, .allOff: return nil
        }
    }

    public var intent: ConservativeClimateIntent? {
        switch self {
        case .status, .allOff: return nil
        case .on: return .turnOn
        case .off: return .turnOff
        case .heat(let t): return .setMode(.heat, tempCelsius: t)
        case .cool(let t): return .setMode(.cool, tempCelsius: t)
        case .temp(let t): return .setTemperature(t)
        }
    }
}

/// Complete validated CLI command ready for IPC or standalone dispatch.
public struct CLIParsedCommand: Equatable, Sendable {
    public let action: CLIAction
    public let targetUnit: ACUnitConfig?
    public let unitQuery: String?
    public let jsonOutput: Bool
}

/// Outcome of `CLIArgumentParser.parse`.
public enum CLIParseResult: Equatable, Sendable {
    case help
    case version
    case command(CLIParsedCommand)
    case usageError(exitCode: Int32, message: String)
}

/// Pure, strict parser for `polarbar` arguments.
public enum CLIArgumentParser {
    public static let usageText = """
    USAGE:
      polarbar status [<unit>] [--json]
      polarbar on <unit> [--json]
      polarbar off <unit> [--json]
      polarbar all-off [--json]
      polarbar heat <unit> [<temp>] [--json]
      polarbar cool <unit> [<temp>] [--json]
      polarbar temp <unit> <temp> [--json]
      polarbar --help | -h | --version | -V

    DISCLAIMER:
      Vibe-coded (AI-assisted) personal open-source hobby project (0.9.0, pre-1.0).
      NOT affiliated with or endorsed by Mitsubishi Heavy Industries, Ltd. or
      Apple Inc. Provided "AS IS" without warranty. Controlling physical HVAC
      equipment carries hardware, electrical, fire, and property risks. Use at
      your own risk.

    CREDITS & SOURCES:
      Clean-room implementation informed by Mitsubishi-WF-RAC-Integration
      (jeatheak, blues-sechseck), MHI-AC-Ctrl (absalom-muc), ioBroker.mhi-wfrac
      (hacki11) & openHAB communities, published SRK-T/SCM-T/RKW technical
      manuals, Apple HAP-IP R2 & HomeKitADK, and IETF RFCs. See ACKNOWLEDGMENTS.md
      and NOTICE for full citations (upstream authors do not endorse PolarBar).
    """

    /// Strict decimal temperature regex rejecting hex floats, signs, exponents, NaN, Inf, and commas.
    private static let strictDecimalRegex = try! NSRegularExpression(pattern: #"^[0-9]+(\.[0-9]{1,2})?$"#)

    /// Parses raw CLI syntax only (without needing `config.json` yet, returning `nil` for unit resolution).
    public static func validateSyntax(arguments: [String]) -> CLIParseResult {
        let args = Array(arguments.dropFirst())
        guard !args.isEmpty else {
            return .help
        }

        var jsonOutput = false
        var positional: [String] = []
        var afterDoubleDash = false
        for token in args {
            if !afterDoubleDash {
                if token == "--" {
                    afterDoubleDash = true
                    continue
                }
                if token == "--help" || token == "-h" {
                    return .help
                }
                if token == "--version" || token == "-V" {
                    return .version
                }
                if token == "--json" {
                    jsonOutput = true
                    continue
                }
                if token.hasPrefix("-") {
                    return .usageError(exitCode: 64, message: "Unknown option '\(token)'.\n\(usageText)")
                }
            }
            positional.append(token)
        }

        guard let subcommand = positional.first?.lowercased() else {
            return .usageError(exitCode: 64, message: "Missing subcommand.\n\(usageText)")
        }

        let rest = Array(positional.dropFirst())

        switch subcommand {
        case "status":
            guard rest.count <= 1 else {
                return .usageError(exitCode: 64, message: "Too many arguments for 'status'.\n\(usageText)")
            }
            return .command(CLIParsedCommand(
                action: .status,
                targetUnit: nil,
                unitQuery: rest.first,
                jsonOutput: jsonOutput
            ))

        case "all-off":
            guard rest.isEmpty else {
                return .usageError(exitCode: 64, message: "'all-off' does not take positional arguments.\n\(usageText)")
            }
            return .command(CLIParsedCommand(
                action: .allOff,
                targetUnit: nil,
                unitQuery: nil,
                jsonOutput: jsonOutput
            ))

        case "on":
            guard rest.count == 1 else {
                return .usageError(exitCode: 64, message: "'on' requires exactly one <unit>.\n\(usageText)")
            }
            return .command(CLIParsedCommand(
                action: .on,
                targetUnit: nil,
                unitQuery: rest[0],
                jsonOutput: jsonOutput
            ))

        case "off":
            guard rest.count == 1 else {
                return .usageError(exitCode: 64, message: "'off' requires exactly one <unit>.\n\(usageText)")
            }
            return .command(CLIParsedCommand(
                action: .off,
                targetUnit: nil,
                unitQuery: rest[0],
                jsonOutput: jsonOutput
            ))

        case "heat":
            guard rest.count == 1 || rest.count == 2 else {
                return .usageError(exitCode: 64, message: "'heat' requires <unit> and optional <temp>.\n\(usageText)")
            }
            let temp: Double?
            if rest.count == 2 {
                guard let parsed = parseStrictHalfDegreeTemp(rest[1]) else {
                    return .usageError(
                        exitCode: 64,
                        message: "Invalid temperature '\(rest[1])'. Use 18.0..30.0 in 0.5 decimal steps."
                    )
                }
                temp = parsed
            } else {
                temp = nil
            }
            return .command(CLIParsedCommand(
                action: .heat(tempCelsius: temp),
                targetUnit: nil,
                unitQuery: rest[0],
                jsonOutput: jsonOutput
            ))

        case "cool":
            guard rest.count == 1 || rest.count == 2 else {
                return .usageError(exitCode: 64, message: "'cool' requires <unit> and optional <temp>.\n\(usageText)")
            }
            let temp: Double?
            if rest.count == 2 {
                guard let parsed = parseStrictHalfDegreeTemp(rest[1]) else {
                    return .usageError(
                        exitCode: 64,
                        message: "Invalid temperature '\(rest[1])'. Use 18.0..30.0 in 0.5 decimal steps."
                    )
                }
                temp = parsed
            } else {
                temp = nil
            }
            return .command(CLIParsedCommand(
                action: .cool(tempCelsius: temp),
                targetUnit: nil,
                unitQuery: rest[0],
                jsonOutput: jsonOutput
            ))

        case "temp":
            guard rest.count == 2 else {
                return .usageError(exitCode: 64, message: "'temp' requires <unit> and <temp>.\n\(usageText)")
            }
            guard let parsed = parseStrictHalfDegreeTemp(rest[1]) else {
                return .usageError(
                    exitCode: 64,
                    message: "Invalid temperature '\(rest[1])'. Use 18.0..30.0 in 0.5 decimal steps."
                )
            }
            return .command(CLIParsedCommand(
                action: .temp(parsed),
                targetUnit: nil,
                unitQuery: rest[0],
                jsonOutput: jsonOutput
            ))

        default:
            return .usageError(exitCode: 64, message: "Unknown command '\(subcommand)'.\n\(usageText)")
        }
    }

    /// Parses syntax AND resolves `<unit>` against `configuredUnits` (`exit 64` on missing/ambiguous prefix).
    public static func parse(arguments: [String], configuredUnits: [ACUnitConfig]) -> CLIParseResult {
        let syntaxResult = validateSyntax(arguments: arguments)
        guard case .command(let cmd) = syntaxResult else {
            return syntaxResult
        }

        if let query = cmd.unitQuery {
            switch resolveUnit(query: query, configuredUnits: configuredUnits) {
            case .success(let matched):
                return .command(CLIParsedCommand(
                    action: cmd.action,
                    targetUnit: matched,
                    unitQuery: query,
                    jsonOutput: cmd.jsonOutput
                ))
            case .failure(let err):
                return .usageError(exitCode: 64, message: err.message)
            }
        }
        return .command(cmd)
    }

    /// Resolves a `<unit>` query with strict precedence:
    /// 1. Exact case-insensitive `UUID` match (invariant across localized room renames or shared prefixes).
    /// 2. Exact case-insensitive room `name` match.
    /// 3. Unique case-insensitive room `name` prefix match.
    public static func resolveUnit(
        query: String,
        configuredUnits: [ACUnitConfig]
    ) -> Result<ACUnitConfig, UnitResolutionError> {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .failure(UnitResolutionError(message: "Empty unit selector."))
        }

        // 1. Exact case-insensitive UUID match takes highest precedence so automation
        //    scripts pinning a unit UUID remain unambiguous regardless of display name.
        if let uuid = UUID(uuidString: trimmed),
           let hit = configuredUnits.first(where: { $0.id == uuid }) {
            return .success(hit)
        }

        let lower = trimmed.lowercased()

        // 2. Exact case-insensitive room name match.
        let exact = configuredUnits.filter { $0.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == lower }
        if exact.count == 1 {
            return .success(exact[0])
        }
        if exact.count > 1 {
            let names = exact.map(\.name).joined(separator: ", ")
            return .failure(UnitResolutionError(message: "Ambiguous unit name '\(query)': matches \(names)."))
        }

        // 3. Unique case-insensitive prefix match.
        let prefixes = configuredUnits.filter {
            $0.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix(lower)
        }
        if prefixes.count == 1 {
            return .success(prefixes[0])
        }
        if prefixes.count > 1 {
            let names = prefixes.map(\.name).joined(separator: ", ")
            return .failure(UnitResolutionError(message: "Ambiguous unit prefix '\(query)': matches \(names)."))
        }

        return .failure(UnitResolutionError(message: "Unknown unit '\(query)'."))
    }

    public struct UnitResolutionError: Error, Equatable, Sendable {
        public let message: String
    }

    /// Parses strict decimal `^[0-9]+(\.[0-9]{1,2})?$` within `18.0...30.0` at `0.5 °C` increments.
    public static func parseStrictHalfDegreeTemp(_ raw: String) -> Double? {
        let range = NSRange(raw.startIndex..<raw.endIndex, in: raw)
        guard strictDecimalRegex.firstMatch(in: raw, options: [], range: range) != nil,
              let val = Double(raw),
              val.isFinite,
              (18.0...30.0).contains(val) else {
            return nil
        }
        let doubled = val * 2.0
        guard abs(doubled - doubled.rounded()) < 1e-6 else {
            return nil
        }
        return doubled.rounded() / 2.0
    }
}
