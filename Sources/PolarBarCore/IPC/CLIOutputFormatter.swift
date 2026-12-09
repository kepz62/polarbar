// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// CLIOutputFormatter.swift — Invariant English Output for `polarbar` (``)
//
// Renders `status`, unit write results, and `all-off` summaries in strict
// invariant English (both human-readable tables and `--json`), completely
// ignoring `AppConfig.language` / `L10n.currentLanguage` so remote scripts and
// SSH automation behave deterministically regardless of Mac GUI locale.
// ============================================================================

import Foundation

/// Pure invariant-English formatter for `polarbar` tables and JSON responses.
public enum CLIOutputFormatter {

    public static func formatStatusTable(
        units: [ConservativeUnitStatus],
        outdoorSensors: [OutdoorGroupSensorStatus]
    ) -> String {
        if units.isEmpty {
            return "No air conditioning units configured.\n"
        }

        let header = [
            padRight("UNIT", to: 18),
            padRight("GROUP", to: 10),
            padRight("PAIRED", to: 9),
            padRight("STATE", to: 16),
            padRight("MODE", to: 7),
            padRight("SETPOINT", to: 8),
            padRight("INDOOR", to: 7),
            padRight("OUTDOOR", to: 7),
            "LOCK"
        ].joined(separator: "  ")

        var lines = [header]
        for u in units {
            let groupStr = u.isStandaloneGroup ? "standalone" : u.outdoorGroupID
            let pairedStr = u.isPaired ? "yes" : "read-only"
            let stateStr: String
            if !u.isReachable {
                stateStr = "offline"
            } else if u.power == true {
                if let fault = u.activeHardwareFaultCode {
                    stateStr = "on(fault:\(fault))"
                } else if let code = u.faultCode, !code.isEmpty, code != "00" {
                    stateStr = "on(conflict:\(code))"
                } else {
                    stateStr = "on(\(u.activityState.cliName))"
                }
            } else if u.power == false {
                if let fault = u.activeHardwareFaultCode {
                    stateStr = "off(fault:\(fault))"
                } else if u.isSelfCleanDrying {
                    stateStr = "off(self-clean)"
                } else {
                    stateStr = "off"
                }
            } else {
                stateStr = "unknown"
            }
            let modeStr: String = {
                guard let m = u.actualMode else { return "-" }
                return m.logName
            }()
            let setStr = u.presetTempCelsius.map { String(format: "%.1f C", $0) } ?? "-"
            let inStr = u.indoorTempCelsius.map { String(format: "%.1f C", $0) } ?? "-"
            let outStr = u.outdoorTempCelsius.map { String(format: "%.1f C", $0) } ?? "-"
            let lockStr = u.externalLockSeconds > 0 ? "\(u.externalLockSeconds)s" : "-"

            let row = [
                padRight(String(u.name.prefix(18)), to: 18),
                padRight(String(groupStr.prefix(10)), to: 10),
                padRight(pairedStr, to: 9),
                padRight(stateStr, to: max(16, stateStr.count)),
                padRight(modeStr, to: 7),
                padRight(setStr, to: 8),
                padRight(inStr, to: 7),
                padRight(outStr, to: 7),
                lockStr
            ].joined(separator: "  ")
            lines.append(row)
        }

        if !outdoorSensors.isEmpty {
            lines.append("")
            lines.append("OUTDOOR SENSORS:")
            for sensor in outdoorSensors {
                let temp = sensor.outdoorTempCelsius.map { String(format: "%.1f C", $0) } ?? "-"
                let reach = sensor.isReachable ? "online" : "offline"
                lines.append("  \(sensor.defaultDisplayName): \(temp) (\(reach))")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    public static func formatStatusJSON(
        units: [ConservativeUnitStatus],
        outdoorSensors: [OutdoorGroupSensorStatus]
    ) throws -> Data {
        let unitItems: [[String: Any]] = units.map { unitJSON($0) }
        let sensorItems: [[String: Any]] = outdoorSensors.map { s in
            var dict: [String: Any] = [
                "groupKey": s.groupKey,
                "name": s.defaultDisplayName,
                "reachable": s.isReachable,
                "hasFault": s.hasFault
            ]
            if let t = s.outdoorTempCelsius { dict["outdoorTempCelsius"] = t }
            return dict
        }
        return try JSONSerialization.data(
            withJSONObject: ["units": unitItems, "outdoorSensors": sensorItems],
            options: [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
        )
    }

    public static func formatResponse(
        _ response: ControlIPCResponse,
        command: ControlIPCCommand,
        jsonOutput: Bool
    ) -> (stdout: String, stderr: String) {
        if jsonOutput {
            return formatJSONResponse(response, command: command)
        }

        switch command {
        case .status:
            if response.exitCode == 0, let units = response.unitStatuses {
                return (formatStatusTable(units: units, outdoorSensors: response.outdoorSensors ?? []), "")
            }
            return ("", (response.errorMessage ?? "Status query failed.") + "\n")

        case .allOff:
            let results = response.allOffResults ?? []
            var out = ""
            for item in results {
                let errSuffix = item.errorMessage.map { " (\($0))" } ?? ""
                out += "\(item.name): \(item.status)\(errSuffix)\n"
            }
            if let err = response.errorMessage, !err.isEmpty {
                return (out, err + "\n")
            }
            return (out, "")

        case .on, .off, .heat, .cool, .temp:
            if response.exitCode == 0, let u = response.updatedUnit {
                let powerStr = (u.power == true) ? "on" : "off"
                let modeStr = u.actualMode?.logName ?? "-"
                let tempStr = u.presetTempCelsius.map { String(format: "%.1f C", $0) } ?? "-"
                return ("\(u.name): \(powerStr) \(modeStr) \(tempStr)\n", "")
            }
            return ("", (response.errorMessage ?? "Command failed.") + "\n")
        }
    }

    private static func formatJSONResponse(
        _ response: ControlIPCResponse,
        command: ControlIPCCommand
    ) -> (stdout: String, stderr: String) {
        switch command {
        case .status:
            if response.exitCode == 0, let units = response.unitStatuses {
                if let data = try? formatStatusJSON(units: units, outdoorSensors: response.outdoorSensors ?? []),
                   let str = String(data: data, encoding: .utf8) {
                    return (str + "\n", "")
                }
            }
        case .allOff:
            if let results = response.allOffResults {
                let items: [[String: Any]] = results.map { r in
                    var d: [String: Any] = [
                        "name": r.name,
                        "status": r.status,
                        "changed": r.changed,
                        "skippedReadOnly": r.skippedReadOnly,
                        "failed": r.failed
                    ]
                    if let err = r.errorMessage { d["error"] = err }
                    return d
                }
                var payload: [String: Any] = ["exitCode": Int(response.exitCode), "results": items]
                if response.exitCode != 0 {
                    payload["error"] = response.errorMessage ?? "One or more units failed to turn off."
                }
                if let data = try? JSONSerialization.data(
                    withJSONObject: payload,
                    options: [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
                ), let str = String(data: data, encoding: .utf8) {
                    return (str + "\n", "")
                }
            }
        case .on, .off, .heat, .cool, .temp:
            if let u = response.updatedUnit,
               let data = try? JSONSerialization.data(
                withJSONObject: unitJSON(u),
                options: [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
               ), let str = String(data: data, encoding: .utf8) {
                return (str + "\n", "")
            }
        }

        let errDict: [String: Any] = [
            "error": response.errorMessage ?? "Command failed",
            "exitCode": Int(response.exitCode)
        ]
        if let data = try? JSONSerialization.data(
            withJSONObject: errDict,
            options: [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
        ),
           let str = String(data: data, encoding: .utf8) {
            return (str + "\n", "")
        }
        return ("", (response.errorMessage ?? "Command failed") + "\n")
    }

    private static func unitJSON(_ u: ConservativeUnitStatus) -> [String: Any] {
        var dict: [String: Any] = [
            "id": u.id.uuidString,
            "name": u.name,
            "outdoorGroupID": u.outdoorGroupID,
            "isStandaloneGroup": u.isStandaloneGroup,
            "paired": u.isPaired,
            "reachable": u.isReachable,
            "activityState": u.activityState.cliName,
            "isFrostProtectionActive": u.isFrostProtectionActive,
            "externalLockSeconds": u.externalLockSeconds
        ]
        if let p = u.power { dict["power"] = p }
        if let m = u.actualMode { dict["actualMode"] = m.logName }
        if let tm = u.conservativeTargetMode { dict["targetMode"] = tm.cliName }
        if let st = u.presetTempCelsius { dict["presetTempCelsius"] = st }
        if let it = u.indoorTempCelsius { dict["indoorTempCelsius"] = it }
        if let ot = u.outdoorTempCelsius { dict["outdoorTempCelsius"] = ot }
        if let f = u.activeHardwareFaultCode ?? u.faultCode { dict["faultCode"] = f }
        return dict
    }

    private static func padRight(_ text: String, to width: Int) -> String {
        let count = text.count
        if count >= width {
            return String(text.prefix(width))
        }
        return text + String(repeating: " ", count: width - count)
    }
}
