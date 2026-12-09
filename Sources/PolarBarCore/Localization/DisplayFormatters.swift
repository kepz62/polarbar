// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// DisplayFormatters.swift — Locale-Safe Endpoint, Temperature & Energy Formats
//
// Ensures TCP port numbers never receive locale thousands separators ("51.443")
// while physical measurements (temperatures in °C or °F, energy in kWh)
// honor the active Locale's decimal separator and configured display unit.
// ============================================================================

import Foundation

/// User-selectable temperature display unit (`°C`, `°F`, or following macOS MeasurementSystem).
public enum TemperatureDisplayUnit: String, Codable, CaseIterable, Sendable, Identifiable {
    case celsius
    case fahrenheit
    case system

    public var id: String { rawValue }

    /// Resolves whether temperatures should display in Fahrenheit (`°F`).
    public func usesFahrenheit(systemLocale: Locale = .current) -> Bool {
        switch self {
        case .celsius:
            return false
        case .fahrenheit:
            return true
        case .system:
            return UnitTemperature(forLocale: systemLocale) == .fahrenheit
        }
    }
}

/// Pure formatting helpers for network endpoints and HVAC telemetry.
public enum DisplayFormatters {
    private static let lock = NSLock()
    private static var _currentTemperatureUnit: TemperatureDisplayUnit = .celsius

    /// Active temperature display unit read by UI formatters.
    public static var currentTemperatureUnit: TemperatureDisplayUnit {
        get { lock.withLock { _currentTemperatureUnit } }
        set { lock.withLock { _currentTemperatureUnit = newValue } }
    }

    /// Converts Celsius to Fahrenheit (`F = C * 9/5 + 32`).
    public static func celsiusToFahrenheit(_ celsius: Double) -> Double {
        celsius * 9.0 / 5.0 + 32.0
    }

    /// Formats a network endpoint with an ungrouped TCP port (`"HTTPS · 192.0.2.10:51443"`).
    public static func endpoint(scheme: String, host: String, port: Int) -> String {
        "\(scheme.uppercased()) · \(host):\(String(port))"
    }

    /// Formats a Celsius temperature in the active or overridden `TemperatureDisplayUnit`
    /// with 1 fraction digit (`"25.2 °C"` or `"77.4 °F"`).
    public static func temperature(
        _ celsius: Double,
        locale: Locale = L10n.activeLocale,
        unit: TemperatureDisplayUnit? = nil
    ) -> String {
        guard celsius.isFinite else { return "—" }
        let resolvedUnit = unit ?? currentTemperatureUnit
        if resolvedUnit.usesFahrenheit() {
            let fahrenheit = celsiusToFahrenheit(celsius)
            guard fahrenheit.isFinite else { return "—" }
            return String(format: "%.1f °F", locale: locale, fahrenheit)
        }
        return String(format: "%.1f °C", locale: locale, celsius)
    }

    /// Formats a rounded integer temperature value in the active display unit (`25` or `77`),
    /// returning `0` safely without trapping if `celsius` is non-finite or out of integer bounds.
    public static func roundedIntegerTemperature(
        _ celsius: Double,
        unit: TemperatureDisplayUnit? = nil
    ) -> Int {
        guard celsius.isFinite else { return 0 }
        let resolvedUnit = unit ?? currentTemperatureUnit
        let value = resolvedUnit.usesFahrenheit() ? celsiusToFahrenheit(celsius) : celsius
        guard value.isFinite else { return 0 }
        let clamped = min(Double(Int32.max), max(Double(Int32.min), value.rounded()))
        return Int(clamped)
    }

    /// Unit suffix (`"°C"` or `"°F"`) for the active or overridden display unit.
    public static func temperatureUnitSymbol(unit: TemperatureDisplayUnit? = nil) -> String {
        let resolvedUnit = unit ?? currentTemperatureUnit
        return resolvedUnit.usesFahrenheit() ? "°F" : "°C"
    }

    /// Formats cumulative cycle energy in kWh with 2 fraction digits (`"0.25 kWh"`).
    public static func energyKWh(_ kwh: Double, locale: Locale = L10n.activeLocale) -> String {
        String(format: "%.2f kWh", locale: locale, kwh)
    }

    /// Adapts fixed protocol Celsius reference tokens (`10 °C`, `18.0–30.0 °C`, `0.5 °C`, `22 °C`, `23 °C`)
    /// inside localized UI badges, preset pills, and hover tooltips when Fahrenheit (`°F`) is active,
    /// returning `text` untouched in Celsius mode.
    public static func adaptLocalizedTemperatureProse(
        _ text: String,
        locale: Locale = L10n.activeLocale,
        unit: TemperatureDisplayUnit? = nil
    ) -> String {
        let resolvedUnit = unit ?? currentTemperatureUnit
        guard resolvedUnit.usesFahrenheit() else { return text }
        let f10 = temperature(10.0, locale: locale, unit: .fahrenheit)
        let f18 = temperature(18.0, locale: locale, unit: .fahrenheit)
        let f22 = temperature(22.0, locale: locale, unit: .fahrenheit)
        let f23 = temperature(23.0, locale: locale, unit: .fahrenheit)
        let f30 = temperature(30.0, locale: locale, unit: .fahrenheit)
        let step = String(format: "%.1f °F", locale: locale, 0.9)
        let rangeEn = "\(String(format: "%.1f", locale: locale, 64.4))–\(f30)"
        let rangeJa = "\(String(format: "%.1f", locale: locale, 64.4))〜\(f30)"

        var out = text
        let replacements: [(String, String)] = [
            ("18.0–30.0 °C", rangeEn),
            ("18,0–30,0 °C", rangeEn),
            ("18.0〜30.0 ℃", rangeJa),
            ("18.0〜30.0 °C", rangeJa),
            ("0,5-°C", step),
            ("0.5-°C", step),
            ("0.5 °C", step),
            ("0,5 °C", step),
            ("0.5 ℃", step),
            ("0.5℃", step),
            ("10.0 °C", f10),
            ("10,0 °C", f10),
            ("10 °C", f10),
            ("10.0 ℃", f10),
            ("10.0℃", f10),
            ("10℃", f10),
            ("18.0 °C", f18),
            ("18,0 °C", f18),
            ("18.0 ℃", f18),
            ("18.0℃", f18),
            ("22.0 °C", f22),
            ("22,0 °C", f22),
            ("22 °C", f22),
            ("22.0 ℃", f22),
            ("22℃", f22),
            ("23.0 °C", f23),
            ("23,0 °C", f23),
            ("23 °C", f23),
            ("23.0 ℃", f23),
            ("23℃", f23),
            ("30.0 °C", f30),
            ("30,0 °C", f30),
            ("30.0 ℃", f30),
            ("30.0℃", f30)
        ]
        for (target, replacement) in replacements {
            out = out.replacingOccurrences(of: target, with: replacement)
        }
        return out
    }
}
