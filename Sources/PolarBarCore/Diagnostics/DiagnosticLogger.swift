// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// DiagnosticLogger.swift — Hardened Logging, Secret Redaction & Coalescing
//
// Captures transport, UnitClient, pairing, IR-sync, and AppModel events with
// security and UI-performance hardening (``, ``, ``):
//   1. Privacy & Redaction: `verboseWireLogging` defaults to `false`; UUIDs
//      (`operatorId`, cloud `remoteList`) and `deviceId` tokens are masked
//      (`1111…[REDACTED]`), control chars / ANSI escapes are stripped, and
//      Apple `os.Logger` logs use `privacy: .private`.
//   2. Dedicated Serial Disk I/O Queue (``, ``): File writes execute on
//      `ioQueue` outside `lock` into `0700` dir / `0600` `debug.log` (rejecting
//      symlinks via `O_NOFOLLOW`).
//   3. UI Notification Coalescing (``): Batches subscriber updates at
//      <= 10 Hz (`100 ms` trailing debounce) so burst scans never flood MainActor.
// ============================================================================

import Darwin
import Foundation
import os

/// Severity level for structured diagnostic records.
public enum DiagnosticLogLevel: String, CaseIterable, Codable, Sendable {
    case debug
    case info
    case warning
    case error

    public var tag: String {
        switch self {
        case .debug: return "DEBUG"
        case .info: return "INFO"
        case .warning: return "WARN"
        case .error: return "ERROR"
        }
    }
}

public struct DiagnosticLogEntry: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let level: DiagnosticLogLevel
    public let category: String
    public let unitHost: String?
    public let message: String
    public let wirePayload: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        level: DiagnosticLogLevel,
        category: String,
        unitHost: String? = nil,
        message: String,
        wirePayload: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.level = level
        self.category = category
        self.unitHost = unitHost
        self.message = message
        self.wirePayload = wirePayload
    }
}

public final class DiagnosticLogger: @unchecked Sendable {
    public static let shared = DiagnosticLogger()

    public static let subsystem = "io.github.kepz62.polarbar"
    public static let verboseWireLoggingKey = "polarbar.verboseWireLogging"

    /// Indicates whether compile-time `#if DEBUG` logging and Debug Console support are active.
    public static var isCompileTimeDebugLoggingEnabled: Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }
    private static let maxBufferEntries = 500
    private static let maxLogFileBytes: UInt64 = 2 * 1024 * 1024
    private static let maxWirePayloadChars = 4_096

    private static let ansiEscapeRegex = try! NSRegularExpression(
        pattern: "\u{001B}(?:\\[[0-9;?]*[ -/]*[@-~]|\\][^\u{0007}\u{001B}]*(?:\u{0007}|\u{001B}\\\\))"
    )
    private static let uuidRegex = try! NSRegularExpression(
        pattern: #"(?i)\b([0-9a-f]{4})[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"#
    )
    private static let macDeviceIDRegex = try! NSRegularExpression(
        pattern: #"(?i)\bmac-[0-9a-f]{6,}\b"#
    )
    private static let jsonCredentialRegex = try! NSRegularExpression(
        pattern: #"(?i)"(operatorId|accountId|deviceId|airconId|macAddress)"\s*:\s*"((?:\\.|[^"\\])*)""#
    )
    private static let keyValueHardwareIDRegex = try! NSRegularExpression(
        pattern: #"(?i)\b(airconId|operatorId|accountId|macAddress|id)\s*=\s*([0-9a-f]{4})[0-9a-f]{4,60}\b"#
    )
    private static let colonMACRegex = try! NSRegularExpression(
        pattern: #"(?i)\b([0-9a-f]{2}:[0-9a-f]{2}):(?:[0-9a-f]{2}:){3}[0-9a-f]{2}\b"#
    )
    private static let mdnsHexHostnameRegex = try! NSRegularExpression(
        pattern: #"(?i)\b([0-9a-f]{4})[0-9a-f]{8}(\.local)\b"#
    )
    private static let homeKitPINRegex = try! NSRegularExpression(
        pattern: #"\b\d{3}-\d{2}-\d{3}\b"#
    )
    private static let xhmURIRegex = try! NSRegularExpression(
        pattern: #"(?i)X-HM://[0-9A-Z]+"#
    )
    private static let opaqueJSONSecretRegex = try! NSRegularExpression(
        pattern: #"(?i)"(setupCode|setupID|accessoryLTSKBase64|bridgeSecretBase64|publicKeyBase64|identifierBase64)"\s*:\s*"((?:\\.|[^"\\])*)""#
    )
    private static let jsonUpdatedByRegex = try! NSRegularExpression(
        pattern: #"(?i)"updatedBy"\s*:\s*"((?:\\.|[^"\\])*)""#
    )
    private static let jsonRemoteListRegex = try! NSRegularExpression(
        pattern: #"(?i)"remoteList"\s*:\s*\[((?:"(?:\\.|[^"\\])*"|[^\]])*)\]"#
    )
    private static let quotedStringRegex = try! NSRegularExpression(
        pattern: #""((?:\\.|[^"\\])*)""#
    )
    private static let maxLoggerCategories = 32
    private static let maxRegisteredLiterals = 128
    private static let maxRawMessageChars = 4_096
    private static let maxRawWirePayloadChars = 8_192

    public let logDirectoryURL: URL
    public let logFileURL: URL
    public let backupLogFileURL: URL
    private let enableFileLogging: Bool

    private let lock = NSLock()
    private let fileManager = FileManager.default
    private let ioQueue = DispatchQueue(label: "io.github.kepz62.polarbar.log-io", qos: .utility)
    private let notifyQueue = DispatchQueue(label: "io.github.kepz62.polarbar.log-notify", qos: .userInitiated)

    private var entries: [DiagnosticLogEntry] = []
    private var subscribers: [UUID: @Sendable ([DiagnosticLogEntry]) -> Void] = [:]
    private var loggersByCategory: [String: Logger] = [:]
    private var sensitiveLiteralOrder: [String] = []
    private var opaqueSecretLiteralOrder: [String] = []
    private var sensitiveLiterals: [String] = []
    private var opaqueSecretLiterals: [String] = []
    private let isoFormatter: ISO8601DateFormatter

    private var _verboseWireLogging: Bool
    private var pendingNotifyWorkItem: DispatchWorkItem?
    private var lastNotifyTime = ContinuousClock.now - .seconds(1)

    public init(logDirectoryURL: URL? = nil, enableFileLogging: Bool = true) {
        let baseDir = logDirectoryURL ?? FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/PolarBar", isDirectory: true)
        self.logDirectoryURL = baseDir
        self.logFileURL = baseDir.appendingPathComponent("debug.log", isDirectory: false)
        self.backupLogFileURL = baseDir.appendingPathComponent("debug.log.1", isDirectory: false)
        #if DEBUG
        self.enableFileLogging = enableFileLogging
        #else
        self.enableFileLogging = false
        #endif

        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        self.isoFormatter = formatter

        self._verboseWireLogging = false

        #if DEBUG
        if enableFileLogging {
            try? POSIXSafeFileIO.ensureSecureDirectory0700(at: baseDir, fileManager: fileManager)
        }
        #endif
    }

    public var verboseWireLogging: Bool {
        get {
            #if DEBUG
            return lock.withLock { _verboseWireLogging }
            #else
            return false
            #endif
        }
        set {
            #if DEBUG
            lock.withLock { _verboseWireLogging = newValue }
            #endif
        }
    }

    /// Registers a literal secret (e.g. custom `deviceId` or `operatorId`) for forced redaction with FIFO eviction (``).
    public func registerSensitiveLiteral(_ secret: String) {
        let trimmed = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 4 else { return }
        lock.withLock {
            Self.insertFIFO(&sensitiveLiteralOrder, sorted: &sensitiveLiterals, literal: trimmed, cap: Self.maxRegisteredLiterals)
        }
    }

    /// Registers a zero-prefix secret literal (HomeKit PIN, `X-HM://` setupURI, cryptographic keys)
    /// that must always be replaced entirely with `[REDACTED]` with FIFO eviction (``, ``, ``).
    /// Enforces a minimum length of `>= 8` characters so short 4-char tokens never mangle UUIDs or log text.
    public func registerOpaqueSecretLiteral(_ secret: String) {
        let trimmed = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 8 else { return }
        lock.withLock {
            Self.insertFIFO(&opaqueSecretLiteralOrder, sorted: &opaqueSecretLiterals, literal: trimmed, cap: Self.maxRegisteredLiterals)
        }
    }

    private static func insertFIFO(
        _ order: inout [String],
        sorted: inout [String],
        literal: String,
        cap: Int
    ) {
        if let idx = order.firstIndex(of: literal) {
            order.remove(at: idx)
        } else if order.count >= cap {
            order.removeFirst()
        }
        order.append(literal)
        sorted = order.sorted { $0.count > $1.count }
    }

    /// Strips ANSI escapes, C0/C1 control bytes, and redacts UUID/`deviceId`/JSON credential/literal secrets (``, ``, ``).
    public static func sanitizeAndRedact(
        _ input: String,
        allowNewlines: Bool = false,
        redactSecrets: Bool = true,
        extraLiterals: [String] = [],
        opaqueLiterals: [String] = []
    ) -> String {
        var text = input
        let fullRange = NSRange(text.startIndex..., in: text)
        text = ansiEscapeRegex.stringByReplacingMatches(in: text, options: [], range: fullRange, withTemplate: "")

        if redactSecrets {
            // 1. Run all structured JSON / URI / PIN / UUID / MAC regex redactors BEFORE unanchored literal sweeps (``).

            // Zero-prefix redaction for HomeKit PINs and secret keys in JSON (``).
            let opaqueMatches = opaqueJSONSecretRegex.matches(
                in: text,
                options: [],
                range: NSRange(text.startIndex..., in: text)
            )
            if !opaqueMatches.isEmpty {
                let nsText = text as NSString
                for match in opaqueMatches.reversed() {
                    guard match.numberOfRanges >= 3,
                          let keyRange = Range(match.range(at: 1), in: text),
                          let fullMatchRange = Range(match.range(at: 0), in: text) else {
                        continue
                    }
                    let key = String(text[keyRange])
                    let val = nsText.substring(with: match.range(at: 2))
                    if val.isEmpty || val.contains("[REDACTED]") { continue }
                    text.replaceSubrange(fullMatchRange, with: "\"\(key)\":\"[REDACTED]\"")
                }
            }

            // Redact opaque non-UUID credential values inside serialized JSON wire payloads (``, ``).
            let jsonMatches = jsonCredentialRegex.matches(
                in: text,
                options: [],
                range: NSRange(text.startIndex..., in: text)
            )
            if !jsonMatches.isEmpty {
                let nsText = text as NSString
                for match in jsonMatches.reversed() {
                    guard match.numberOfRanges >= 3,
                          let keyRange = Range(match.range(at: 1), in: text),
                          let fullMatchRange = Range(match.range(at: 0), in: text) else {
                        continue
                    }
                    let key = String(text[keyRange])
                    let val = nsText.substring(with: match.range(at: 2))
                    if val.isEmpty || val.contains("[REDACTED]") { continue }
                    // Preserve 4-char prefix only for >= 11 chars (`Suite 18:318–325` 11-char tokens),
                    // while zero-prefix redacting all shorter <= 10-char credentials (``).
                    let masked = val.count >= 11 ? "\(String(val.prefix(4)))…[REDACTED]" : "[REDACTED]"
                    let replacement = "\"\(key)\":\"\(masked)\""
                    text.replaceSubrange(fullMatchRange, with: replacement)
                }
            }

            // Scrub non-("local"|"aircon") updatedBy values (``).
            let updatedByMatches = jsonUpdatedByRegex.matches(
                in: text,
                options: [],
                range: NSRange(text.startIndex..., in: text)
            )
            if !updatedByMatches.isEmpty {
                let nsText = text as NSString
                for match in updatedByMatches.reversed() {
                    guard match.numberOfRanges >= 2,
                          let fullMatchRange = Range(match.range(at: 0), in: text) else {
                        continue
                    }
                    let val = nsText.substring(with: match.range(at: 1))
                    let lower = val.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if val.isEmpty || lower == "local" || lower == "aircon" || val.contains("[REDACTED]") {
                        continue
                    }
                    text.replaceSubrange(fullMatchRange, with: "\"updatedBy\":\"[REDACTED]\"")
                }
            }

            // Scrub string elements inside "remoteList":[...] arrays (``, ``).
            let remoteListMatches = jsonRemoteListRegex.matches(
                in: text,
                options: [],
                range: NSRange(text.startIndex..., in: text)
            )
            if !remoteListMatches.isEmpty {
                let nsText = text as NSString
                for match in remoteListMatches.reversed() {
                    guard match.numberOfRanges >= 2,
                          let fullMatchRange = Range(match.range(at: 0), in: text) else {
                        continue
                    }
                    let inner = nsText.substring(with: match.range(at: 1))
                    let innerNS = inner as NSString
                    var scrubbedInner = inner
                    let itemMatches = quotedStringRegex.matches(in: inner, options: [], range: NSRange(inner.startIndex..., in: inner))
                    for itemMatch in itemMatches.reversed() {
                        guard itemMatch.numberOfRanges >= 2,
                              let itemFullRange = Range(itemMatch.range(at: 0), in: scrubbedInner) else {
                            continue
                        }
                        let itemVal = innerNS.substring(with: itemMatch.range(at: 1))
                        if itemVal.isEmpty || itemVal.contains("[REDACTED]") { continue }
                        scrubbedInner.replaceSubrange(itemFullRange, with: "\"[REDACTED]\"")
                    }
                    text.replaceSubrange(fullMatchRange, with: "\"remoteList\":[\(scrubbedInner)]")
                }
            }

            let xhmRange = NSRange(text.startIndex..., in: text)
            text = xhmURIRegex.stringByReplacingMatches(in: text, options: [], range: xhmRange, withTemplate: "X-HM://[REDACTED]")

            let pinRange = NSRange(text.startIndex..., in: text)
            text = homeKitPINRegex.stringByReplacingMatches(in: text, options: [], range: pinRange, withTemplate: "[REDACTED]")

            let uuidRange = NSRange(text.startIndex..., in: text)
            text = uuidRegex.stringByReplacingMatches(in: text, options: [], range: uuidRange, withTemplate: "$1…[REDACTED]")

            let macRange = NSRange(text.startIndex..., in: text)
            text = macDeviceIDRegex.stringByReplacingMatches(in: text, options: [], range: macRange, withTemplate: "mac-…[REDACTED]")

            let colonRange = NSRange(text.startIndex..., in: text)
            text = colonMACRegex.stringByReplacingMatches(in: text, options: [], range: colonRange, withTemplate: "$1:…[REDACTED]")

            let mdnsRange = NSRange(text.startIndex..., in: text)
            text = mdnsHexHostnameRegex.stringByReplacingMatches(in: text, options: [], range: mdnsRange, withTemplate: "$1…[REDACTED]$2")

            let kvRange = NSRange(text.startIndex..., in: text)
            text = keyValueHardwareIDRegex.stringByReplacingMatches(in: text, options: [], range: kvRange, withTemplate: "$1=$2…[REDACTED]")

            // Scrub current user's $HOME path (including /System/Volumes/Data firmlink prefix) -> "~"
            let homePath = FileManager.default.homeDirectoryForCurrentUser.path
            if homePath.count > 1 {
                let dataVolumeHome = "/System/Volumes/Data" + homePath
                text = text.replacingOccurrences(of: dataVolumeHome, with: "~")
                text = text.replacingOccurrences(of: homePath, with: "~")
            }

            // 2. Run unanchored literal sweeps strictly AFTER structured regex redactors (``).
            for literal in opaqueLiterals where !literal.isEmpty {
                text = text.replacingOccurrences(of: literal, with: "[REDACTED]", options: .caseInsensitive)
            }

            for literal in extraLiterals where !literal.isEmpty {
                let replacement = literal.count < 12 ? "[REDACTED]" : "\(String(literal.prefix(4)))…[REDACTED]"
                text = text.replacingOccurrences(of: literal, with: replacement, options: .caseInsensitive)
            }
        }

        var cleaned = String.UnicodeScalarView()
        cleaned.reserveCapacity(text.unicodeScalars.count)
        for scalar in text.unicodeScalars {
            let val = scalar.value
            // Strip DEL (0x7F) and C1 control bytes (0x80...0x9F) including 8-bit CSI (0x9B).
            if val == 0x7F || (0x80...0x9F).contains(val) { continue }
            if val < 0x20 {
                if allowNewlines && (val == 0x0A || val == 0x09) {
                    cleaned.append(scalar)
                } else if !allowNewlines {
                    if val == 0x0D || val == 0x0A || val == 0x09 {
                        cleaned.append(UnicodeScalar(0x20))
                    }
                }
                continue
            }
            cleaned.append(scalar)
        }
        return String(cleaned)
    }

    public func debug(
        category: String,
        unitHost: String? = nil,
        message: String,
        wirePayload: String? = nil
    ) {
        log(level: .debug, category: category, unitHost: unitHost, message: message, wirePayload: wirePayload)
    }

    public func info(
        category: String,
        unitHost: String? = nil,
        message: String,
        wirePayload: String? = nil
    ) {
        log(level: .info, category: category, unitHost: unitHost, message: message, wirePayload: wirePayload)
    }

    public func warning(
        category: String,
        unitHost: String? = nil,
        message: String,
        wirePayload: String? = nil
    ) {
        log(level: .warning, category: category, unitHost: unitHost, message: message, wirePayload: wirePayload)
    }

    public func error(
        category: String,
        unitHost: String? = nil,
        message: String,
        wirePayload: String? = nil
    ) {
        log(level: .error, category: category, unitHost: unitHost, message: message, wirePayload: wirePayload)
    }

    public func log(
        level: DiagnosticLogLevel,
        category: String,
        unitHost: String? = nil,
        message: String,
        wirePayload: String? = nil
    ) {
        #if DEBUG
        let now = Date()
        let (literals, opaque, includeWire) = lock.withLock {
            (sensitiveLiterals, opaqueSecretLiterals, _verboseWireLogging)
        }

        // Pre-cap at maxChars + 256 and redact completely outside `self.lock` so boundary-straddling
        // cryptographic keys are scrubbed BEFORE final truncation (``, ``).
        let msgPreCapLimit = Self.maxRawMessageChars + 256
        let msgWasPreCapped = message.utf16.count > msgPreCapLimit
        let rawMessageSlice = msgWasPreCapped ? Self.utf16SafePrefix(message, maxUnits: msgPreCapLimit) : message
        let safeCategory = Self.sanitizeAndRedact(category, allowNewlines: false, redactSecrets: false)
        let safeHost = unitHost.map { rawHost -> String in
            let cleaned = Self.sanitizeAndRedact(rawHost, allowNewlines: false, redactSecrets: false)
            let range = NSRange(cleaned.startIndex..., in: cleaned)
            return Self.mdnsHexHostnameRegex.stringByReplacingMatches(in: cleaned, options: [], range: range, withTemplate: "$1…[REDACTED]$2")
        }
        var safeMessage = Self.sanitizeAndRedact(rawMessageSlice, allowNewlines: false, redactSecrets: true, extraLiterals: literals, opaqueLiterals: opaque)
        if safeMessage.utf16.count > Self.maxRawMessageChars || msgWasPreCapped {
            safeMessage = Self.utf16SafePrefix(safeMessage, maxUnits: Self.maxRawMessageChars) + "…[TRUNCATED]"
        }

        var effectivePayload: String?
        if includeWire, let wirePayload {
            let wirePreCapLimit = Self.maxRawWirePayloadChars + 256
            let wasPreCapped = wirePayload.utf16.count > wirePreCapLimit
            let rawSlice = wasPreCapped ? Self.utf16SafePrefix(wirePayload, maxUnits: wirePreCapLimit) : wirePayload
            var sanitized = Self.sanitizeAndRedact(rawSlice, allowNewlines: true, redactSecrets: true, extraLiterals: literals, opaqueLiterals: opaque)
            if sanitized.utf16.count > Self.maxWirePayloadChars || wasPreCapped {
                sanitized = Self.utf16SafePrefix(sanitized, maxUnits: Self.maxWirePayloadChars) + "…[TRUNCATED]"
            }
            effectivePayload = sanitized
        }

        let osLogger: Logger
        let timestampString: String

        lock.lock()
        // ISO8601DateFormatter is not thread-safe across concurrent callers (``).
        timestampString = isoFormatter.string(from: now)
        let entry = DiagnosticLogEntry(
            timestamp: now,
            level: level,
            category: safeCategory,
            unitHost: safeHost,
            message: safeMessage,
            wirePayload: effectivePayload
        )
        entries.append(entry)
        if entries.count > Self.maxBufferEntries {
            entries.removeFirst(entries.count - Self.maxBufferEntries)
        }
        osLogger = loggerLocked(for: safeCategory)
        lock.unlock()

        let hostPrefix = safeHost.map { " [\($0)]" } ?? ""
        let line = "\(timestampString) [\(level.tag)] [\(safeCategory)]\(hostPrefix) \(safeMessage)"
        let osMessage = "[\(safeCategory)]\(hostPrefix) \(safeMessage)"

        switch level {
        case .debug:
            osLogger.debug("\(osMessage, privacy: .private)")
        case .info:
            osLogger.info("\(osMessage, privacy: .private)")
        case .warning:
            osLogger.warning("\(osMessage, privacy: .private)")
        case .error:
            osLogger.error("\(osMessage, privacy: .private)")
        }

        let fileChunk: String
        if let effectivePayload, !effectivePayload.isEmpty {
            let formattedWireLines = effectivePayload
                .components(separatedBy: "\n")
                .map { "  | \($0)" }
                .joined(separator: "\n")
            let wireHeader = "\(timestampString) [WIRE] [\(safeCategory)]\(hostPrefix)"
            osLogger.debug("\(wireHeader, privacy: .private)\n\(formattedWireLines, privacy: .private)")
            fileChunk = line + "\n" + wireHeader + "\n" + formattedWireLines + "\n"
        } else {
            fileChunk = line + "\n"
        }

        if enableFileLogging {
            ioQueue.async { [weak self] in
                self?.appendLineToFileOnIOQueue(fileChunk)
            }
        }

        scheduleCoalescedSubscriberNotification()
        #endif
    }

    public func snapshot() -> [DiagnosticLogEntry] {
        #if DEBUG
        return lock.withLock { entries }
        #else
        return []
        #endif
    }

    /// Exposes sanitized, redacted formatting using registered runtime literals (e.g., for diagnostics report export).
    public func sanitizedReportText(_ raw: String) -> String {
        let (literals, opaque) = lock.withLock { (sensitiveLiterals, opaqueSecretLiterals) }
        return Self.sanitizeAndRedact(raw, allowNewlines: false, redactSecrets: true, extraLiterals: literals, opaqueLiterals: opaque)
    }

    public func clearBuffer() {
        lock.lock()
        entries.removeAll()
        lock.unlock()

        notifyQueue.async { [weak self] in
            guard let self else { return }
            self.pendingNotifyWorkItem?.cancel()
            self.pendingNotifyWorkItem = nil
            self.lastNotifyTime = ContinuousClock.now
            self.dispatchCurrentSnapshot()
        }
    }

    @discardableResult
    public func subscribe(_ handler: @escaping @Sendable ([DiagnosticLogEntry]) -> Void) -> UUID {
        let id = UUID()
        let current: [DiagnosticLogEntry]
        lock.lock()
        subscribers[id] = handler
        current = entries
        lock.unlock()
        handler(current)
        return id
    }

    public func unsubscribe(_ id: UUID) {
        lock.lock()
        subscribers.removeValue(forKey: id)
        lock.unlock()
    }

    /// Blocks until pending serial disk writes finish (used in unit tests checking file permissions).
    internal func flushDiskIOForTesting() {
        ioQueue.sync {}
    }

    private func scheduleCoalescedSubscriberNotification() {
        notifyQueue.async { [weak self] in
            guard let self else { return }
            let now = ContinuousClock.now
            let elapsed = now - self.lastNotifyTime

            if elapsed >= .milliseconds(100) {
                self.pendingNotifyWorkItem?.cancel()
                self.pendingNotifyWorkItem = nil
                self.lastNotifyTime = now
                self.dispatchCurrentSnapshot()
                return
            }

            if self.pendingNotifyWorkItem == nil {
                let workItem = DispatchWorkItem { [weak self] in
                    guard let self else { return }
                    self.pendingNotifyWorkItem = nil
                    self.lastNotifyTime = ContinuousClock.now
                    self.dispatchCurrentSnapshot()
                }
                self.pendingNotifyWorkItem = workItem
                self.notifyQueue.asyncAfter(deadline: .now() + .milliseconds(100), execute: workItem)
            }
        }
    }

    private func dispatchCurrentSnapshot() {
        let currentSnapshot: [DiagnosticLogEntry]
        let activeSubscribers: [@Sendable ([DiagnosticLogEntry]) -> Void]
        lock.lock()
        currentSnapshot = entries
        activeSubscribers = Array(subscribers.values)
        lock.unlock()

        for callback in activeSubscribers {
            callback(currentSnapshot)
        }
    }

    private func loggerLocked(for category: String) -> Logger {
        if let existing = loggersByCategory[category] {
            return existing
        }
        // Bound cached os.Logger handles to 32 categories to prevent unbounded memory growth (``).
        if loggersByCategory.count >= Self.maxLoggerCategories {
            if let fallback = loggersByCategory["general"] {
                return fallback
            }
            let general = Logger(subsystem: Self.subsystem, category: "general")
            loggersByCategory["general"] = general
            return general
        }
        let created = Logger(subsystem: Self.subsystem, category: category)
        loggersByCategory[category] = created
        return created
    }

    private func appendLineToFileOnIOQueue(_ text: String) {
        guard enableFileLogging, let data = text.data(using: .utf8) else { return }

        do {
            try POSIXSafeFileIO.validateNoSymlinkAncestors(for: logFileURL)
            try POSIXSafeFileIO.ensureSecureDirectory0700(at: logDirectoryURL, fileManager: fileManager)
            try POSIXSafeFileIO.validateRegularNonSymlinkFile(at: logFileURL, allowMissing: true)
        } catch {
            return
        }

        rotateIfNeededOnIOQueue()

        let fd = open(logFileURL.path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_uid == geteuid(),
              st.st_nlink == 1 else {
            return
        }

        _ = fchmod(fd, 0o600)
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var written = 0
            while written < data.count {
                let n = Darwin.write(fd, base.advanced(by: written), data.count - written)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    break
                }
                written += n
            }
        }
    }

    private static func utf16SafePrefix(_ s: String, maxUnits: Int) -> String {
        guard s.utf16.count > maxUnits else { return s }
        var count = 0
        var endIdx = s.startIndex
        for ch in s {
            let len = ch.utf16.count
            if count + len > maxUnits { break }
            count += len
            endIdx = s.index(after: endIdx)
        }
        return String(s[..<endIdx])
    }

    private func rotateIfNeededOnIOQueue() {
        var st = stat()
        guard lstat(logFileURL.path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_uid == geteuid(),
              st.st_nlink == 1,
              st.st_size >= 0,
              UInt64(st.st_size) >= Self.maxLogFileBytes else {
            return
        }
        do {
            try POSIXSafeFileIO.validateRegularNonSymlinkFile(at: backupLogFileURL, allowMissing: true)
        } catch {
            _ = POSIXSafeFileIO.quarantineCorruptFile(at: backupLogFileURL)
        }
        // Atomic rename replaces any existing regular backup without symlink-following TOCTOU (``).
        _ = Darwin.rename(logFileURL.path, backupLogFileURL.path)
    }
}
