// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// IdentityStore.swift — Protected Local Identity, Pairing & TLS Pin Storage
//
// Replaces world-readable UserDefaults plist storage with a dedicated 0600 JSON
// file inside a 0700 directory (`~/Library/Application Support/PolarBar/identity.json`):
//   - Stores `operatorId`, `deviceId`, `pairedAirconIds`, and per-unit TOFU
//     TLS leaf certificate SHA-256 fingerprints (`tlsFingerprints`).
//   - Avoids macOS Keychain CDHash modal password prompts under ad-hoc signing
//     while preventing other local users or opportunistic readers from
//     harvesting the UUIDs that unlock local WF-RAC control slots.
//   - One-shot migration automatically imports legacy UserDefaults values and
//     deletes them from UserDefaults so secrets no longer persist there.
//   - Provides POSIXSafeFileIO helpers shared with AppConfigStore (0700 dir,
//     0600 atomic write via O_NOFOLLOW, and symlink rejection).
// ============================================================================

import Darwin
import Foundation

/// Abstraction over TOFU leaf certificate pin storage for `UnitHTTPTransport`.
public protocol TLSPinStore: AnyObject, Sendable {
    func expectedFingerprint(forKey key: String) -> String?
    func storeFingerprint(_ fingerprint: String, forKey key: String)
    func removeFingerprint(forKey key: String)
    /// Moves a temporary `host:port` pin onto the verified hardware `airconId` key once known.
    func migratePin(fromHostPortKey hostPortKey: String, toAirconId airconId: String)
    /// Atomically evaluates a leaf SHA-256 against an existing pin and optionally records first-use (``).
    func evaluateAndRecordPin(_ fingerprint: String, forKey key: String, recordOnFirstUse: Bool) -> TLSPinDecision
    /// Returns `true` if `airconId` was previously verified as using shared-slot Account Management V2.
    func isSharedSlotUnit(_ airconId: String) -> Bool
    /// Persists whether `airconId` uses shared-slot Account Management V2 so offline unpairing stays local-only.
    func recordSharedSlotUnit(_ airconId: String, isShared: Bool)
}

public extension TLSPinStore {
    func isSharedSlotUnit(_ airconId: String) -> Bool { false }
    func recordSharedSlotUnit(_ airconId: String, isShared: Bool) {}
    func migratePin(fromHostPortKey hostPortKey: String, toAirconId airconId: String) {
        let normalizedOld = hostPortKey.lowercased()
        let normalizedNew = airconId.lowercased()
        guard !normalizedOld.isEmpty, !normalizedNew.isEmpty, normalizedOld != normalizedNew else { return }
        if let fp = expectedFingerprint(forKey: normalizedOld), !fp.isEmpty {
            if expectedFingerprint(forKey: normalizedNew) == nil {
                storeFingerprint(fp, forKey: normalizedNew)
            }
            removeFingerprint(forKey: normalizedOld)
        }
    }

    func evaluateAndRecordPin(_ fingerprint: String, forKey key: String, recordOnFirstUse: Bool) -> TLSPinDecision {
        let normalizedActual = fingerprint.lowercased()
        if let expected = expectedFingerprint(forKey: key)?.lowercased(), !expected.isEmpty {
            if expected == normalizedActual {
                return .acceptMatch
            }
            return .rejectMismatch(
                expectedPrefix: String(expected.prefix(12)),
                actualPrefix: String(normalizedActual.prefix(12))
            )
        }
        if recordOnFirstUse {
            storeFingerprint(normalizedActual, forKey: key)
        }
        return .acceptFirstUse
    }
}

/// Thread-safe in-memory `TLSPinStore` for isolated unit tests.
public final class InMemoryTLSPinStore: TLSPinStore, @unchecked Sendable {
    private let lock = NSLock()
    private var pins: [String: String] = [:]
    private var sharedSlots: Set<String> = []

    public init(initialPins: [String: String] = [:]) {
        var normalized: [String: String] = [:]
        for (k, v) in initialPins {
            normalized[k.lowercased()] = v.lowercased()
        }
        self.pins = normalized
    }

    public func expectedFingerprint(forKey key: String) -> String? {
        lock.withLock { pins[key.lowercased()] }
    }

    public func storeFingerprint(_ fingerprint: String, forKey key: String) {
        lock.withLock {
            pins[key.lowercased()] = fingerprint.lowercased()
        }
    }

    public func removeFingerprint(forKey key: String) {
        _ = lock.withLock {
            pins.removeValue(forKey: key.lowercased())
        }
    }

    public func migratePin(fromHostPortKey hostPortKey: String, toAirconId airconId: String) {
        let oldKey = hostPortKey.lowercased()
        let newKey = airconId.lowercased()
        guard !oldKey.isEmpty, !newKey.isEmpty, oldKey != newKey else { return }
        lock.withLock {
            if let fp = pins.removeValue(forKey: oldKey), !fp.isEmpty, pins[newKey] == nil {
                pins[newKey] = fp
            }
        }
    }

    public func isSharedSlotUnit(_ airconId: String) -> Bool {
        let key = airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !key.isEmpty else { return false }
        return lock.withLock { sharedSlots.contains(key) }
    }

    public func recordSharedSlotUnit(_ airconId: String, isShared: Bool) {
        let key = airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !key.isEmpty else { return }
        lock.withLock {
            if isShared {
                sharedSlots.insert(key)
            } else {
                sharedSlots.remove(key)
            }
        }
    }

    public func evaluateAndRecordPin(_ fingerprint: String, forKey key: String, recordOnFirstUse: Bool) -> TLSPinDecision {
        let normalizedKey = key.lowercased()
        let normalizedActual = fingerprint.lowercased()
        return lock.withLock {
            if let expected = pins[normalizedKey], !expected.isEmpty {
                if expected == normalizedActual {
                    return .acceptMatch
                }
                return .rejectMismatch(
                    expectedPrefix: String(expected.prefix(12)),
                    actualPrefix: String(normalizedActual.prefix(12))
                )
            }
            if recordOnFirstUse {
                pins[normalizedKey] = normalizedActual
            }
            return .acceptFirstUse
        }
    }
}

/// Shared POSIX file hardening helpers enforcing `0700` dirs, `0600` files, size caps,
/// hardlink rejection (`st_nlink == 1`), and symlink rejection (`lstat` + `O_NOFOLLOW`).
public enum POSIXSafeFileIO {
    /// Default regular-file read cap (1 MiB) protecting against oversized JSON DoS.
    public static let defaultMaxFileBytes = 1_048_576

    /// Returns `true` if any directory entry (including a **dangling** symlink!) exists at `url`.
    ///
    /// Why `lstat` instead of `FileManager.fileExists`: `fileExists` uses `stat`, which
    /// follows symlinks and returns `false` for dangling symlinks—causing `IdentityStore`
    /// to miss symlink traps and silently regenerate `operatorId` on every launch (``).
    public static func lexists(at url: URL) -> Bool {
        var st = stat()
        return lstat(url.path, &st) == 0
    }

    /// Normalizes relative paths against `baseDirectory` using pure lexical segment splitting
    /// (preserving `".."` untouched so `validateNoSymlinkAncestors` throws `ELOOP`, never calling
    /// symlink-resolving `standardizedFileURL` or `resolvingSymlinksInPath`, ``) and maps
    /// macOS system root firmlinks (`/var`, `/tmp`, `/etc` -> `/private/var`, `/private/tmp`, `/private/etc`).
    public static func canonicalizingSystemRootFirmlinks(
        _ path: String,
        relativeTo baseDirectory: String = FileManager.default.currentDirectoryPath
    ) -> String {
        var components: [String] = []
        if !path.hasPrefix("/") {
            for seg in baseDirectory.split(separator: "/", omittingEmptySubsequences: true) where seg != "." {
                components.append(String(seg))
            }
        }
        for seg in path.split(separator: "/", omittingEmptySubsequences: true) where seg != "." {
            components.append(String(seg))
        }
        if let first = components.first, first == "var" || first == "tmp" || first == "etc" {
            components.insert("private", at: 0)
        }
        return "/" + components.joined(separator: "/")
    }

    /// Pure lexical path normalization that rejects any `".."` component with `ELOOP` (``).
    public static func lexicalCanonicalPath(
        _ path: String,
        relativeTo baseDirectory: String = FileManager.default.currentDirectoryPath
    ) throws -> String {
        let normalized = canonicalizingSystemRootFirmlinks(path, relativeTo: baseDirectory)
        if normalized.split(separator: "/").contains("..") {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(ELOOP),
                userInfo: [NSLocalizedDescriptionKey: "Refusing '..' path traversal component in \(path)."]
            )
        }
        return normalized
    }

    /// Atomically quarantines a corrupt, symlinked, or hardlinked file using a collision-safe
    /// timestamp + `-1..-100` suffix loop (``), unlinking unrenameable special entries as fallback.
    @discardableResult
    public static func quarantineCorruptFile(at fileURL: URL) -> URL? {
        let ts = Int(Date().timeIntervalSince1970)
        let parentDir = fileURL.deletingLastPathComponent()
        let ext = fileURL.pathExtension
        let baseName = ext.isEmpty
            ? fileURL.lastPathComponent
            : String(fileURL.lastPathComponent.dropLast(ext.count + 1))

        func candidateURL(suffix: Int?) -> URL {
            let suffixPart = suffix.map { "-\($0)" } ?? ""
            let fileName = ext.isEmpty
                ? "\(baseName).corrupt-\(ts)\(suffixPart)"
                : "\(baseName).corrupt-\(ts)\(suffixPart).\(ext)"
            return parentDir.appendingPathComponent(fileName, isDirectory: false)
        }

        var chosen = candidateURL(suffix: nil)
        if lexists(at: chosen) {
            var found = false
            for idx in 1...100 {
                let candidate = candidateURL(suffix: idx)
                if !lexists(at: candidate) {
                    chosen = candidate
                    found = true
                    break
                }
            }
            if !found {
                _ = Darwin.unlink(fileURL.path)
                return nil
            }
        }

        if Darwin.rename(fileURL.path, chosen.path) == 0 {
            return chosen
        }
        _ = Darwin.unlink(fileURL.path)
        return nil
    }

    /// Ensures `directoryURL` exists as a real non-symlink directory owned by the
    /// current user with strict `0700` permissions via fd-pinned `fstat`/`fchmod` (``, ``).
    public static func ensureSecureDirectory0700(at directoryURL: URL, fileManager: FileManager = .default) throws {
        // Reject user-controlled symlink ancestors BEFORE calling FileManager.createDirectory (``).
        try validateNoSymlinkAncestors(for: directoryURL.appendingPathComponent(".probe", isDirectory: false))

        var st = stat()
        if lstat(directoryURL.path, &st) == 0 {
            let fileType = st.st_mode & S_IFMT
            if fileType == S_IFLNK {
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(ELOOP),
                    userInfo: [NSLocalizedDescriptionKey: "Refusing symlink directory at \(directoryURL.path)."]
                )
            }
            guard fileType == S_IFDIR else {
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(ENOTDIR),
                    userInfo: [NSLocalizedDescriptionKey: "Refusing non-directory at \(directoryURL.path)."]
                )
            }
        } else {
            try fileManager.createDirectory(
                at: directoryURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: 0o700)]
            )
        }

        // Pin the directory via O_RDONLY | O_DIRECTORY | O_NOFOLLOW before fchmod so
        // no concurrent path swap can redirect chmod to another directory (``).
        let dirFD = open(directoryURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else {
            let err = errno
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(err),
                userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
            )
        }
        defer { close(dirFD) }

        var fdStat = stat()
        guard fstat(dirFD, &fdStat) == 0,
              (fdStat.st_mode & S_IFMT) == S_IFDIR,
              fdStat.st_uid == geteuid() else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EPERM),
                userInfo: [NSLocalizedDescriptionKey: "Directory ownership verification failed for \(directoryURL.path)."]
            )
        }

        guard fchmod(dirFD, 0o700) == 0 else {
            let err = errno
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(err),
                userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
            )
        }

        var verifiedStat = stat()
        guard fstat(dirFD, &verifiedStat) == 0,
              (verifiedStat.st_mode & S_IFMT) == S_IFDIR,
              verifiedStat.st_uid == geteuid(),
              (verifiedStat.st_mode & 0o077) == 0 else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EPERM),
                userInfo: [NSLocalizedDescriptionKey: "Directory permissions verification failed for \(directoryURL.path)."]
            )
        }
    }

    /// Verifies that no user-controlled intermediate parent directory of `fileURL` is a symlink (``)
    /// and rejects any lexical `".."` traversal component with `ELOOP` (``).
    ///
    /// Permits **only** root-owned macOS system firmlinks (`"/var"`, `"/tmp"`, `"/etc"` with `st_uid == 0`)
    /// so `FileManager.default.temporaryDirectory` (`/var/folders/...`) continues to work cleanly while
    /// any symlink ancestor created beneath Application Support, Logs, config paths, or import trees throws `ELOOP`.
    public static func validateNoSymlinkAncestors(for fileURL: URL) throws {
        if fileURL.path.split(separator: "/", omittingEmptySubsequences: true).contains("..") {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(ELOOP),
                userInfo: [NSLocalizedDescriptionKey: "Refusing '..' path traversal component in \(fileURL.path)."]
            )
        }
        var cursor = fileURL.deletingLastPathComponent()
        var visited = Set<String>()
        while visited.insert(cursor.path).inserted {
            var st = stat()
            if lstat(cursor.path, &st) == 0 {
                let type = st.st_mode & S_IFMT
                if type == S_IFLNK {
                    let isRootMacOSFirmlink = st.st_uid == 0
                        && (cursor.path == "/var" || cursor.path == "/tmp" || cursor.path == "/etc")
                    if !isRootMacOSFirmlink {
                        throw NSError(
                            domain: NSPOSIXErrorDomain,
                            code: Int(ELOOP),
                            userInfo: [NSLocalizedDescriptionKey: "Refusing symlink ancestor directory at \(cursor.path)."]
                        )
                    }
                }
            }
            if cursor.path == "/" || cursor.path.isEmpty { break }
            let parent = cursor.deletingLastPathComponent()
            if parent.path == cursor.path || parent.path == "/.." { break }
            cursor = parent
        }
    }

    /// Rejects symlinks, hardlinks (`st_nlink > 1`), foreign-UID files, and special non-regular files.
    public static func validateRegularNonSymlinkFile(at fileURL: URL, allowMissing: Bool) throws {
        var st = stat()
        if lstat(fileURL.path, &st) != 0 {
            let err = errno
            if err == ENOENT && allowMissing {
                return
            }
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(err),
                userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
            )
        }

        let fileType = st.st_mode & S_IFMT
        guard fileType == S_IFREG else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EINVAL),
                userInfo: [NSLocalizedDescriptionKey: "Refusing symlink or non-regular file at \(fileURL.path)."]
            )
        }
        guard st.st_uid == geteuid() else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EPERM),
                userInfo: [NSLocalizedDescriptionKey: "Refusing file not owned by current user at \(fileURL.path)."]
            )
        }
        guard st.st_nlink == 1 else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EMLINK),
                userInfo: [NSLocalizedDescriptionKey: "Refusing hardlinked file (st_nlink=\(st.st_nlink)) at \(fileURL.path)."]
            )
        }
    }

    /// Reads an existing regular non-symlink, single-link file using `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`,
    /// enforcing `maxBytes`, `st_uid == geteuid`, `st_nlink == 1`, and optionally hardening to `0600` (``, ``).
    public static func readRegularFileData(
        at fileURL: URL,
        maxBytes: Int = defaultMaxFileBytes,
        enforceMode0600: Bool = false
    ) throws -> Data {
        try validateRegularNonSymlinkFile(at: fileURL, allowMissing: false)
        if enforceMode0600 {
            let parentDirPath = fileURL.deletingLastPathComponent().path
            let dirFD = open(parentDirPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard dirFD >= 0 else {
                let err = errno
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(err),
                    userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
                )
            }
            defer { close(dirFD) }
            var dirStat = stat()
            guard fstat(dirFD, &dirStat) == 0, (dirStat.st_mode & S_IFMT) == S_IFDIR else {
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(ENOTDIR),
                    userInfo: [NSLocalizedDescriptionKey: "Parent state directory is not a directory at \(parentDirPath)."]
                )
            }
            guard dirStat.st_uid == geteuid() else {
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(EPERM),
                    userInfo: [NSLocalizedDescriptionKey: "Refusing state directory not owned by current user at \(parentDirPath)."]
                )
            }
            if (dirStat.st_mode & 0o777) != 0o700 {
                guard fchmod(dirFD, 0o700) == 0 else {
                    let err = errno
                    throw NSError(
                        domain: NSPOSIXErrorDomain,
                        code: Int(err),
                        userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
                    )
                }
            }
        }
        let fd = open(fileURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            let err = errno
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(err),
                userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
            )
        }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EINVAL),
                userInfo: [NSLocalizedDescriptionKey: "Refusing non-regular file descriptor at \(fileURL.path)."]
            )
        }
        guard st.st_uid == geteuid() else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EPERM),
                userInfo: [NSLocalizedDescriptionKey: "Refusing foreign-owned file descriptor at \(fileURL.path)."]
            )
        }
        guard st.st_nlink == 1 else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EMLINK),
                userInfo: [NSLocalizedDescriptionKey: "Refusing hardlinked file descriptor at \(fileURL.path)."]
            )
        }
        if enforceMode0600 && (st.st_mode & 0o777) != 0o600 {
            guard fchmod(fd, 0o600) == 0 else {
                let err = errno
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(err),
                    userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
                )
            }
        }
        guard st.st_size >= 0 && Int64(st.st_size) <= Int64(maxBytes) else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EFBIG),
                userInfo: [NSLocalizedDescriptionKey: "File exceeds maximum allowed size (\(maxBytes) bytes): \(fileURL.lastPathComponent)."]
            )
        }

        var result = Data()
        var chunk = [UInt8](repeating: 0, count: 16_384)
        while true {
            let bytesRead = chunk.withUnsafeMutableBytes { ptr in
                Darwin.read(fd, ptr.baseAddress, ptr.count)
            }
            if bytesRead > 0 {
                if result.count + bytesRead > maxBytes {
                    throw NSError(
                        domain: NSPOSIXErrorDomain,
                        code: Int(EFBIG),
                        userInfo: [NSLocalizedDescriptionKey: "File stream exceeded maximum allowed size (\(maxBytes) bytes)."]
                    )
                }
                result.append(contentsOf: chunk[0..<bytesRead])
            } else if bytesRead == 0 {
                break
            } else {
                let err = errno
                if err == EINTR { continue }
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(err),
                    userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
                )
            }
        }
        return result
    }

    /// Atomically writes `data` to `fileURL` using an `O_CREAT | O_EXCL | O_NOFOLLOW` `0600` temp file + `rename`.
    public static func writeAtomicFile0600(_ data: Data, to fileURL: URL, fileManager: FileManager = .default) throws {
        let dirURL = fileURL.deletingLastPathComponent()
        try ensureSecureDirectory0700(at: dirURL, fileManager: fileManager)
        try validateRegularNonSymlinkFile(at: fileURL, allowMissing: true)

        let tempURL = dirURL.appendingPathComponent(".\(fileURL.lastPathComponent).tmp-\(UUID().uuidString)")
        let fd = open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            let err = errno
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(err),
                userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
            )
        }

        var moved = false
        defer {
            if !moved {
                unlink(tempURL.path)
            }
        }

        do {
            try data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var written = 0
                while written < data.count {
                    let n = Darwin.write(fd, base.advanced(by: written), data.count - written)
                    if n < 0 {
                        let err = errno
                        if err == EINTR { continue }
                        throw NSError(
                            domain: NSPOSIXErrorDomain,
                            code: Int(err),
                            userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
                        )
                    }
                    written += n
                }
            }
            _ = fchmod(fd, 0o600)
            if Darwin.fsync(fd) != 0 {
                let err = errno
                if err != EINVAL && err != ENOTSUP {
                    throw NSError(
                        domain: NSPOSIXErrorDomain,
                        code: Int(err),
                        userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
                    )
                }
            }
            close(fd)
        } catch {
            close(fd)
            throw error
        }

        guard rename(tempURL.path, fileURL.path) == 0 else {
            let err = errno
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(err),
                userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(err))]
            )
        }
        moved = true

        let dirFD = open(dirURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if dirFD >= 0 {
            _ = Darwin.fsync(dirFD)
            close(dirFD)
        }
    }
}

/// Persisted local identity, paired unit set, and per-unit TOFU TLS certificate pins.
public struct AppIdentity: Codable, Equatable, Sendable {
    public var operatorId: String
    public var deviceId: String
    public var pairedAirconIds: [String]
    public var sharedSlotAirconIds: [String]
    public var tlsFingerprints: [String: String]

    public init(
        operatorId: String,
        deviceId: String,
        pairedAirconIds: [String] = [],
        sharedSlotAirconIds: [String] = [],
        tlsFingerprints: [String: String] = [:]
    ) {
        self.operatorId = operatorId
        self.deviceId = deviceId
        self.pairedAirconIds = pairedAirconIds
        self.sharedSlotAirconIds = sharedSlotAirconIds
        self.tlsFingerprints = tlsFingerprints
    }

    private enum CodingKeys: String, CodingKey {
        case operatorId
        case deviceId
        case pairedAirconIds
        case sharedSlotAirconIds
        case tlsFingerprints
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let rawOp = try container.decode(String.self, forKey: .operatorId)
        let rawDev = try container.decode(String.self, forKey: .deviceId)
        guard Self.isValidIdentifier(rawOp, range: 8...36) else {
            throw DecodingError.dataCorruptedError(forKey: .operatorId, in: container, debugDescription: "Invalid operatorId format.")
        }
        guard Self.isValidIdentifier(rawDev, range: 6...36) else {
            throw DecodingError.dataCorruptedError(forKey: .deviceId, in: container, debugDescription: "Invalid deviceId format.")
        }
        self.operatorId = rawOp
        self.deviceId = rawDev

        let rawPaired = try container.decodeIfPresent([String].self, forKey: .pairedAirconIds) ?? []
        var cleanPaired: [String] = []
        var seenPaired = Set<String>()
        for entry in rawPaired {
            if let valid = try? EndpointSecurityValidator.validateAirconId(entry) {
                let lower = valid.lowercased()
                if seenPaired.insert(lower).inserted {
                    cleanPaired.append(lower)
                }
            }
        }
        self.pairedAirconIds = cleanPaired

        let rawShared = try container.decodeIfPresent([String].self, forKey: .sharedSlotAirconIds) ?? []
        var cleanShared: [String] = []
        var seenShared = Set<String>()
        for entry in rawShared {
            if let valid = try? EndpointSecurityValidator.validateAirconId(entry) {
                let lower = valid.lowercased()
                if seenShared.insert(lower).inserted {
                    cleanShared.append(lower)
                }
            }
        }
        self.sharedSlotAirconIds = cleanShared

        let rawPins = try container.decodeIfPresent([String: String].self, forKey: .tlsFingerprints) ?? [:]
        var cleanPins: [String: String] = [:]
        for (k, v) in rawPins where Self.isValidPinKey(k) && Self.isValidSHA256Hex(v) {
            cleanPins[k.lowercased()] = v.lowercased()
        }
        self.tlsFingerprints = cleanPins
    }

    /// Validates an ASCII token in `[A-Za-z0-9_-]` within `range` (``).
    public static func isValidIdentifier(_ value: String, range: ClosedRange<Int>) -> Bool {
        let bytes = Array(value.utf8)
        guard range.contains(bytes.count) else { return false }
        return bytes.allSatisfy { b in
            (b >= 0x30 && b <= 0x39)
                || (b >= 0x41 && b <= 0x5A)
                || (b >= 0x61 && b <= 0x7A)
                || b == 0x5F
                || b == 0x2D
        }
    }

    private static func isValidPinKey(_ key: String) -> Bool {
        let scalars = Array(key.unicodeScalars)
        guard (1...128).contains(scalars.count) else { return false }
        return scalars.allSatisfy { $0.value >= 0x21 && $0.value <= 0x7E }
    }

    private static func isValidSHA256Hex(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard bytes.count == 64 else { return false }
        return bytes.allSatisfy { b in
            (b >= 0x30 && b <= 0x39)
                || (b >= 0x41 && b <= 0x46)
                || (b >= 0x61 && b <= 0x66)
        }
    }
}

/// Thread-safe `0600`-protected store for `AppIdentity` & `TLSPinStore`.
public final class IdentityStore: TLSPinStore, @unchecked Sendable {
    public static let legacyOperatorIdKey = "polarbar.operatorId"
    public static let legacyDeviceIdKey = "polarbar.deviceId"
    public static let legacyPairedAirconIdsKey = "polarbar.pairedAirconIds"

    public let fileURL: URL
    public let backupFileURL: URL
    private let legacyDefaults: UserDefaults?
    private let fileManager: FileManager
    private let lock = NSLock()
    private var cachedIdentity: AppIdentity?
    private var _recoveryNotice: String?
    private var storageIntegrityFailed = false

    public init(
        fileURL: URL? = nil,
        legacyDefaults: UserDefaults? = .standard,
        fileManager: FileManager = .default
    ) {
        self.legacyDefaults = legacyDefaults
        self.fileManager = fileManager

        if let fileURL {
            let canonicalPath = POSIXSafeFileIO.canonicalizingSystemRootFirmlinks(
                fileURL.path,
                relativeTo: fileManager.currentDirectoryPath
            )
            self.fileURL = URL(fileURLWithPath: canonicalPath, isDirectory: false)
        } else {
            let appSupport = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? fileManager.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
            self.fileURL = appSupport
                .appendingPathComponent("PolarBar", isDirectory: true)
                .appendingPathComponent("identity.json", isDirectory: false)
        }
        self.backupFileURL = self.fileURL
            .deletingLastPathComponent()
            .appendingPathComponent("identity.json.bak", isDirectory: false)
    }

    /// Clears in-memory cache so the next read reloads `identity.json` from disk (``).
    public func invalidateCache() {
        lock.withLock {
            cachedIdentity = nil
        }
    }

    /// Surfaces automatic backup recovery or corruption quarantine so users can dismiss it cleanly.
    public var recoveryNotice: String? {
        lock.withLock { _recoveryNotice }
    }

    public func clearRecoveryNotice() {
        lock.withLock { _recoveryNotice = nil }
    }

    /// Loads `identity.json` (migrating legacy UserDefaults if needed), or generates a fresh identity.
    public func loadOrCreate() -> AppIdentity {
        lock.withLock {
            loadOrCreateLocked()
        }
    }

    /// Returns normalized paired `airconId` set.
    public func pairedAirconIds() -> Set<String> {
        lock.withLock {
            Set(loadOrCreateLocked().pairedAirconIds.map { $0.lowercased() })
        }
    }

    /// Non-mutating read of an existing valid `identity.json` (or `.bak`), never creating, migrating, or writing on disk.
    public func loadExistingIfPresent() -> AppIdentity? {
        lock.withLock {
            if let cachedIdentity {
                return cachedIdentity
            }
            if (try? POSIXSafeFileIO.validateNoSymlinkAncestors(for: fileURL)) == nil {
                return nil
            }
            return decodeValidIdentity(at: fileURL) ?? decodeValidIdentity(at: backupFileURL)
        }
    }

    /// Persists updated `pairedAirconIds`.
    public func setPairedAirconIds(_ ids: Set<String>) {
        lock.withLock {
            var current = loadOrCreateLocked()
            current.pairedAirconIds = ids.map { $0.lowercased() }.sorted()
            saveLocked(current)
        }
    }

    /// Removes an evicted `airconId` from persisted `pairedAirconIds` (``).
    public func removePairedAirconId(_ airconId: String) {
        let normalized = airconId.lowercased()
        guard !normalized.isEmpty else { return }
        lock.withLock {
            var current = loadOrCreateLocked()
            let updated = current.pairedAirconIds.filter { $0.lowercased() != normalized }
            guard updated.count != current.pairedAirconIds.count else { return }
            current.pairedAirconIds = updated
            saveLocked(current)
        }
    }

    // MARK: - TLSPinStore

    public func expectedFingerprint(forKey key: String) -> String? {
        lock.withLock {
            loadOrCreateLocked().tlsFingerprints[key.lowercased()]
        }
    }

    public func storeFingerprint(_ fingerprint: String, forKey key: String) {
        lock.withLock {
            var current = loadOrCreateLocked()
            let normalizedKey = key.lowercased()
            let normalizedFP = fingerprint.lowercased()
            guard current.tlsFingerprints[normalizedKey] != normalizedFP else { return }
            current.tlsFingerprints[normalizedKey] = normalizedFP
            saveLocked(current)
        }
    }

    public func removeFingerprint(forKey key: String) {
        lock.withLock {
            var current = loadOrCreateLocked()
            let normalizedKey = key.lowercased()
            guard current.tlsFingerprints.removeValue(forKey: normalizedKey) != nil else { return }
            saveLocked(current)
        }
    }

    public func isSharedSlotUnit(_ airconId: String) -> Bool {
        let normalized = airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalized.isEmpty else { return false }
        return lock.withLock {
            loadOrCreateLocked().sharedSlotAirconIds.contains { $0.lowercased() == normalized }
        }
    }

    public func recordSharedSlotUnit(_ airconId: String, isShared: Bool) {
        let normalized = airconId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalized.isEmpty else { return }
        lock.withLock {
            var current = loadOrCreateLocked()
            var set = Set(current.sharedSlotAirconIds.map { $0.lowercased() })
            let changed = isShared ? set.insert(normalized).inserted : (set.remove(normalized) != nil)
            guard changed else { return }
            current.sharedSlotAirconIds = set.sorted()
            saveLocked(current)
        }
    }

    public func evaluateAndRecordPin(_ fingerprint: String, forKey key: String, recordOnFirstUse: Bool) -> TLSPinDecision {
        let normalizedKey = key.lowercased()
        let normalizedActual = fingerprint.lowercased()
        return lock.withLock {
            var current = loadOrCreateLocked()
            if storageIntegrityFailed {
                return .rejectMismatch(
                    expectedPrefix: "storage-error",
                    actualPrefix: String(normalizedActual.prefix(12))
                )
            }
            if let expected = current.tlsFingerprints[normalizedKey]?.lowercased(), !expected.isEmpty {
                if expected == normalizedActual {
                    return .acceptMatch
                }
                return .rejectMismatch(
                    expectedPrefix: String(expected.prefix(12)),
                    actualPrefix: String(normalizedActual.prefix(12))
                )
            }
            if recordOnFirstUse {
                current.tlsFingerprints[normalizedKey] = normalizedActual
                saveLocked(current)
            }
            return .acceptFirstUse
        }
    }

    public func migratePin(fromHostPortKey hostPortKey: String, toAirconId airconId: String) {
        let oldKey = hostPortKey.lowercased()
        let newKey = airconId.lowercased()
        guard !oldKey.isEmpty, !newKey.isEmpty, oldKey != newKey else { return }
        lock.withLock {
            var current = loadOrCreateLocked()
            guard let oldPin = current.tlsFingerprints.removeValue(forKey: oldKey), !oldPin.isEmpty else {
                return
            }
            if current.tlsFingerprints[newKey] == nil {
                current.tlsFingerprints[newKey] = oldPin
            }
            saveLocked(current)
        }
    }

    // MARK: - Internals

    private func decodeValidIdentity(at url: URL) -> AppIdentity? {
        guard POSIXSafeFileIO.lexists(at: url),
              let data = try? POSIXSafeFileIO.readRegularFileData(at: url, enforceMode0600: true),
              let decoded = try? JSONDecoder().decode(AppIdentity.self, from: data),
              !decoded.operatorId.isEmpty,
              !decoded.deviceId.isEmpty else {
            return nil
        }
        return decoded
    }

    private func loadOrCreateLocked() -> AppIdentity {
        if let cachedIdentity {
            return cachedIdentity
        }

        // Refuse symlink ancestor paths before touching disk so poisoned Application Support
        // trees never silently create or overwrite identity files (``).
        do {
            try POSIXSafeFileIO.validateNoSymlinkAncestors(for: fileURL)
        } catch {
            storageIntegrityFailed = true
            _recoveryNotice = L10n.format("identity.notice.save_failed", error.localizedDescription)
            let hex = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(12)
            return AppIdentity(
                operatorId: UUID().uuidString.lowercased(),
                deviceId: "mac-\(hex)",
                pairedAirconIds: [],
                tlsFingerprints: [:]
            )
        }

        if POSIXSafeFileIO.lexists(at: fileURL) {
            if let decoded = decodeValidIdentity(at: fileURL) {
                clearLegacyDefaults()
                cachedIdentity = decoded
                return decoded
            }

            // Primary entry exists (possibly a dangling symlink, hardlink, or corrupt JSON):
            // quarantine via atomic Darwin.rename BEFORE restoring backup or saving fresh (``, ``)
            // so writeAtomicFile0600 will not fail on a pre-existing symlink and burn slots.
            let quarantineURL = POSIXSafeFileIO.quarantineCorruptFile(at: fileURL)

            if let backup = decodeValidIdentity(at: backupFileURL) {
                clearLegacyDefaults()
                _recoveryNotice = L10n.string("identity.notice.recovered_backup")
                saveLocked(backup)
                return backup
            }

            _recoveryNotice = L10n.format("identity.notice.quarantined", quarantineURL?.lastPathComponent ?? fileURL.lastPathComponent)
        } else if let backup = decodeValidIdentity(at: backupFileURL) {
            // Recover from identity.json.bak even when primary identity.json was removed (``)
            // rather than generating a fresh operatorId and overwriting the backup.
            clearLegacyDefaults()
            _recoveryNotice = L10n.string("identity.notice.recovered_backup")
            saveLocked(backup)
            return backup
        }

        // One-shot migration from legacy plaintext UserDefaults if present (validated against ``).
        let legacyOp = legacyDefaults?.string(forKey: Self.legacyOperatorIdKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let legacyDev = legacyDefaults?.string(forKey: Self.legacyDeviceIdKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let legacyPaired = (legacyDefaults?.stringArray(forKey: Self.legacyPairedAirconIdsKey) ?? [])
            .compactMap { try? EndpointSecurityValidator.validateAirconId($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
            .map { $0.lowercased() }

        let resolvedOp: String
        if let legacyOp, AppIdentity.isValidIdentifier(legacyOp, range: 8...36) {
            resolvedOp = legacyOp
        } else {
            resolvedOp = UUID().uuidString.lowercased()
        }
        let resolvedDev: String
        if let legacyDev, AppIdentity.isValidIdentifier(legacyDev, range: 6...36) {
            resolvedDev = legacyDev
        } else {
            let hex = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(12)
            resolvedDev = "mac-\(hex)"
        }

        let created = AppIdentity(
            operatorId: resolvedOp,
            deviceId: resolvedDev,
            pairedAirconIds: Array(Set(legacyPaired)).sorted(),
            tlsFingerprints: [:]
        )
        saveLocked(created)
        clearLegacyDefaults()
        return created
    }

    private func saveLocked(_ identity: AppIdentity) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        do {
            if POSIXSafeFileIO.lexists(at: fileURL),
               (try? POSIXSafeFileIO.validateRegularNonSymlinkFile(at: fileURL, allowMissing: true)) == nil {
                _ = POSIXSafeFileIO.quarantineCorruptFile(at: fileURL)
            }
            if POSIXSafeFileIO.lexists(at: backupFileURL),
               (try? POSIXSafeFileIO.validateRegularNonSymlinkFile(at: backupFileURL, allowMissing: true)) == nil {
                _ = POSIXSafeFileIO.quarantineCorruptFile(at: backupFileURL)
            }
            var data = try encoder.encode(identity)
            data.append(0x0A)
            try POSIXSafeFileIO.writeAtomicFile0600(data, to: fileURL, fileManager: fileManager)
            cachedIdentity = identity
            try? POSIXSafeFileIO.writeAtomicFile0600(data, to: backupFileURL, fileManager: fileManager)
        } catch {
            if cachedIdentity == nil {
                storageIntegrityFailed = true
            }
            _recoveryNotice = L10n.format("identity.notice.save_failed", error.localizedDescription)
            DiagnosticLogger.shared.error(
                category: "app",
                message: "Failed persisting identity.json: \(error.localizedDescription)"
            )
        }
    }

    private func clearLegacyDefaults() {
        guard let legacyDefaults else { return }
        legacyDefaults.removeObject(forKey: Self.legacyOperatorIdKey)
        legacyDefaults.removeObject(forKey: Self.legacyDeviceIdKey)
        legacyDefaults.removeObject(forKey: Self.legacyPairedAirconIdsKey)
    }
}
