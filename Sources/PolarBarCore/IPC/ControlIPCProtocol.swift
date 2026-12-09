// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ControlIPCProtocol.swift — Framed Local Control IPC Wire Protocol (``)
//
// Defines shared Codable IPC request/response models, POSIX `[4B BE len][JSON]`
// framing with `poll` timeouts and `SO_NOSIGPIPE`, and `sun_path`-safe socket
// path resolution (`/tmp/polarbar-<uid>-<hash8>/control.sock` when > 103 B)
// without ever mutating process-wide `chdir` or `umask`.
// ============================================================================

import CryptoKit
import Darwin
import Foundation

/// Supported conservative IPC subcommands. Zero admin/discovery/pairing surface (``).
public enum ControlIPCCommand: String, Codable, Equatable, Sendable {
    case status
    case on
    case off
    case allOff = "all-off"
    case heat
    case cool
    case temp
}

/// Request sent by `ControlIPCClient` (`polarbar`) to `ControlIPCServer` (`PolarBar.app`).
public struct ControlIPCRequest: Codable, Equatable, Sendable {
    public let command: ControlIPCCommand
    public let unitQuery: String?
    public let rawUnitQuery: String?
    public let tempCelsius: Double?
    public let jsonOutput: Bool

    public init(
        command: ControlIPCCommand,
        unitQuery: String? = nil,
        rawUnitQuery: String? = nil,
        tempCelsius: Double? = nil,
        jsonOutput: Bool = false
    ) {
        self.command = command
        self.unitQuery = unitQuery
        self.rawUnitQuery = rawUnitQuery
        self.tempCelsius = tempCelsius
        self.jsonOutput = jsonOutput
    }
}

/// Structured response returned by `ControlIPCServer` / `StandaloneCLIRunner`.
public struct ControlIPCResponse: Codable, Equatable, Sendable {
    public let exitCode: Int32
    public let unitStatuses: [ConservativeUnitStatus]?
    public let outdoorSensors: [OutdoorGroupSensorStatus]?
    public let updatedUnit: ConservativeUnitStatus?
    public let allOffResults: [ConservativeAllOffUnitResult]?
    public let errorMessage: String?

    public init(
        exitCode: Int32,
        unitStatuses: [ConservativeUnitStatus]? = nil,
        outdoorSensors: [OutdoorGroupSensorStatus]? = nil,
        updatedUnit: ConservativeUnitStatus? = nil,
        allOffResults: [ConservativeAllOffUnitResult]? = nil,
        errorMessage: String? = nil
    ) {
        self.exitCode = exitCode
        self.unitStatuses = unitStatuses
        self.outdoorSensors = outdoorSensors
        self.updatedUnit = updatedUnit
        self.allOffResults = allOffResults
        self.errorMessage = errorMessage
    }
}

/// Shared UNIX socket path resolution & POSIX framed I/O helpers (``).
public enum ControlIPCProtocol {
    public static let maxFrameBytes = 65_536
    public static let socketFilename = "control.sock"

    /// Resolves `control.sock` path strictly within Darwin's `sun_path` `103`-byte limit (``, ``, ``).
    ///
    /// Preserves `"/tmp/polarbar-<uid>-<hash12>/control.sock"` as primary (`Suites 23 & 26`) and deterministically
    /// fails over to `confstr(_CS_DARWIN_USER_TEMP_DIR)` whenever `/private/tmp/polarbar-<uid>-<hash12>` is
    /// squatted/unsafe or a live `0700` `geteuid` `S_IFSOCK` already exists in the per-user temp fallback.
    public static func resolveSocketPath(stateDirectoryURL: URL) -> String {
        let canonicalDir = POSIXSafeFileIO.canonicalizingSystemRootFirmlinks(stateDirectoryURL.path)
        let primary = URL(fileURLWithPath: canonicalDir, isDirectory: true)
            .appendingPathComponent(socketFilename, isDirectory: false)
            .path
        if primary.utf8.count <= 103 {
            return primary
        }
        let digest = SHA256.hash(data: Data(canonicalDir.utf8))
        let hash12 = digest.prefix(6).map { String(format: "%02x", $0) }.joined()
        let uid = geteuid()
        let primaryTmp = "/tmp/polarbar-\(uid)-\(hash12)/\(socketFilename)"
        let privateTmpDir = "/private/tmp/polarbar-\(uid)-\(hash12)"

        let fallbackPath = fallbackUserTempSocketPath(hash12: hash12, uid: uid)

        // If a live 0700 user-owned fallback socket is already bound, prefer it consistently across server/client (``).
        if let fallbackPath, isLiveUserOwnedFallbackSocket(at: fallbackPath, uid: uid) {
            return fallbackPath
        }

        var st = stat()
        if lstat(privateTmpDir, &st) == 0 {
            let isSafeOwnedDir = (st.st_mode & S_IFMT) == S_IFDIR
                && st.st_uid == uid
                && (st.st_mode & 0o077) == 0
            if !isSafeOwnedDir, let fallbackPath {
                return fallbackPath
            }
        }
        return primaryTmp
    }

    internal static func fallbackUserTempSocketPath(stateDirectoryURL: URL) -> String? {
        let canonicalDir = POSIXSafeFileIO.canonicalizingSystemRootFirmlinks(stateDirectoryURL.path)
        let digest = SHA256.hash(data: Data(canonicalDir.utf8))
        let hash12 = digest.prefix(6).map { String(format: "%02x", $0) }.joined()
        return fallbackUserTempSocketPath(hash12: hash12, uid: geteuid())
    }

    private static func fallbackUserTempSocketPath(hash12: String, uid: uid_t) -> String? {
        let needed = confstr(_CS_DARWIN_USER_TEMP_DIR, nil, 0)
        guard needed > 0 else { return nil }
        var buf = [CChar](repeating: 0, count: needed)
        guard confstr(_CS_DARWIN_USER_TEMP_DIR, &buf, buf.count) > 0 else { return nil }
        let rawTempDir = String(cString: buf)
        let canonicalUserTmp = POSIXSafeFileIO.canonicalizingSystemRootFirmlinks(rawTempDir)
        let candidate = "\(canonicalUserTmp)/polarbar-\(uid)-\(hash12)/\(socketFilename)"
        return candidate.utf8.count <= 103 ? candidate : nil
    }

    private static func isLiveUserOwnedFallbackSocket(at sockPath: String, uid: uid_t) -> Bool {
        let dirPath = URL(fileURLWithPath: sockPath).deletingLastPathComponent().path
        var dirStat = stat()
        guard lstat(dirPath, &dirStat) == 0,
              (dirStat.st_mode & S_IFMT) == S_IFDIR,
              dirStat.st_uid == uid,
              (dirStat.st_mode & 0o777) == 0o700 else {
            return false
        }
        var sockStat = stat()
        guard lstat(sockPath, &sockStat) == 0,
              (sockStat.st_mode & S_IFMT) == S_IFSOCK,
              sockStat.st_uid == uid,
              (sockStat.st_mode & 0o077) == 0 else {
            return false
        }
        return true
    }

    public static func configureSocketFD(_ fd: Int32) {
        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        let existingFlags = fcntl(fd, F_GETFD, 0)
        if existingFlags >= 0 {
            _ = fcntl(fd, F_SETFD, existingFlags | FD_CLOEXEC)
        }
        let statusFlags = fcntl(fd, F_GETFL, 0)
        if statusFlags >= 0 {
            _ = fcntl(fd, F_SETFL, statusFlags | O_NONBLOCK)
        }
    }

    /// Writes `[4B big-endian length][payload]` cleanly, respecting `O_NONBLOCK`, `SO_NOSIGPIPE`, and `deadline`.
    public static func writeFrame(_ payload: Data, to fd: Int32, timeoutSeconds: TimeInterval = 5.0) throws {
        guard payload.count <= maxFrameBytes else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EMSGSIZE))
        }
        var lenBE = UInt32(payload.count).bigEndian
        var framed = Data(bytes: &lenBE, count: 4)
        framed.append(payload)

        let deadline = ContinuousClock.now + .milliseconds(Int(max(100, timeoutSeconds * 1000)))
        var offset = 0
        try framed.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            while offset < framed.count {
                let now = ContinuousClock.now
                guard now < deadline else {
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(ETIMEDOUT))
                }
                let remaining = deadline - now
                let remMs = Int(remaining.components.seconds * 1000 + remaining.components.attoseconds / 1_000_000_000_000_000)
                let ms = Int32(max(1, min(60_000, remMs)))
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                let pollRC = poll(&pfd, 1, ms)
                if pollRC == 0 {
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(ETIMEDOUT))
                } else if pollRC < 0 {
                    if errno == EINTR { continue }
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                }
                let wrote = Darwin.write(fd, base.advanced(by: offset), framed.count - offset)
                if wrote < 0 {
                    let err = errno
                    if err == EINTR || err == EAGAIN || err == EWOULDBLOCK { continue }
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
                }
                if wrote == 0 {
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(EPIPE))
                }
                offset += wrote
            }
        }
    }

    /// Reads one `[4B big-endian length][payload]` frame bounded by `timeoutSeconds` & `maxFrameBytes`.
    public static func readFrame(from fd: Int32, timeoutSeconds: TimeInterval) throws -> Data {
        let deadline = ContinuousClock.now + .milliseconds(Int(max(50, timeoutSeconds * 1000)))
        let header = try readExact(4, from: fd, deadline: deadline)
        let rawLen = header.withUnsafeBytes { ptr -> UInt32 in
            var v: UInt32 = 0
            memcpy(&v, ptr.baseAddress!, 4)
            return UInt32(bigEndian: v)
        }
        guard rawLen <= maxFrameBytes else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EMSGSIZE))
        }
        return try readExact(Int(rawLen), from: fd, deadline: deadline)
    }

    private static func readExact(_ count: Int, from fd: Int32, deadline: ContinuousClock.Instant) throws -> Data {
        if count == 0 { return Data() }
        var buf = Data(count: count)
        var offset = 0
        try buf.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            while offset < count {
                let now = ContinuousClock.now
                guard now < deadline else {
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(ETIMEDOUT))
                }
                let rem = deadline - now
                let remMs = Int(rem.components.seconds * 1000 + rem.components.attoseconds / 1_000_000_000_000_000)
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let rc = poll(&pfd, 1, Int32(max(1, min(60_000, remMs))))
                if rc == 0 {
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(ETIMEDOUT))
                } else if rc < 0 {
                    if errno == EINTR { continue }
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                }
                let n = Darwin.read(fd, base.advanced(by: offset), count - offset)
                if n < 0 {
                    let err = errno
                    if err == EINTR || err == EAGAIN || err == EWOULDBLOCK { continue }
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
                }
                if n == 0 {
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNRESET))
                }
                offset += n
            }
        }
        return buf
    }
}
