// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ControlIPCClient.swift — Verified Same-UID UNIX Domain Socket Client (``)
//
// Connects to `ControlIPCServer` (`control.sock`):
//   - Verifies `lstat(sockPath)` (`S_IFSOCK`, `st_uid == geteuid`, `0600`)
//     prior to `connect`.
//   - Enforces `SO_NOSIGPIPE` & `FD_CLOEXEC`.
//   - Verifies server peer identity via `getpeereid(fd) == geteuid` (``).
//   - Bounds request/response round-trip at `timeoutSeconds` (`75.0 s` default).
// ============================================================================

import Darwin
import Foundation

/// POSIX `AF_UNIX` client communicating with the running `PolarBar.app` instance.
public enum ControlIPCClient {
    public static let defaultResponseTimeoutSeconds: TimeInterval = 75.0
    public static let preRequestDisconnectUserInfoKey = "PolarBarIPCPreRequestDisconnect"

    private static func taggingPreRequestDisconnect(_ error: Error) -> NSError {
        let ns = error as NSError
        var info = ns.userInfo
        info[preRequestDisconnectUserInfoKey] = true
        return NSError(domain: ns.domain, code: ns.code, userInfo: info)
    }

    /// Sends one IPC request and awaits a response; throws POSIX errors (`ENOENT` / `ECONNREFUSED` when unavailable).
    public static func send(
        request: ControlIPCRequest,
        stateDirectoryURL: URL,
        timeoutSeconds: TimeInterval = defaultResponseTimeoutSeconds
    ) throws -> ControlIPCResponse {
        let sockPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: stateDirectoryURL)
        guard sockPath.utf8.count <= 103 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENAMETOOLONG))
        }

        let sockURL = URL(fileURLWithPath: sockPath, isDirectory: false)
        // Verify no user-controlled symlink ancestors AND immediate parent is 0700 non-symlink owned by geteuid (``).
        try POSIXSafeFileIO.validateNoSymlinkAncestors(for: sockURL)

        let sockDirURL = sockURL.deletingLastPathComponent()
        var dirStat = stat()
        guard lstat(sockDirURL.path, &dirStat) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        guard (dirStat.st_mode & S_IFMT) == S_IFDIR,
              dirStat.st_uid == geteuid(),
              (dirStat.st_mode & 0o777) == 0o700 else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EACCES),
                userInfo: [NSLocalizedDescriptionKey: "Refusing unsafe control.sock parent directory permissions or ownership."]
            )
        }

        // Verify socket file type, ownership, and strict non-group/world permissions before connecting (``, ``).
        var lst = stat()
        guard lstat(sockPath, &lst) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        guard (lst.st_mode & S_IFMT) == S_IFSOCK,
              lst.st_uid == geteuid(),
              (lst.st_mode & 0o077) == 0 else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EACCES),
                userInfo: [NSLocalizedDescriptionKey: "Refusing unsafe control.sock permissions or ownership."]
            )
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        defer { close(fd) }
        ControlIPCProtocol.configureSocketFD(fd)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            let raw = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self)
            _ = sockPath.withCString { strncpy(raw, $0, 103) }
        }

        let connectRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectRC == 0 else {
            throw taggingPreRequestDisconnect(NSError(domain: NSPOSIXErrorDomain, code: Int(errno)))
        }

        // Bidirectional peer UID check (``): verify server process matches our EUID.
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard getpeereid(fd, &peerUID, &peerGID) == 0,
              peerUID == geteuid() else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EACCES),
                userInfo: [NSLocalizedDescriptionKey: "IPC peer UID mismatch."]
            )
        }

        let payload = try JSONEncoder().encode(request)
        do {
            try ControlIPCProtocol.writeFrame(payload, to: fd, timeoutSeconds: min(5.0, timeoutSeconds))
        } catch {
            throw taggingPreRequestDisconnect(error)
        }
        let responseData = try ControlIPCProtocol.readFrame(from: fd, timeoutSeconds: timeoutSeconds)
        if responseData.isEmpty {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(ECONNRESET),
                userInfo: [
                    NSLocalizedDescriptionKey: "IPC server busy before processing request.",
                    preRequestDisconnectUserInfoKey: true
                ]
            )
        }
        return try JSONDecoder().decode(ControlIPCResponse.self, from: responseData)
    }
}
