// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// AppInstanceLock.swift — Permanent 0600 Cross-Process Flock (``)
//
// Coordinates exclusive write access to WF-RAC `:51443` and `control.sock`
// between `PolarBar.app` and standalone `polarbar` invocations:
//   - Always kept on disk (`NEVER unlink` `app.lock`, ``) so concurrent
//     processes always lock the identical kernel inode (`fstat`/`lstat` match).
//   - Opened with `O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC` and `0o600` mode
//     inside a verified `0700` directory (`POSIXSafeFileIO`).
// ============================================================================

import Darwin
import Foundation

/// Held exclusive POSIX `flock(LOCK_EX | LOCK_NB)` lease on `<stateDirectory>/app.lock`.
public final class AppInstanceLock: @unchecked Sendable {
    public let lockFileURL: URL
    private let lock = NSLock()
    private var fd: Int32

    private init(lockFileURL: URL, fd: Int32) {
        self.lockFileURL = lockFileURL
        self.fd = fd
    }

    deinit {
        release()
    }

    /// Attempts a single non-blocking `flock(LOCK_EX | LOCK_NB)` acquisition on `<stateDir>/app.lock`.
    /// Returns `nil` when currently held by another process (`EWOULDBLOCK` / `EAGAIN`).
    /// Verifies `fstat(fd) == lstat(path)` strictly AFTER `flock` succeeds (``).
    public static func acquireBlockingOrTry(
        stateDirectoryURL: URL,
        blocking: Bool = false,
        onBeforePostFlockVerify: (@Sendable () -> Void)? = nil
    ) throws -> AppInstanceLock? {
        try POSIXSafeFileIO.ensureSecureDirectory0700(at: stateDirectoryURL)
        let lockURL = stateDirectoryURL.appendingPathComponent("app.lock", isDirectory: false)
        let flockFlags = blocking ? LOCK_EX : (LOCK_EX | LOCK_NB)

        for attempt in 0..<4 {
            let openedFD = open(lockURL.path, O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
            guard openedFD >= 0 else {
                let err = errno
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(err),
                    userInfo: [NSLocalizedDescriptionKey: "Failed opening app.lock: \(String(cString: strerror(err)))"]
                )
            }

            var flockResult: Int32 = -1
            var flockErr: Int32 = 0
            while true {
                flockResult = flock(openedFD, flockFlags)
                if flockResult == 0 {
                    break
                }
                flockErr = errno
                if flockErr == EINTR {
                    continue
                }
                break
            }

            guard flockResult == 0 else {
                close(openedFD)
                if !blocking && (flockErr == EWOULDBLOCK || flockErr == EAGAIN) {
                    return nil
                }
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(flockErr),
                    userInfo: [NSLocalizedDescriptionKey: "flock(app.lock) failed: \(String(cString: strerror(flockErr)))"]
                )
            }

            if attempt == 0 {
                onBeforePostFlockVerify?()
            }

            // Post-flock inode verification (``): ensure locked fd matches current directory entry.
            var fst = stat()
            guard fstat(openedFD, &fst) == 0,
                  (fst.st_mode & S_IFMT) == S_IFREG,
                  fst.st_uid == geteuid() else {
                _ = flock(openedFD, LOCK_UN)
                close(openedFD)
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(EACCES),
                    userInfo: [NSLocalizedDescriptionKey: "Unsafe app.lock file type or owner."]
                )
            }
            guard fst.st_nlink <= 1 else {
                _ = flock(openedFD, LOCK_UN)
                close(openedFD)
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(EMLINK),
                    userInfo: [NSLocalizedDescriptionKey: "Refusing hardlinked app.lock."]
                )
            }

            var lst = stat()
            if lstat(lockURL.path, &lst) != 0 ||
                (lst.st_mode & S_IFMT) != S_IFREG ||
                fst.st_nlink != 1 ||
                fst.st_dev != lst.st_dev ||
                fst.st_ino != lst.st_ino {
                // Another process unlinked/replaced app.lock while waiting; close orphan fd and retry.
                _ = flock(openedFD, LOCK_UN)
                close(openedFD)
                continue
            }

            // Apply fchmod(0600) strictly AFTER post-flock fstat/lstat inode verification passes (``).
            if (fst.st_mode & 0o777) != 0o600 {
                _ = fchmod(openedFD, 0o600)
            }

            return AppInstanceLock(lockFileURL: lockURL, fd: openedFD)
        }

        throw NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(EINVAL),
            userInfo: [NSLocalizedDescriptionKey: "app.lock inode replacement race persisted across retries."]
        )
    }

    /// Releases the kernel `flock` by closing `fd` ONLY (NEVER unlinks `app.lock`, ``).
    public func release() {
        let fdToClose = lock.withLock { () -> Int32 in
            let current = fd
            fd = -1
            return current
        }
        if fdToClose >= 0 {
            _ = flock(fdToClose, LOCK_UN)
            close(fdToClose)
        }
    }
}
