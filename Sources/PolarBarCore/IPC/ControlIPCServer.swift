// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// ControlIPCServer.swift — Darwin-Safe 0600 AF_UNIX IPC Server (``)
//
// Exposes the running `PolarBar.app` safety engine to `polarbar` over
// a hardened local UNIX domain socket (`control.sock`):
//   - Ensures socket directory is `0700` owned by `geteuid`, opens pinned
//     `dirFD = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
//   - Safely removes stale `S_IFSOCK` via `fstatat` + `unlinkat`, calls `bind`,
//     and IMMEDIATELY executes `fchmodat(dirFD, sockName, 0o600, AT_SYMLINK_NOFOLLOW)`
//     followed by `lstat` verification (`0600` & `S_IFSOCK`). NEVER calls `chdir`
//     or `umask`, and NEVER uses pre-bind `fchmod` (`EINVAL` on Darwin, ``).
//   - Enforces `SO_NOSIGPIPE`, `getpeereid(clientFD) == geteuid`,
//     `maxConcurrentClients = 8`, `5.0 s` request-read timeout, and immediate
//     server-side `Task` cancellation when a client drops the connection early.
// ============================================================================

import Darwin
import Foundation

/// POSIX `AF_UNIX` server bridging local `polarbar` invocations to `@MainActor AppModel`.
public final class ControlIPCServer: @unchecked Sendable {
    public static let maxConcurrentClients = 8
    public static let requestReadTimeoutSeconds: TimeInterval = 5.0

    public typealias RequestHandler = @Sendable (ControlIPCRequest) async -> ControlIPCResponse

    private let stateDirectoryURL: URL
    private var resolvedSocketPath: String
    private let requestHandler: RequestHandler
    private let acceptQueue = DispatchQueue(label: "io.github.kepz62.polarbar.ipc-accept")
    private let ipcIOQueue = DispatchQueue(label: "io.github.kepz62.polarbar.ipc-io", attributes: .concurrent)
    private let disconnectQueue = DispatchQueue(label: "io.github.kepz62.polarbar.ipc-disconnect", attributes: .concurrent)
    private static let acceptQueueKey = DispatchSpecificKey<Bool>()

    private final class ManagedClientSocket: @unchecked Sendable {
        private let fdLock = NSLock()
        private var fd: Int32

        init(fd: Int32) {
            self.fd = fd
        }

        var rawFD: Int32 {
            fdLock.withLock { fd }
        }

        func shutdownIfOpen() {
            fdLock.withLock {
                if fd >= 0 {
                    _ = Darwin.shutdown(fd, SHUT_RDWR)
                }
            }
        }

        func closeOnce() {
            let toClose = fdLock.withLock { () -> Int32 in
                let current = fd
                fd = -1
                return current
            }
            if toClose >= 0 {
                close(toClose)
            }
        }
    }

    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var dirFD: Int32 = -1
    private var isRunning = false
    private var activeClientCount = 0
    private var nextClientToken: UInt64 = 0
    private var activeClients: [UInt64: (socket: ManagedClientSocket, task: Task<Void, Never>)] = [:]

    public var activeSocketPath: String {
        lock.withLock { resolvedSocketPath }
    }

    public init(stateDirectoryURL: URL, requestHandler: @escaping RequestHandler) {
        self.stateDirectoryURL = stateDirectoryURL
        self.resolvedSocketPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: stateDirectoryURL)
        self.requestHandler = requestHandler
        self.acceptQueue.setSpecific(key: Self.acceptQueueKey, value: true)
    }

    deinit {
        stop()
    }

    /// Binds the `0600` UNIX socket strictly via pinned `dirFD` + post-`bind` `fchmodat` (``, ``).
    public func start() throws {
        stop()

        let primaryPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: stateDirectoryURL)
        do {
            try startBinding(at: primaryPath)
        } catch let err as NSError {
            let code = Int32(err.code)
            let canFallback = (err.domain == NSPOSIXErrorDomain)
                && (code == EPERM || code == EACCES || code == ELOOP || code == EEXIST || code == ENOTDIR)
            if canFallback,
               let fallbackPath = ControlIPCProtocol.fallbackUserTempSocketPath(stateDirectoryURL: stateDirectoryURL),
               fallbackPath != primaryPath {
                try startBinding(at: fallbackPath)
                return
            }
            throw err
        }
    }

    private func startBinding(at socketPath: String) throws {
        let sockURL = URL(fileURLWithPath: socketPath)
        let sockDirURL = sockURL.deletingLastPathComponent()
        let sockName = sockURL.lastPathComponent

        guard socketPath.utf8.count <= 103 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENAMETOOLONG))
        }

        try POSIXSafeFileIO.ensureSecureDirectory0700(at: sockDirURL)

        let openedDirFD = open(sockDirURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard openedDirFD >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        var dirStat = stat()
        guard fstat(openedDirFD, &dirStat) == 0,
              (dirStat.st_mode & S_IFMT) == S_IFDIR,
              dirStat.st_uid == geteuid(),
              (dirStat.st_mode & 0o777) == 0o700 else {
            close(openedDirFD)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EACCES))
        }

        // Remove any stale S_IFSOCK inside pinned dirFD without touching symlinks/regular files.
        var existingStat = stat()
        if fstatat(openedDirFD, sockName, &existingStat, AT_SYMLINK_NOFOLLOW) == 0 {
            guard (existingStat.st_mode & S_IFMT) == S_IFSOCK,
                  existingStat.st_uid == geteuid() else {
                close(openedDirFD)
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(EEXIST))
            }
            if unlinkat(openedDirFD, sockName, 0) != 0 && errno != ENOENT {
                let err = errno
                close(openedDirFD)
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
            }
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            let err = errno
            close(openedDirFD)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        ControlIPCProtocol.configureSocketFD(fd)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            let raw = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self)
            _ = socketPath.withCString { strncpy(raw, $0, 103) }
        }

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            close(fd)
            close(openedDirFD)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        // Apply strict 0600 immediately after bind via dirFD (pre-bind fchmod fails EINVAL on Darwin, ).
        guard fchmodat(openedDirFD, sockName, 0o600, AT_SYMLINK_NOFOLLOW) == 0 else {
            let err = errno
            _ = unlinkat(openedDirFD, sockName, 0)
            close(fd)
            close(openedDirFD)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        var postStat = stat()
        guard lstat(socketPath, &postStat) == 0,
              (postStat.st_mode & S_IFMT) == S_IFSOCK,
              postStat.st_uid == geteuid(),
              (postStat.st_mode & 0o777) == 0o600 else {
            _ = unlinkat(openedDirFD, sockName, 0)
            close(fd)
            close(openedDirFD)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EACCES))
        }

        guard listen(fd, 8) == 0 else {
            let err = errno
            _ = unlinkat(openedDirFD, sockName, 0)
            close(fd)
            close(openedDirFD)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        lock.withLock {
            self.resolvedSocketPath = socketPath
            self.listenFD = fd
            self.dirFD = openedDirFD
            self.isRunning = true
        }

        acceptQueue.async { [weak self] in
            self?.runAcceptLoop(listenFD: fd)
        }
    }

    /// Stops accepting connections, cancels active clients, and safely unlinks `control.sock` via `dirFD` (``).
    public func stop() {
        let (lfd, dfd, clients, sockPath) = lock.withLock { () -> (Int32, Int32, [(socket: ManagedClientSocket, task: Task<Void, Never>)], String) in
            isRunning = false
            let l = listenFD
            let d = dirFD
            let c = Array(activeClients.values)
            let path = resolvedSocketPath
            listenFD = -1
            dirFD = -1
            activeClients.removeAll()
            return (l, d, c, path)
        }
        if lfd >= 0 {
            _ = Darwin.shutdown(lfd, SHUT_RDWR)
            if DispatchQueue.getSpecific(key: Self.acceptQueueKey) == true {
                _ = close(lfd)
            } else {
                acceptQueue.sync {
                    _ = close(lfd)
                }
            }
        }
        for entry in clients {
            entry.task.cancel()
            entry.socket.shutdownIfOpen()
        }
        if dfd >= 0 {
            let sockName = URL(fileURLWithPath: sockPath).lastPathComponent
            var st = stat()
            if fstatat(dfd, sockName, &st, AT_SYMLINK_NOFOLLOW) == 0,
               (st.st_mode & S_IFMT) == S_IFSOCK,
               st.st_uid == geteuid() {
                _ = unlinkat(dfd, sockName, 0)
            }
            close(dfd)
        }
    }

    private func runAcceptLoop(listenFD: Int32) {
        while lock.withLock({ isRunning && self.listenFD == listenFD }) {
            var pfd = pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0)
            let pollRC = poll(&pfd, 1, 200)
            if pollRC < 0 {
                if errno == EINTR { continue }
                break
            }
            if pollRC == 0 {
                continue
            }

            let clientFD = accept(listenFD, nil, nil)
            if clientFD < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                break
            }
            ControlIPCProtocol.configureSocketFD(clientFD)

            var peerUID: uid_t = 0
            var peerGID: gid_t = 0
            guard getpeereid(clientFD, &peerUID, &peerGID) == 0,
                  peerUID == geteuid() else {
                close(clientFD)
                continue
            }

            let refusedBusy: Bool = lock.withLock {
                guard isRunning else {
                    close(clientFD)
                    return false
                }
                guard activeClientCount < Self.maxConcurrentClients else {
                    return true
                }
                activeClientCount += 1
                nextClientToken &+= 1
                let token = nextClientToken
                let managedSocket = ManagedClientSocket(fd: clientFD)
                let task = Task.detached { [weak self] in
                    guard let self else {
                        managedSocket.closeOnce()
                        return
                    }
                    defer {
                        managedSocket.closeOnce()
                        self.lock.withLock {
                            self.activeClients.removeValue(forKey: token)
                            self.activeClientCount = max(0, self.activeClientCount - 1)
                        }
                    }
                    await self.serveClient(socket: managedSocket)
                }
                activeClients[token] = (socket: managedSocket, task: task)
                return false
            }
            if refusedBusy {
                var zeroLen: [UInt8] = [0, 0, 0, 0]
                _ = Darwin.write(clientFD, &zeroLen, 4)
                close(clientFD)
            }
        }
    }

    private func performSocketIO<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            ipcIOQueue.async {
                do {
                    continuation.resume(returning: try work())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private final class ClientMonitorState: @unchecked Sendable {
        let lock = NSLock()
        var aborted = false
        var cancelled = false
        var cancelContinuation: CheckedContinuation<Void, Never>?

        func markAborted() {
            lock.withLock { aborted = true }
        }

        func isAborted() -> Bool {
            lock.withLock { aborted }
        }

        func markCancelled() {
            let cont = lock.withLock { () -> CheckedContinuation<Void, Never>? in
                cancelled = true
                let c = cancelContinuation
                cancelContinuation = nil
                return c
            }
            cont?.resume()
        }

        func waitForCancel() async {
            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                let resumeNow = lock.withLock { () -> Bool in
                    if cancelled { return true }
                    cancelContinuation = cont
                    return false
                }
                if resumeNow {
                    cont.resume()
                }
            }
        }
    }

    private func serveClient(socket: ManagedClientSocket) async {
        let fd = socket.rawFD
        guard fd >= 0 else { return }
        let request: ControlIPCRequest
        do {
            let reqData = try await performSocketIO {
                try ControlIPCProtocol.readFrame(from: fd, timeoutSeconds: Self.requestReadTimeoutSeconds)
            }
            request = try JSONDecoder().decode(ControlIPCRequest.self, from: reqData)
        } catch {
            socket.closeOnce()
            return
        }

        let workTask = Task {
            await requestHandler(request)
        }

        // Transfer FD close ownership behind DispatchSourceRead.setCancelHandler (``) and
        // treat any post-request readable byte (`n > 0`) or EOF (`n == 0`) as immediate abort (``).
        let monitorState = ClientMonitorState()
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: disconnectQueue)
        source.setEventHandler {
            var peekByte: UInt8 = 0
            let n = recv(fd, &peekByte, 1, MSG_PEEK | MSG_DONTWAIT)
            let err = errno
            if n == 0 || n > 0 || (n < 0 && err != EAGAIN && err != EWOULDBLOCK && err != EINTR) {
                monitorState.markAborted()
                workTask.cancel()
                source.cancel()
            }
        }
        source.setCancelHandler {
            monitorState.markCancelled()
        }
        source.resume()

        let response = await withTaskCancellationHandler {
            await workTask.value
        } onCancel: {
            monitorState.markAborted()
            workTask.cancel()
        }
        source.cancel()
        await monitorState.waitForCancel()

        defer { socket.closeOnce() }

        guard !monitorState.isAborted(),
              !Task.isCancelled,
              let respData = try? JSONEncoder().encode(response) else {
            return
        }
        try? await performSocketIO {
            try ControlIPCProtocol.writeFrame(respData, to: fd, timeoutSeconds: 5.0)
        }
    }
}
