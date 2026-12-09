// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// AdversarialProtocolAndSafetyTests.swift — Suite 26 (`v0.9.0`)
//
// Strict RED -> GREEN -> REFACTOR adversarial regression tests covering:
//   - Part A (``..``): Host, Storage, Redaction & Local IPC Hardening
//   - Part B (``..``): HomeKit HAP-IP & Network Transport Hardening
//   - Part C (`§9.0.2`, ``..``): Full Hardware/Firmware Emulator &
//     Physical HVAC Multi-Split Safety
// ============================================================================

import CryptoKit
import Darwin
import Foundation
@testable import PolarBarCore
import PolarBarUI
import Network
import Testing

@Suite("Adversarial Host, Network & Hardware Safety Tests")
struct AdversarialProtocolAndSafetyTests {

    private func makeTempDir(prefix: String = "PB-Suite26") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return dir
    }

    private final class AtomicBoolBox: @unchecked Sendable {
        private let lock = NSLock()
        private var value = false
        func set(_ newValue: Bool) { lock.withLock { value = newValue } }
        func get() -> Bool { lock.withLock { value } }
    }

    private func connectUnixSocket(path: String) throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        ControlIPCProtocol.configureSocketFD(fd)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            let raw = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self)
            _ = path.withCString { strncpy(raw, $0, 103) }
        }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        return fd
    }

    // MARK: - Part A: Host, Storage, Redaction & Local IPC Hardening (``..``)

    @Test("ControlIPCServer disconnects trailing-byte clients without spinning and handles 32+ rapid requests cleanly")
    func ipcServerTrailingByteDisconnectAndFDLifecycle() async throws {
        let dir = try makeTempDir(prefix: "PB-H6-1")
        defer { try? FileManager.default.removeItem(at: dir) }

        let cancelled = AtomicBoolBox()
        let server = ControlIPCServer(stateDirectoryURL: dir) { request in
            if request.command == .temp, request.tempCelsius == 29.5 {
                do {
                    try await Task.sleep(for: .seconds(5))
                } catch {
                    cancelled.set(true)
                }
            }
            return ControlIPCResponse(exitCode: 0)
        }
        try server.start()
        defer { server.stop() }

        let sockPath = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: dir)
        let fd = try connectUnixSocket(path: sockPath)
        defer { Darwin.close(fd) }

        // Send valid JSON frame + 1 trailing garbage byte while keeping socket open.
        let reqData = try JSONEncoder().encode(
            ControlIPCRequest(command: .temp, unitQuery: "u1", tempCelsius: 29.5, jsonOutput: false)
        )
        var lenBE = UInt32(reqData.count).bigEndian
        var payload = Data(bytes: &lenBE, count: 4)
        payload.append(reqData)
        payload.append(0x58) // unexpected trailing byte ('X')
        _ = payload.withUnsafeBytes { raw in
            Darwin.write(fd, raw.baseAddress!, payload.count)
        }

        // Server must cancel workTask and close the socket promptly without spinning.
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let pollRC = Darwin.poll(&pfd, 1, 1500)
        #expect(pollRC > 0)
        var byte: UInt8 = 0
        let readRC = Darwin.read(fd, &byte, 1)
        #expect(readRC == 0)

        try await Task.sleep(for: .milliseconds(100))
        #expect(cancelled.get() == true)

        // Rapid 32+ sequential + concurrent (within maxConcurrentClients = 8) requests must all succeed with zero FD races.
        for _ in 0..<32 {
            let resp = try ControlIPCClient.send(
                request: ControlIPCRequest(command: .status, jsonOutput: true),
                stateDirectoryURL: dir,
                timeoutSeconds: 3.0
            )
            #expect(resp.exitCode == 0)
        }
        try await withThrowingTaskGroup(of: Int32.self) { group in
            for _ in 0..<4 {
                group.addTask {
                    try ControlIPCClient.send(
                        request: ControlIPCRequest(command: .status, jsonOutput: true),
                        stateDirectoryURL: dir,
                        timeoutSeconds: 3.0
                    ).exitCode
                }
            }
            for try await code in group {
                #expect(code == 0)
            }
        }
    }

    @Test("Root-firmlink socket canonicalization, client parent/symlink checks, post-flock inode check, and broken-pipe CLI safety")
    func firmlinkCanonicalizationClientValidationPostFlockAndBrokenPipe() async throws {
        // 1. Root-firmlink canonicalization parity on > 103 B paths
        let longSub = String(repeating: "Segment-", count: 14) + "State"
        let varURL = URL(fileURLWithPath: "/var/folders/test/\(longSub)", isDirectory: true)
        let privVarURL = URL(fileURLWithPath: "/private/var/folders/test/\(longSub)", isDirectory: true)
        let sockFromVar = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: varURL)
        let sockFromPrivVar = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: privVarURL)
        #expect(sockFromVar == sockFromPrivVar)
        #expect(sockFromVar.hasPrefix("/tmp/polarbar-\(geteuid())-"))
        #expect(sockFromVar.hasSuffix("/control.sock"))
        // Verify 12-hex digest segment length: "/tmp/polarbar-<uid>-<12hex>/control.sock"
        let sockDirName = URL(fileURLWithPath: sockFromVar).deletingLastPathComponent().lastPathComponent
        let prefix = "polarbar-\(geteuid())-"
        #expect(sockDirName.hasPrefix(prefix))
        let digestHex = String(sockDirName.dropFirst(prefix.count))
        #expect(digestHex.count == 12)
        #expect(digestHex.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) })

        let tmpURL = URL(fileURLWithPath: "/tmp/\(longSub)", isDirectory: true)
        let privTmpURL = URL(fileURLWithPath: "/private/tmp/\(longSub)", isDirectory: true)
        #expect(ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: tmpURL) == ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: privTmpURL))

        // Canonicalization helper maps root firmlinks and relative paths without following deeper user symlinks.
        let baseDir = try makeTempDir(prefix: "PB-H6-2-Canon")
        defer { try? FileManager.default.removeItem(at: baseDir) }
        let realSub = baseDir.appendingPathComponent("real", isDirectory: true)
        try FileManager.default.createDirectory(at: realSub, withIntermediateDirectories: true)
        let userSymlink = baseDir.appendingPathComponent("link", isDirectory: false)
        try FileManager.default.createSymbolicLink(at: userSymlink, withDestinationURL: realSub)
        let canonical = POSIXSafeFileIO.canonicalizingSystemRootFirmlinks(userSymlink.path)
        #expect(canonical.hasSuffix("/link"))
        #expect(POSIXSafeFileIO.canonicalizingSystemRootFirmlinks("rel/config.json", relativeTo: "/var/tmp/base") == "/private/var/tmp/base/rel/config.json")

        // 2. ControlIPCClient rejects symlinked ancestor and 0755 socket directory
        let ipcDir = try makeTempDir(prefix: "PB-H6-2-IPC")
        defer { try? FileManager.default.removeItem(at: ipcDir) }
        let server = ControlIPCServer(stateDirectoryURL: ipcDir) { _ in ControlIPCResponse(exitCode: 0) }
        try server.start()
        defer { server.stop() }

        let parent = ipcDir.deletingLastPathComponent()
        let symlinkedParent = parent.appendingPathComponent("sym-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createSymbolicLink(at: symlinkedParent, withDestinationURL: ipcDir)
        defer { try? FileManager.default.removeItem(at: symlinkedParent) }
        #expect(throws: NSError.self) {
            _ = try ControlIPCClient.send(
                request: ControlIPCRequest(command: .status),
                stateDirectoryURL: symlinkedParent,
                timeoutSeconds: 1.0
            )
        }

        let resolvedSock = ControlIPCProtocol.resolveSocketPath(stateDirectoryURL: ipcDir)
        let actualSockDir = URL(fileURLWithPath: resolvedSock).deletingLastPathComponent()
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: actualSockDir.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: actualSockDir.path) }
        #expect(throws: NSError.self) {
            _ = try ControlIPCClient.send(
                request: ControlIPCRequest(command: .status),
                stateDirectoryURL: ipcDir,
                timeoutSeconds: 1.0
            )
        }

        // 3. AppInstanceLock detects inode unlink/replacement after flock and re-acquires current inode
        let lockDir = try makeTempDir(prefix: "PB-H6-2-Lock")
        defer { try? FileManager.default.removeItem(at: lockDir) }
        let lockPath = lockDir.appendingPathComponent("app.lock").path
        let swapped = AtomicBoolBox()
        let lock = try AppInstanceLock.acquireBlockingOrTry(stateDirectoryURL: lockDir) {
            swapped.set(true)
            Darwin.unlink(lockPath)
            let newFD = Darwin.open(lockPath, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
            if newFD >= 0 { Darwin.close(newFD) }
        }
        #expect(swapped.get() == true)
        #expect(lock != nil)
        defer { lock?.release() }

        var diskStat = stat()
        #expect(Darwin.lstat(lockPath, &diskStat) == 0)
        // Verify the replacement file is actually locked by our process (a second non-blocking acquire must return nil).
        let secondTry = try AppInstanceLock.acquireBlockingOrTry(stateDirectoryURL: lockDir)
        #expect(secondTry == nil)

        // 4. Broken-pipe write safety in CLIEntryPoint
        var fds: [Int32] = [0, 0]
        #expect(Darwin.pipe(&fds) == 0)
        Darwin.close(fds[0]) // close read end -> writing triggers EPIPE
        let writeHandle = FileHandle(fileDescriptor: fds[1], closeOnDealloc: true)
        CLIEntryPoint.writeAllSafely(Data("hello\n".utf8), to: writeHandle)
    }

    @Test("HAPPairingStore & SharedHVACRuntimeStore quarantine symlink/hardlink primary and recover .bak; isValidBridgeState rejects tampered fields")
    func pairingAndRuntimeQuarantineAndValidation() throws {
        let dir = try makeTempDir(prefix: "PB-H6-3")
        defer { try? FileManager.default.removeItem(at: dir) }

        // Seed valid HAPPairingStore (creates both homekit-state.json and homekit-state.json.bak)
        let pairingStore = HAPPairingStore(stateDirectoryURL: dir)
        let original = try pairingStore.loadOrCreate()
        let decoyURL = dir.appendingPathComponent("decoy.json")
        try Data("{}".utf8).write(to: decoyURL)

        let attacks: [(String, () throws -> Void)] = [
            ("symlink", {
                try FileManager.default.removeItem(at: pairingStore.fileURL)
                try FileManager.default.createSymbolicLink(at: pairingStore.fileURL, withDestinationURL: decoyURL)
            }),
            ("dangling-symlink", {
                try FileManager.default.removeItem(at: pairingStore.fileURL)
                try FileManager.default.createSymbolicLink(atPath: pairingStore.fileURL.path, withDestinationPath: dir.appendingPathComponent("missing.json").path)
            }),
            ("hardlink", {
                try FileManager.default.removeItem(at: pairingStore.fileURL)
                #expect(Darwin.link(decoyURL.path, pairingStore.fileURL.path) == 0)
            })
        ]

        for (label, mutatePrimary) in attacks {
            try mutatePrimary()
            let freshStore = HAPPairingStore(stateDirectoryURL: dir)
            let recovered = try freshStore.loadOrCreate()
            #expect(recovered.bridgeDeviceID == original.bridgeDeviceID, "Failed .bak recovery on \(label)")
            #expect(recovered.setupCode == original.setupCode, "Failed setupCode .bak recovery on \(label)")
        }

        // Repeat for SharedHVACRuntimeStore
        let rtDir = try makeTempDir(prefix: "PB-H6-3-RT")
        defer { try? FileManager.default.removeItem(at: rtDir) }
        let rtStore = SharedHVACRuntimeStore(stateDirectoryURL: rtDir)
        let seededRT = SharedHVACRuntimeState(
            ownLockUntilByKey: ["cc0000000001": Int(Date().timeIntervalSince1970) + 50],
            lastCycleReleaseByGroup: ["main": CycleReleaseRecord(cycleGroup: .cooling, releasedAt: Date())]
        )
        try rtStore.save(seededRT)
        let rtDecoy = rtDir.appendingPathComponent("rt-decoy.json")
        try Data("{}".utf8).write(to: rtDecoy)

        for (label, setupBadPrimary) in [
            ("symlink", {
                try FileManager.default.removeItem(at: rtStore.fileURL)
                try FileManager.default.createSymbolicLink(at: rtStore.fileURL, withDestinationURL: rtDecoy)
            }),
            ("dangling", {
                try FileManager.default.removeItem(at: rtStore.fileURL)
                try FileManager.default.createSymbolicLink(atPath: rtStore.fileURL.path, withDestinationPath: rtDir.appendingPathComponent("nope.json").path)
            }),
            ("hardlink", {
                try FileManager.default.removeItem(at: rtStore.fileURL)
                #expect(Darwin.link(rtDecoy.path, rtStore.fileURL.path) == 0)
            })
        ] {
            try setupBadPrimary()
            let loaded = try rtStore.load()
            #expect(loaded.lastCycleReleaseByGroup["main"]?.cycleGroup == .cooling, "Runtime .bak failed on \(label)")
        }

        // Tampered HAPBridgeState invariants
        var badNegativeAttempts = original
        badNegativeAttempts.failedPairSetupAttempts = -1
        #expect(!HAPPairingStore.isValidBridgeState(badNegativeAttempts))

        var badAID1 = original
        badAID1.assignedAccessoryIDs = ["unit:a": 1]
        badAID1.nextAccessoryID = 5
        #expect(!HAPPairingStore.isValidBridgeState(badAID1))

        var badDupAID = original
        badDupAID.assignedAccessoryIDs = ["unit:a": 2, "unit:b": 2]
        badDupAID.nextAccessoryID = 5
        #expect(!HAPPairingStore.isValidBridgeState(badDupAID))

        var badSerial = original
        badSerial.bridgeSerial = "ABC\nDEF"
        #expect(!HAPPairingStore.isValidBridgeState(badSerial))

        var badEmptySerial = original
        badEmptySerial.bridgeSerial = ""
        #expect(!HAPPairingStore.isValidBridgeState(badEmptySerial))

        var badMaxAID = original
        badMaxAID.nextAccessoryID = UInt64.max
        #expect(!HAPPairingStore.isValidBridgeState(badMaxAID))

        var badDupPairing = original
        let pk = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        let dupID = Data("CTRL-DUP".utf8)
        badDupPairing.pairings = [
            HAPControllerPairing(identifier: dupID, publicKey: pk, isAdmin: true),
            HAPControllerPairing(identifier: dupID, publicKey: pk, isAdmin: false)
        ]
        #expect(!HAPPairingStore.isValidBridgeState(badDupPairing))
    }

    @Test("DiagnosticLogger FIFO rotation keeps newest secrets, redacts setupID/identifierBase64 and escaped-quote JSON, and bounds oversized wirePayload")
    func diagnosticLoggerFIFOAndEscapedJSONRedaction() {
        let logger = DiagnosticLogger(enableFileLogging: false)
        logger.verboseWireLogging = true

        // Register 85 rotated opaque secrets (> 64 old cap) and verify #85 is still redacted!
        for i in 0..<84 {
            logger.registerOpaqueSecretLiteral(String(format: "OLDSECRET-%04d", i))
        }
        let newestSecret = "NEWEST-PIN-947-21-836"
        logger.registerOpaqueSecretLiteral(newestSecret)

        logger.info(category: "homekit", message: "Rotated secret check: \(newestSecret)")
        let lastEntry = logger.snapshot().last
        #expect(lastEntry != nil)
        #expect(lastEntry?.message.contains(newestSecret) == false)
        #expect(lastEntry?.message.contains("[REDACTED]") == true)

        // Missing keys (setupID, identifierBase64) & escaped-quote JSON string redaction
        let jsonSample = #"{"setupID":"AB\"12","identifierBase64":"YWJj\"SECRET","accessoryLTSKBase64":"key\"TRAILER_LEAK","operatorId":"op\"TAIL_SECRET"}"#
        let redacted = DiagnosticLogger.sanitizeAndRedact(jsonSample)
        #expect(!redacted.contains("AB\\\"12"))
        #expect(!redacted.contains("SECRET"))
        #expect(!redacted.contains("TRAILER_LEAK"))
        #expect(!redacted.contains("TAIL_SECRET"))

        // Oversized wirePayload (64 KiB) with secret in prefix must cap cleanly and redact
        let bigWire = "{\"setupCode\":\"819-42-731\",\"blob\":\"" + String(repeating: "A", count: 65_536) + "\"}"
        logger.debug(category: "net", message: "big payload", wirePayload: bigWire)
        let bigEntry = logger.snapshot().last
        #expect((bigEntry?.wirePayload?.count ?? 0) <= 4_120)
        #expect(bigEntry?.wirePayload?.contains("819-42-731") == false)
        #expect(bigEntry?.wirePayload?.hasSuffix("…[TRUNCATED]") == true)
    }

    // MARK: - Part B: HomeKit HAP-IP & Network Transport Hardening (``..``)

    private final class Suite26HAPClient: @unchecked Sendable {
        let identifier: Data
        let signingKey: Curve25519.Signing.PrivateKey
        private let queue = DispatchQueue(label: "io.github.kepz62.polarbar.suite26-hap.\(UUID().uuidString)")
        private var connection: NWConnection?
        private var cipher: HAPAEADSessionCipher?
        private var rawBuffer = Data()
        private var waitCont: CheckedContinuation<Void, Never>?
        private var isDisconnected = false
        private let lock = NSLock()
        private var port: UInt16 = 0

        init(name: String, signingKey: Curve25519.Signing.PrivateKey = Curve25519.Signing.PrivateKey()) {
            self.identifier = Data(name.utf8)
            self.signingKey = signingKey
        }

        func connect(to port: UInt16) async throws {
            self.port = port
            let nwPort = try #require(NWEndpoint.Port(rawValue: port))
            let conn = NWConnection(host: .ipv4(.loopback), port: nwPort, using: .tcp)
            self.connection = conn
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                final class Gate: @unchecked Sendable {
                    let lock = NSLock()
                    var done = false
                    func claim() -> Bool { lock.withLock { guard !done else { return false }; done = true; return true } }
                }
                let gate = Gate()
                conn.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        if gate.claim() { cont.resume() }
                    case .failed(let err), .waiting(let err):
                        if gate.claim() { cont.resume(throwing: err) }
                    case .cancelled:
                        if gate.claim() { cont.resume(throwing: CancellationError()) }
                    default:
                        break
                    }
                }
                conn.start(queue: queue)
            }
            receiveLoop()
        }

        func disconnect() {
            lock.withLock { isDisconnected = true }
            connection?.cancel()
            connection = nil
        }

        private func receiveLoop() {
            connection?.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, isComplete, error in
                guard let self else { return }
                if let data, !data.isEmpty {
                    let c = self.lock.withLock { self.cipher }
                    if let c {
                        if let chunks = try? c.decryptIncoming(data) {
                            self.lock.withLock { chunks.forEach { self.rawBuffer.append($0) } }
                        }
                    } else {
                        self.lock.withLock { self.rawBuffer.append(data) }
                    }
                    self.resumeWaiter()
                }
                if isComplete || error != nil {
                    self.lock.withLock { self.isDisconnected = true }
                    self.resumeWaiter()
                } else {
                    self.receiveLoop()
                }
            }
        }

        private func resumeWaiter() {
            let cont = lock.withLock { () -> CheckedContinuation<Void, Never>? in
                let c = waitCont
                waitCont = nil
                return c
            }
            cont?.resume()
        }

        func sendRaw(_ data: Data) async throws {
            guard let conn = connection else { throw HAPCryptoError.malformedCryptoState }
            let wire: Data
            if let c = lock.withLock({ cipher }) {
                wire = try c.encrypt(plaintext: data)
            } else {
                wire = data
            }
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                conn.send(content: wire, completion: .contentProcessed { err in
                    if let err { cont.resume(throwing: err) } else { cont.resume() }
                })
            }
        }

        func buildHTTPRequest(method: String, path: String, contentType: String? = nil, body: Data = Data()) -> Data {
            var req = "\(method) \(path) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n"
            if let contentType {
                req += "Content-Type: \(contentType)\r\n"
            }
            if !body.isEmpty || method == "POST" || method == "PUT" {
                req += "Content-Length: \(body.count)\r\n"
            }
            req += "\r\n"
            var data = Data(req.utf8)
            data.append(body)
            return data
        }

        func readNextHTTPMessage(timeoutSeconds: TimeInterval = 5.0) async throws -> (statusCode: Int, body: Data) {
            let deadline = ContinuousClock.now + .milliseconds(Int(timeoutSeconds * 1000))
            while true {
                if let msg = popNextHTTPMessage() {
                    return msg
                }
                let closed = lock.withLock { isDisconnected }
                if closed || ContinuousClock.now >= deadline {
                    throw HAPCryptoError.authenticationFailed
                }
                await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                    let alreadyClosedOrReady = lock.withLock { () -> Bool in
                        if isDisconnected || !rawBuffer.isEmpty {
                            return true
                        }
                        waitCont = cont
                        return false
                    }
                    if alreadyClosedOrReady {
                        cont.resume()
                    }
                }
            }
        }

        func sendHTTPAndRead(
            method: String,
            path: String,
            contentType: String? = nil,
            body: Data = Data(),
            timeoutSeconds: TimeInterval = 5.0
        ) async throws -> (statusCode: Int, body: Data) {
            try await sendRaw(buildHTTPRequest(method: method, path: path, contentType: contentType, body: body))
            return try await readNextHTTPMessage(timeoutSeconds: timeoutSeconds)
        }

        private func popNextHTTPMessage() -> (statusCode: Int, body: Data)? {
            lock.withLock {
                let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
                guard let range = rawBuffer.range(of: sep) else { return nil }
                let headerData = rawBuffer[rawBuffer.startIndex..<range.lowerBound]
                let headerStr = String(data: headerData, encoding: .utf8) ?? ""
                let lines = headerStr.components(separatedBy: "\r\n")
                let statusLine = lines.first ?? ""
                var cl = 0
                for line in lines.dropFirst() {
                    if let colon = line.firstIndex(of: ":") {
                        let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                        let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        if k == "content-length", let n = Int(v) { cl = n }
                    }
                }
                let bodyStart = rawBuffer.distance(from: rawBuffer.startIndex, to: range.upperBound)
                guard rawBuffer.count >= bodyStart + cl else { return nil }
                let startIdx = rawBuffer.index(rawBuffer.startIndex, offsetBy: bodyStart)
                let endIdx = rawBuffer.index(startIdx, offsetBy: cl)
                let body = Data(rawBuffer[startIdx..<endIdx])
                rawBuffer.removeSubrange(rawBuffer.startIndex..<endIdx)
                let parts = statusLine.split(separator: " ")
                let code = parts.count >= 2 ? (Int(parts[1]) ?? 0) : 0
                return (code, body)
            }
        }

        func performPairSetup(setupCode: String) async throws {
            let m1 = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x01), HAPTLV8Item(.method, byte: 0x00)])
            let r2 = try await sendHTTPAndRead(method: "POST", path: "/pair-setup", contentType: "application/pairing+tlv8", body: m1)
            #expect(r2.statusCode == 200)
            let t2 = try HAPTLV8.decode(r2.body)
            let salt = try #require(t2.firstValue(forTag: HAPTLV8Tag.salt.rawValue))
            let srvB = try #require(t2.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue))

            var privBytes = [UInt8](repeating: 0, count: 32)
            _ = SecRandomCopyBytes(kSecRandomDefault, 32, &privBytes)
            let privA = Data(privBytes)
            let pubA = HAPSRP3072.clientPublicKey(privateKeyA: privA)
            let srp = try HAPSRP3072.clientComputeSession(setupCode: setupCode, salt: salt, clientPrivateA: privA, clientPublicA: pubA, serverPublicB: srvB)

            let m3 = HAPTLV8.encode([
                HAPTLV8Item(.state, byte: 0x03),
                HAPTLV8Item(.publicKey, value: pubA),
                HAPTLV8Item(.proof, value: srp.m1)
            ])
            let r4 = try await sendHTTPAndRead(method: "POST", path: "/pair-setup", contentType: "application/pairing+tlv8", body: m3)
            #expect(r4.statusCode == 200)

            let m5Inner = try HAPCryptoCoordinator.buildClientPairSetupM5InnerTLV(identifier: identifier, signingKey: signingKey, srpSessionKeyK: srp.sessionKeyK)
            let m5 = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x05), HAPTLV8Item(.encryptedData, value: m5Inner)])
            let r6 = try await sendHTTPAndRead(method: "POST", path: "/pair-setup", contentType: "application/pairing+tlv8", body: m5)
            #expect(r6.statusCode == 200)
            let t6 = try HAPTLV8.decode(r6.body)
            #expect(t6.uInt8(forTag: HAPTLV8Tag.error.rawValue) == nil)
        }

        func performPairVerify() async throws {
            let eph = Curve25519.KeyAgreement.PrivateKey()
            let m1 = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x01), HAPTLV8Item(.publicKey, value: eph.publicKey.rawRepresentation)])
            let r2 = try await sendHTTPAndRead(method: "POST", path: "/pair-verify", contentType: "application/pairing+tlv8", body: m1)
            #expect(r2.statusCode == 200)
            let t2 = try HAPTLV8.decode(r2.body)
            let srvPub = try #require(t2.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue))

            let m3 = try HAPCryptoCoordinator.buildClientPairVerifyM3(
                clientEphemeral: eph,
                serverPublicKeyRaw: srvPub,
                controllerIdentifier: identifier,
                controllerSigningKey: signingKey
            )
            let r4 = try await sendHTTPAndRead(method: "POST", path: "/pair-verify", contentType: "application/pairing+tlv8", body: m3)
            #expect(r4.statusCode == 200)
            let t4 = try HAPTLV8.decode(r4.body)
            #expect(t4.uInt8(forTag: HAPTLV8Tag.state.rawValue) == 0x04)
            #expect(t4.uInt8(forTag: HAPTLV8Tag.error.rawValue) == nil)

            let c = try HAPCryptoCoordinator.buildClientAEADSessionCipher(clientEphemeral: eph, serverPublicKeyRaw: srvPub)
            lock.withLock { self.cipher = c }
        }
    }

    private func makeSampleHAPSnapshot(unitID: UUID = UUID()) -> HAPDatabaseSnapshot {
        let unitStatus = ConservativeUnitStatus(
            id: unitID,
            name: "Living",
            airconId: "cc0000000010",
            outdoorGroupID: "main",
            isStandaloneGroup: false,
            isPaired: true,
            isReachable: true,
            power: false,
            actualMode: .cool,
            conservativeTargetMode: .cool,
            activityState: .inactive,
            presetTempCelsius: 23.0,
            homeKitClampedSetpointCelsius: 23.0,
            isFrostProtectionActive: false,
            indoorTempCelsius: 24.0,
            outdoorTempCelsius: 28.0,
            faultCode: nil,
            activeHardwareFaultCode: nil,
            externalLockSeconds: 0
        )
        return HAPDatabaseSnapshot(
            units: [unitStatus],
            outdoorSensors: [],
            bridgeDeviceID: "02:AA:BB:CC:DD:10",
            bridgeSerial: "112233445566"
        )
    }

    @Test("PUT /prepare and PUT /characteristics parse full-range 64-bit pid losslessly and bound ttl to 1...600000 ms")
    func lossless64BitPidAndBoundedTtl() throws {
        let dir = try makeTempDir(prefix: "PB-H6-5")
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = HAPPairingStore(stateDirectoryURL: dir)
        _ = try store.loadOrCreate()
        let db = HAPAccessoryDatabase(pairingStore: store, initialSnapshot: makeSampleHAPSnapshot())

        // Valid full-range 64-bit pids (`Int64.max`, `2^63`, `UInt64.max`, `2^53 + 1`)
        let validPIDStrings = [
            "9223372036854775807",
            "9223372036854775808",
            "18446744073709551615",
            "9007199254740993"
        ]
        for pidStr in validPIDStrings {
            let prepBody = Data("{\"ttl\":5000,\"pid\":\(pidStr)}".utf8)
            let prep = db.handlePutPrepare(body: prepBody)
            #expect(prep.statusCode == 200)
            let prepJSON = try JSONSerialization.jsonObject(with: prep.body) as? [String: Any]
            #expect(prepJSON?["status"] as? Int == 0)
            #expect(prep.preparedWrite != nil)

            var prepared = prep.preparedWrite
            var subs = Set<String>()
            let putBody = Data("{\"pid\":\(pidStr),\"characteristics\":[{\"aid\":2,\"iid\":102,\"value\":1}]}".utf8)
            let putOut = try db.handlePutCharacteristics(body: putBody, preparedWrite: &prepared, subscribedEVKeys: &subs, onIdentify: { _ in })
            #expect(putOut.pendingCommands.count == 1)
            #expect(prepared == nil)
        }

        // Precision check: prepare 2^53 + 1, submit 2^53 -> MUST fail with -70410
        let prepExact = db.handlePutPrepare(body: Data("{\"ttl\":5000,\"pid\":9007199254740993}".utf8))
        var preparedExact = prepExact.preparedWrite
        var subsExact = Set<String>()
        let mismatchOut = try db.handlePutCharacteristics(
            body: Data("{\"pid\":9007199254740992,\"characteristics\":[{\"aid\":2,\"iid\":102,\"value\":1}]}".utf8),
            preparedWrite: &preparedExact,
            subscribedEVKeys: &subsExact,
            onIdentify: { _ in }
        )
        #expect(mismatchOut.statusCode == 207)
        #expect(mismatchOut.pendingCommands.isEmpty)

        // Invalid ttl (`0`, `-5`, `600001`, `Int.max`) and invalid pid (`0`, `1.0`, `true`) -> status -70410
        let invalidPreparePayloads = [
            "{\"ttl\":0,\"pid\":1}",
            "{\"ttl\":-5,\"pid\":1}",
            "{\"ttl\":600001,\"pid\":1}",
            "{\"ttl\":9223372036854775807,\"pid\":1}",
            "{\"ttl\":5000,\"pid\":0}",
            "{\"ttl\":5000,\"pid\":1.0}",
            "{\"ttl\":5000,\"pid\":true}"
        ]
        for raw in invalidPreparePayloads {
            let res = db.handlePutPrepare(body: Data(raw.utf8))
            let obj = try JSONSerialization.jsonObject(with: res.body) as? [String: Any]
            #expect(obj?["status"] as? Int == HAPStatusCode.invalidValueInWrite.rawValue, "Expected -70410 for \(raw)")
            #expect(res.preparedWrite == nil)
        }
    }

    @Test("Encrypted HAP HTTP/1.1 executes pipelined PUT + GET + PUT in strict FIFO order")
    func encryptedHTTP11StrictFIFOOrdering() async throws {
        let dir = try makeTempDir(prefix: "PB-H6-6")
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = HAPPairingStore(stateDirectoryURL: dir)
        let state = try store.loadOrCreate()
        let unitID = UUID()

        final class ExecLog: @unchecked Sendable {
            let lock = NSLock()
            var powers: [Bool] = []
            func append(_ p: Bool) { lock.withLock { powers.append(p) } }
            func snapshot() -> [Bool] { lock.withLock { powers } }
        }
        let log = ExecLog()

        let server = HAPBridgeServer(
            pairingStore: store,
            initialSnapshot: makeSampleHAPSnapshot(unitID: unitID),
            writeExecutor: { cmd in
                if case .homeKitComposite(let active, _, _, _) = cmd.intent, let p = active {
                    if p {
                        try? await Task.sleep(for: .milliseconds(160))
                    }
                    log.append(p)
                }
                return HAPWriteExecutionResult(hapStatus: .success)
            }
        )
        let port = try await server.start(configuredPort: 0)
        defer { server.stop() }

        let client = Suite26HAPClient(name: "Ctrl-FIFO")
        try await client.connect(to: port)
        defer { client.disconnect() }
        try await client.performPairSetup(setupCode: state.setupCode)
        try await client.performPairVerify()

        // Pipeline PUT (Active=1, slow) -> GET /characteristics -> PUT (Active=0, fast)
        let r1 = client.buildHTTPRequest(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: Data("{\"characteristics\":[{\"aid\":2,\"iid\":102,\"value\":1}]}".utf8))
        let r2 = client.buildHTTPRequest(method: "GET", path: "/characteristics?id=2.102")
        let r3 = client.buildHTTPRequest(method: "PUT", path: "/characteristics", contentType: "application/hap+json", body: Data("{\"characteristics\":[{\"aid\":2,\"iid\":102,\"value\":0}]}".utf8))
        var batch = r1
        batch.append(r2)
        batch.append(r3)
        try await client.sendRaw(batch)

        let resp1 = try await client.readNextHTTPMessage()
        let resp2 = try await client.readNextHTTPMessage()
        let resp3 = try await client.readNextHTTPMessage()

        #expect(resp1.statusCode == 204)
        #expect(resp2.statusCode == 200)
        #expect(resp3.statusCode == 204)
        #expect(log.snapshot() == [true, false])
    }

    @Test("Unauthenticated TCP eviction, single-use Pair-Verify M3, live Admin demotion disconnect, and strict Permissions TLV")
    func unauthenticatedEvictionSingleUseM3AdminDemotionAndPermissions() async throws {
        let dir = try makeTempDir(prefix: "PB-H6-7")
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = HAPPairingStore(stateDirectoryURL: dir)
        let state = try store.loadOrCreate()

        // 1. Direct HAPCryptoCoordinator checks: single-use M3 & strict Permissions byte
        let coord = HAPCryptoCoordinator(pairingStore: store)
        let adminAKey = Curve25519.Signing.PrivateKey()
        let adminAID = Data("Admin-A".utf8)
        let adminBKey = Curve25519.Signing.PrivateKey()
        let adminBID = Data("Admin-B".utf8)
        _ = try store.update { st in
            st.pairings = [
                HAPControllerPairing(identifier: adminAID, publicKey: adminAKey.publicKey.rawRepresentation, isAdmin: true),
                HAPControllerPairing(identifier: adminBID, publicKey: adminBKey.publicKey.rawRepresentation, isAdmin: true)
            ]
        }

        // Single-use M3 check: M1 -> bad M3 -> valid M3 on same session MUST fail
        let pvSess = HAPSessionCryptoContext()
        let clientEph = Curve25519.KeyAgreement.PrivateKey()
        let pvM1 = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x01), HAPTLV8Item(.publicKey, value: clientEph.publicKey.rawRepresentation)])
        let pvM2Data = try coord.handlePairVerify(tlvData: pvM1, session: pvSess)
        let pvM2 = try HAPTLV8.decode(pvM2Data)
        let srvPub = try #require(pvM2.firstValue(forTag: HAPTLV8Tag.publicKey.rawValue))

        let badM3 = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x03), HAPTLV8Item(.encryptedData, value: Data(repeating: 0x55, count: 32))])
        let badM4 = try HAPTLV8.decode(try coord.handlePairVerify(tlvData: badM3, session: pvSess))
        #expect(badM4.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.authentication.rawValue)

        let validM3 = try HAPCryptoCoordinator.buildClientPairVerifyM3(
            clientEphemeral: clientEph,
            serverPublicKeyRaw: srvPub,
            controllerIdentifier: adminAID,
            controllerSigningKey: adminAKey
        )
        let secondM4 = try HAPTLV8.decode(try coord.handlePairVerify(tlvData: validM3, session: pvSess))
        #expect(secondM4.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.authentication.rawValue)

        // Permissions != 0x00/0x01 rejected with Unknown (0x01)
        let badPermReq = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x01),
            HAPTLV8Item(.method, byte: 0x03),
            HAPTLV8Item(.identifier, value: Data("Guest-1".utf8)),
            HAPTLV8Item(.publicKey, value: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation),
            HAPTLV8Item(.permissions, byte: 0x02)
        ])
        let badPermResp = try HAPTLV8.decode(try coord.handlePairings(tlvData: badPermReq, isAdminSession: true).responseTLV)
        #expect(badPermResp.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.unknown.rawValue)

        // 2. Loopback HAPBridgeServer: 16 idle plaintext sockets do NOT starve paired Home Hub,
        // and live Admin B session is disconnected on Add Pairing demotion 0x01 -> 0x00.
        let server = HAPBridgeServer(
            pairingStore: store,
            initialSnapshot: makeSampleHAPSnapshot(),
            writeExecutor: { _ in HAPWriteExecutionResult(hapStatus: .success) }
        )
        let port = try await server.start(configuredPort: 0)
        defer { server.stop() }
        _ = state

        var idleClients: [Suite26HAPClient] = []
        for i in 0..<16 {
            let idle = Suite26HAPClient(name: "Idle-\(i)")
            try await idle.connect(to: port)
            idleClients.append(idle)
        }
        defer { idleClients.forEach { $0.disconnect() } }

        let clientA = Suite26HAPClient(name: "Admin-A", signingKey: adminAKey)
        try await clientA.connect(to: port)
        defer { clientA.disconnect() }
        try await clientA.performPairVerify()
        let accResp = try await clientA.sendHTTPAndRead(method: "GET", path: "/accessories")
        #expect(accResp.statusCode == 200)

        let clientB = Suite26HAPClient(name: "Admin-B", signingKey: adminBKey)
        try await clientB.connect(to: port)
        defer { clientB.disconnect() }
        try await clientB.performPairVerify()

        // Admin A demotes Admin B -> 0x00 via Add Pairing
        let demoteReq = HAPTLV8.encode([
            HAPTLV8Item(.state, byte: 0x01),
            HAPTLV8Item(.method, byte: 0x03),
            HAPTLV8Item(.identifier, value: adminBID),
            HAPTLV8Item(.publicKey, value: adminBKey.publicKey.rawRepresentation),
            HAPTLV8Item(.permissions, byte: 0x00)
        ])
        let demoteResp = try await clientA.sendHTTPAndRead(method: "POST", path: "/pairings", contentType: "application/pairing+tlv8", body: demoteReq)
        #expect(demoteResp.statusCode == 200)

        try await Task.sleep(for: .milliseconds(100))
        let listReq = HAPTLV8.encode([HAPTLV8Item(.state, byte: 0x01), HAPTLV8Item(.method, byte: 0x05)])
        var adminBRejected = false
        do {
            let bResp = try await clientB.sendHTTPAndRead(method: "POST", path: "/pairings", contentType: "application/pairing+tlv8", body: listReq, timeoutSeconds: 1.5)
            let bTLV = try HAPTLV8.decode(bResp.body)
            adminBRejected = (bTLV.uInt8(forTag: HAPTLV8Tag.error.rawValue) == HAPTLV8Error.authentication.rawValue)
        } catch {
            // Expected: live session disconnected on admin demotion
            adminBRejected = true
        }
        #expect(adminBRejected == true)
    }

    @Test("HAPHTTPCodec RFC 9112 rejection, HAPBonjourAdvertiser start+stop fence, and HAPBridgeServer wake listener recovery")
    func hapCodecSmugglingBonjourFenceAndWakeRecovery() async throws {
        // 1. HAPHTTPCodec smuggling & malformed header rejections
        let badRequests = [
            "GET /accessories HTTP/1.1\nHost: 127.0.0.1\r\n\r\n",
            "GET /accessories HTTP/1.1\r\nHost: 127.0.0.1\rContent-Length: 0\r\n\r\n",
            "POST /pair-setup HTTP/1.1\r\nContent-Length : 2\r\n\r\n{}",
            "POST /pair-setup HTTP/1.1\r\nX-Header: a\r\n Content-Length: 2\r\n\r\n{}",
            "GET /accessories HTTP/1.1\r\nBad Name: 1\r\n\r\n",
            "GET /accessories HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n",
            "GET /acc\u{0007}essories HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "GET /accessories HTTP/1.1\r\nX-Evil: abc\u{007F}def\r\n\r\n"
        ]
        for raw in badRequests {
            var buf = Data(raw.utf8)
            #expect(throws: HAPHTTPParseError.self) {
                _ = try HAPHTTPCodec.popRequest(from: &buf)
            }
        }

        // 2. HAPBonjourAdvertiser start + immediate stop leaves zero active registration
        let advertiser = HAPBonjourAdvertiser()
        for _ in 0..<5 {
            advertiser.start(
                port: 51999,
                bridgeDeviceID: "02:AA:BB:CC:DD:22",
                configurationNumber: 1,
                isPaired: false,
                setupHash: "AAAA"
            )
            advertiser.stop()
        }
        advertiser.flushQueueForTesting()
        #expect(advertiser.isAdvertising == false)

        // 3. HAPBridgeServer dead-listener recovery on wake / network change
        let dir = try makeTempDir(prefix: "PB-H6-8")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = HAPPairingStore(stateDirectoryURL: dir)
        _ = try store.loadOrCreate()

        let server = HAPBridgeServer(
            pairingStore: store,
            initialSnapshot: makeSampleHAPSnapshot(),
            writeExecutor: { _ in HAPWriteExecutionResult(hapStatus: .success) }
        )
        _ = try await server.start(configuredPort: 0)
        defer { server.stop() }

        server.simulateListenerFailureForTesting()
        await server.handleWakeOrNetworkChange(configuredPort: 0)
        let recoveredPort = try #require(server.currentRuntimeInfo().listeningPort)

        let probe = Suite26HAPClient(name: "WakeProbe")
        try await probe.connect(to: recoveredPort)
        defer { probe.disconnect() }
        let gateResp = try await probe.sendHTTPAndRead(method: "GET", path: "/accessories")
        #expect(gateResp.statusCode == 470)
    }

    // MARK: - Part C: Full Hardware/Firmware Emulator & Physical HVAC Safety (`§9.0.2`, ``..``)

    @Test("Emulator Self-Test (§9.0.2): SimulatedACDevice & SimulatedSCMZSOutdoorCondenser catch all 8 hardware/firmware hazards")
    func emulatorCatchesAllHardwareAndFirmwareHazards() async throws {
        let clock = MutableTestClock(Date(timeIntervalSince1970: 1_750_000_000))
        let opId = "11111111-2222-4333-8444-555555555555"
        let condenser = SimulatedSCMZSOutdoorCondenser(
            outdoorTempCelsius: -3.5,
            busPropagationDwell: 4.0,
            compressorRestartDelay: 180.0,
            strictSafetyTraps: false,
            nowProvider: { clock.now() }
        )

        let d1 = SimulatedACDevice(
            airconId: "cc0000000001",
            localOperators: [opId],
            state: ACState(power: false, mode: .cool, presetTemp: 22.0, compressorRunning: false, indoorTemp: 25.0, outdoorTemp: 10.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: false,
            enforceSingleFlightUART: true,
            simulatedUARTLatency: .milliseconds(80),
            nowProvider: { clock.now() }
        )
        let d2 = SimulatedACDevice(
            airconId: "cc0000000002",
            localOperators: [opId],
            state: ACState(power: false, mode: .heat, presetTemp: 22.0, compressorRunning: false, indoorTemp: 19.0, outdoorTemp: 10.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: false,
            nowProvider: { clock.now() }
        )
        await d1.attachToCondenser()
        await d2.attachToCondenser()

        func makeSetBody(b64: String) throws -> Data {
            try JSONSerialization.data(withJSONObject: [
                "apiVer": "1.0",
                "command": "setAirconStat",
                "operatorId": opId,
                "deviceId": "mac-test1234",
                "timestamp": Int(clock.now().timeIntervalSince1970),
                "contents": ["airconStat": b64]
            ], options: [.withoutEscapingSlashes])
        }
        func makeGetBody() throws -> Data {
            try JSONSerialization.data(withJSONObject: [
                "apiVer": "1.0",
                "command": "getAirconStat",
                "operatorId": opId,
                "deviceId": "mac-test1234",
                "timestamp": Int(clock.now().timeIntervalSince1970),
                "contents": [:]
            ])
        }

        // 1. Shared TH2 outdoor thermistor across attached units
        let g1 = try await d1.handleHTTPRequest(command: "getAirconStat", body: try makeGetBody())
        let g1Stat = ((try JSONSerialization.jsonObject(with: g1) as? [String: Any])?["contents"] as? [String: Any])?["airconStat"] as? String ?? ""
        #expect(abs((try AirconStatCodec.decode(base64: g1Stat).outdoorTemp ?? 99) - (-3.5)) < 1.0)

        // 2. Single-flight UART contention
        let getBody = try makeGetBody()
        async let callA = d1.send(host: "192.0.2.1", port: 51443, scheme: "http", command: "getAirconStat", body: getBody)
        try? await Task.sleep(for: .milliseconds(15))
        var sawUARTContention = false
        do {
            _ = try await d1.send(host: "192.0.2.1", port: 51443, scheme: "http", command: "getAirconStat", body: getBody)
        } catch UnitHTTPTransportError.connectionFailed {
            sawUARTContention = true
        }
        _ = try? await callA
        #expect(sawUARTContention == true)
        #expect(await d1.violations.contains(.concurrentUARTContention(airconId: "cc0000000001")))

        // 3. 180 s compressor restart delay timer & 4-way valve conflict + 4.0 s dwell
        let coolOn = ACState(power: true, mode: .cool, presetTemp: 22.0)
        _ = try await d1.handleHTTPRequest(command: "setAirconStat", body: try makeSetBody(b64: AirconStatCodec.encode(coolOn)))
        #expect(await d1.state.compressorRunning == true)

        // Simultaneous opposing cycle conflict on d2
        let heatOn = ACState(power: true, mode: .heat, presetTemp: 22.0)
        _ = try await d2.handleHTTPRequest(command: "setAirconStat", body: try makeSetBody(b64: AirconStatCodec.encode(heatOn)))
        #expect(await d2.state.compressorRunning == false)
        #expect(await condenser.violations.contains(.simultaneousOpposingCycleConflict(unitAirconId: "cc0000000002", activeCycle: .cooling, requestedCycle: .heating)))

        // Turn d1 OFF -> stamps lastCycleRelease & lastCompressorStopAt
        _ = try await d1.handleHTTPRequest(command: "setAirconStat", body: try makeSetBody(b64: AirconStatCodec.encode(ACState(power: false, mode: .cool, presetTemp: 22.0))))
        #expect(await condenser.lastCompressorStopAt != nil)

        // Reversal at +1.0 s (< 4.0 s) triggers reversalBeforeBusAndValveDwell
        clock.advance(by: 1.0)
        _ = try await d2.handleHTTPRequest(command: "setAirconStat", body: try makeSetBody(b64: AirconStatCodec.encode(heatOn)))
        #expect(await condenser.violations.contains(.reversalBeforeBusAndValveDwell(unitAirconId: "cc0000000002", elapsed: 1.0, required: 4.0)))

        // Turn d2 OFF, advance 10 s (> 4.0 s, < 180 s): valid restart holds compressorRunning == false until >= 180 s!
        _ = try await d2.handleHTTPRequest(command: "setAirconStat", body: try makeSetBody(b64: AirconStatCodec.encode(ACState(power: false, mode: .heat, presetTemp: 22.0))))
        clock.advance(by: 10.0)
        _ = try await d1.handleHTTPRequest(command: "setAirconStat", body: try makeSetBody(b64: AirconStatCodec.encode(coolOn)))
        #expect(await d1.state.power == true)
        #expect(await d1.state.compressorRunning == false)

        clock.advance(by: 168.0) // t = 179 s since stop (1 + 10 + 168 = 179)
        _ = try await d1.handleHTTPRequest(command: "getAirconStat", body: getBody)
        #expect(await d1.state.compressorRunning == false)

        clock.advance(by: 1.0) // t = 180 s since stop
        _ = try await d1.handleHTTPRequest(command: "getAirconStat", body: getBody)
        #expect(await d1.state.compressorRunning == true)

        // 4. 10.0 C .heat-only envelope & modelNrRaw == 64 selfClean trap & active E* fault power-ON trap
        let noSegments: [UInt8] = [1, 255, 255, 255, 255]
        var badCool10Cmd = AirconStatCodec.commandBlock(ACState(power: true, mode: .cool, presetTemp: 20.0))
        badCool10Cmd[4] = UInt8(20 + 128) // 10.0 C in .cool mode!
        let badCool10Rcv = AirconStatCodec.receiveBlock(ACState(power: true, mode: .cool, presetTemp: 20.0))
        let badCool10B64 = Data(CRC16.appendingCRC(badCool10Cmd + noSegments) + CRC16.appendingCRC(badCool10Rcv + noSegments)).base64EncodedString()
        _ = try await d1.handleHTTPRequest(command: "setAirconStat", body: try makeSetBody(b64: badCool10B64))
        #expect(await d1.violations.contains(.illegalSetpointForMode(airconId: "cc0000000001", mode: .cool, presetTemp: 10.0)))

        let dModel64 = SimulatedACDevice(
            airconId: "cc0000000064",
            localOperators: [opId],
            state: ACState(power: false, mode: .cool, presetTemp: 22.0, modelNrRaw: 64, modelNr: 1, errorCode: "E42"),
            strictSafetyTraps: false
        )
        var m64Cmd = AirconStatCodec.commandBlock(ACState(power: true, mode: .cool, presetTemp: 22.0, modelNrRaw: 64, modelNr: 1))
        m64Cmd[12] |= 0x10 // force selfClean bit on modelNrRaw == 64
        let m64Rcv = AirconStatCodec.receiveBlock(ACState(power: true, mode: .cool, presetTemp: 22.0, modelNrRaw: 64, modelNr: 1))
        let m64B64 = Data(CRC16.appendingCRC(m64Cmd + noSegments) + CRC16.appendingCRC(m64Rcv + noSegments)).base64EncodedString()
        _ = try await dModel64.handleHTTPRequest(command: "setAirconStat", body: try makeSetBody(b64: m64B64))
        #expect(await dModel64.violations.contains(.unsupportedSelfCleanBitOnModel64(airconId: "cc0000000064")))
        #expect(await dModel64.violations.contains(.powerOnDuringActiveHardwareFault(airconId: "cc0000000064", faultCode: "E42")))
    }

    @Test("Bidirectional AppModel <-> StandaloneCLIRunner 4.0 s dwell, legacy group:main migration, and offline-sibling CycleReleaseRecord")
    @MainActor
    func bidirectionalCrossProcessDwellAndLegacyKeyMigration() async throws {
        let dir = try makeTempDir(prefix: "PB-P6-1")
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        let configURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let u1 = ACUnitConfig(id: UUID(), name: "Living", host: "192.0.2.21", airconId: "cc0000000021", outdoorGroupID: "main")
        let u2 = ACUnitConfig(id: UUID(), name: "Bedroom", host: "192.0.2.22", airconId: "cc0000000022", outdoorGroupID: "main")
        try AppConfigStore(fileURL: configURL).save(AppConfig(units: [u1, u2]))
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        try POSIXSafeFileIO.writeAtomicFile0600(
            try JSONEncoder().encode(AppIdentity(operatorId: opId, deviceId: "mac-p61test01", pairedAirconIds: ["cc0000000021", "cc0000000022"])),
            to: idURL
        )

        // 1. Legacy "group:main" migration on SharedHVACRuntimeStore load
        let rtStore = SharedHVACRuntimeStore(stateDirectoryURL: dir)
        let legacyJSON = """
        {
          "lastCompressorStopAtByGroup": { "group:main": "2026-12-07T10:00:00Z" },
          "lastCycleReleaseByGroup": { "group:main": { "cycleGroup": "cooling", "releasedAt": "2026-12-07T10:00:00Z" } },
          "ownLockUntilByKey": {}
        }
        """
        try POSIXSafeFileIO.writeAtomicFile0600(Data(legacyJSON.utf8), to: rtStore.fileURL)
        let migrated = try rtStore.load()
        #expect(migrated.lastCycleReleaseByGroup["main"]?.cycleGroup == .cooling)
        #expect(migrated.lastCompressorStopAtByGroup["main"] != nil)
        try rtStore.save(SharedHVACRuntimeState()) // clear before live condenser run

        let condenser = SimulatedSCMZSOutdoorCondenser(busPropagationDwell: 0.35, strictSafetyTraps: true)
        let d1 = SimulatedACDevice(
            airconId: "cc0000000021",
            localOperators: [opId],
            state: ACState(power: true, mode: .cool, presetTemp: 22.0, compressorRunning: true),
            outdoorCondenser: condenser,
            strictSafetyTraps: true,
            enforceSingleFlightUART: true
        )
        let d2 = SimulatedACDevice(
            airconId: "cc0000000022",
            localOperators: [opId],
            state: ACState(power: false, mode: .cool, presetTemp: 22.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: true,
            enforceSingleFlightUART: true
        )
        await d1.attachToCondenser()
        await d2.attachToCondenser()

        let factory: @Sendable (ACUnitConfig) -> UnitHTTPTransportProtocol = { u in u.id == u1.id ? d1 : d2 }
        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: factory,
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            condenserReversalDwell: .milliseconds(350),
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()

        // Direction A: AppModel turns Living OFF -> StandaloneCLIRunner immediately heats Bedroom
        let offRes = await model.executeConservativeIntent(.turnOff, for: u1.id, source: .homeKit)
        #expect((try? offRes.get()) != nil)
        #expect(try rtStore.load().lastCycleReleaseByGroup["main"]?.cycleGroup == .cooling)

        let runner = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: factory,
            minRequestInterval: .zero,
            condenserReversalDwell: .milliseconds(350),
            enforceRiskDisclaimer: false
        )
        let cliHeat = await runner.run(arguments: ["polarbar", "heat", "Bedroom", "22"], lockTimeoutSeconds: 2.0)
        #expect(cliHeat.exitCode == 0)
        #expect(await d2.state.power == true)
        #expect(await d2.state.mode == .heat)

        // Direction B: Standalone `all-off` turns 2 active heating units OFF -> AppModel immediately cools Living
        await d1.simulateIRRemotePress(lockDuration: 0) { $0.power = true; $0.mode = .heat }
        let cliAllOff = await runner.run(arguments: ["polarbar", "all-off"], lockTimeoutSeconds: 2.0)
        #expect(cliAllOff.exitCode == 0)
        #expect(try rtStore.load().lastCycleReleaseByGroup["main"]?.cycleGroup == .heating)

        let model2 = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: factory,
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            condenserReversalDwell: .milliseconds(350),
            enforceRiskDisclaimer: false
        )
        await model2.refreshAll()
        let coolRes = await model2.executeConservativeIntent(.setMode(.cool, tempCelsius: 23.0), for: u1.id, source: .homeKit)
        #expect((try? coolRes.get()) != nil)
        #expect(await d1.state.power == true)
        #expect(await d1.state.mode == .cool)

        // Offline sibling does not block CycleReleaseRecord when last reachable active unit turns OFF
        await d2.setInjectECONNREFUSED(50)
        await model2.refreshAll() // u2 becomes unreachable while its cached snapshot had power == false
        let offAgain = await model2.executeConservativeIntent(.turnOff, for: u1.id, source: .homeKit)
        #expect((try? offAgain.get()) != nil)
        #expect(model2.lastCycleReleaseByGroup["main"]?.cycleGroup == .cooling)

        // Also verify offline sibling whose cached snapshot had power == true (`§10.3.0`, Suite 26:1170)
        await d2.setInjectECONNREFUSED(0)
        await d2.simulateIRRemotePress(lockDuration: 0) { $0.power = true; $0.mode = .cool }
        await model2.refreshAll()
        #expect(model2.unitStates[u2.id]?.snapshot?.state.power == true)
        let coolOn1 = await model2.executeConservativeIntent(.setMode(.cool, tempCelsius: 23.0), for: u1.id, source: .homeKit)
        #expect((try? coolOn1.get()) != nil)
        await d2.setInjectECONNREFUSED(50)
        await model2.refreshAll() // u2 is now unreachable with cached power == true
        #expect(model2.unitStates[u2.id]?.isReachable == false)
        #expect(model2.unitStates[u2.id]?.snapshot?.state.power == true)
        let offWithCachedPowerOn = await model2.executeConservativeIntent(.turnOff, for: u1.id, source: .homeKit)
        #expect((try? offWithCachedPowerOn.get()) != nil)
        #expect(model2.lastCycleReleaseByGroup["main"]?.cycleGroup == .cooling)

        #expect(await condenser.violations.isEmpty)
    }

    @Test("3-room HomeKit Scene dwell without self-preemption, mid-dwell Emergency OFF group cancellation, and partial-OFF conflict rejection")
    @MainActor
    func multiRoomSceneDwellEmergencyOffAndPartialOffRejection() async throws {
        let dir = try makeTempDir(prefix: "PB-P6-2")
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        let configURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let u1 = ACUnitConfig(id: UUID(), name: "Room1", host: "192.0.2.31", airconId: "cc0000000031", outdoorGroupID: "main")
        let u2 = ACUnitConfig(id: UUID(), name: "Room2", host: "192.0.2.32", airconId: "cc0000000032", outdoorGroupID: "main")
        let u3 = ACUnitConfig(id: UUID(), name: "Room3", host: "192.0.2.33", airconId: "cc0000000033", outdoorGroupID: "main")
        try AppConfigStore(fileURL: configURL).save(AppConfig(units: [u1, u2, u3]))
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        try POSIXSafeFileIO.writeAtomicFile0600(
            try JSONEncoder().encode(AppIdentity(operatorId: opId, deviceId: "mac-p62test01", pairedAirconIds: ["cc0000000031", "cc0000000032", "cc0000000033"])),
            to: idURL
        )

        let condenser = SimulatedSCMZSOutdoorCondenser(busPropagationDwell: 0.40, strictSafetyTraps: true)
        let d1 = SimulatedACDevice(
            airconId: "cc0000000031",
            localOperators: [opId],
            state: ACState(power: true, mode: .cool, presetTemp: 22.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: true,
            enforceSingleFlightUART: true,
            simulatedUARTLatency: .milliseconds(80)
        )
        let d2 = SimulatedACDevice(
            airconId: "cc0000000032",
            localOperators: [opId],
            state: ACState(power: true, mode: .cool, presetTemp: 22.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: true,
            enforceSingleFlightUART: true
        )
        let d3 = SimulatedACDevice(
            airconId: "cc0000000033",
            localOperators: [opId],
            state: ACState(power: false, mode: .cool, presetTemp: 22.0),
            outdoorCondenser: condenser,
            strictSafetyTraps: true,
            enforceSingleFlightUART: true
        )
        await d1.attachToCondenser()
        await d2.attachToCondenser()
        await d3.attachToCondenser()

        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: { u in
                if u.id == u1.id { return d1 }
                if u.id == u2.id { return d2 }
                return d3
            },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            condenserReversalDwell: .milliseconds(400),
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()

        // 1. Partial-OFF conflict rejection: Room 1 turns OFF while Room 2 STAYS ON .cool -> Room 3 Heat MUST fail immediately!
        model.mutateUnit(u1.id, immediate: true) { $0.power = false }
        let partialHeatRes = await model.executeConservativeIntent(.setMode(.heat, tempCelsius: 22.0), for: u3.id, source: .homeKit)
        if case .failure(.multiSplitConflict) = partialHeatRes {
            // expected
        } else {
            Issue.record("Expected partial-OFF conflict rejection when Room 2 remains ON in .cool, got \(partialHeatRes)")
        }
        try await Task.sleep(for: .milliseconds(150))

        // 2. Turn Room 2 OFF as well -> stamps CycleReleaseRecord(.cool), then Room 2 & Room 3 concurrently Heat!
        let off2 = await model.executeConservativeIntent(.turnOff, for: u2.id, source: .homeKit)
        #expect((try? off2.get()) != nil)

        async let heat2 = model.executeConservativeIntent(.setMode(.heat, tempCelsius: 22.0), for: u2.id, source: .homeKit)
        async let heat3 = model.executeConservativeIntent(.setMode(.heat, tempCelsius: 21.0), for: u3.id, source: .homeKit)
        let (r2, r3) = await (heat2, heat3)
        #expect((try? r2.get()) != nil)
        #expect((try? r3.get()) != nil)
        let d2State = await d2.state
        let d3State = await d3.state
        #expect(d2State.power == true && d2State.mode == .heat)
        #expect(d3State.power == true && d3State.mode == .heat)

        // 3. Mid-dwell Emergency OFF cancels ALL sleeping per-unit dwell tasks!
        _ = await model.executeConservativeIntent(.turnOff, for: u2.id, source: .homeKit)
        _ = await model.executeConservativeIntent(.turnOff, for: u3.id, source: .homeKit)

        async let cool2 = model.executeConservativeIntent(.setMode(.cool, tempCelsius: 23.0), for: u2.id, source: .homeKit)
        async let cool3 = model.executeConservativeIntent(.setMode(.cool, tempCelsius: 23.0), for: u3.id, source: .homeKit)
        try await Task.sleep(for: .milliseconds(80)) // both now sleeping inside 400 ms dwell
        model.turnAllOff()
        let (cr2, cr3) = await (cool2, cool3)
        if case .success = cr2 { Issue.record("Room 2 dwell should have been cancelled by turnAllOff") }
        if case .success = cr3 { Issue.record("Room 3 dwell should have been cancelled by turnAllOff") }
        try await Task.sleep(for: .milliseconds(450))
        #expect(await d2.state.power == false)
        #expect(await d3.state.power == false)
        #expect(await condenser.violations.isEmpty)
    }

    @Test("Standalone negative NTP skew dwell clamp, 180 s compressor stop recording, and unreachable-while-ON all-off exit 1")
    @MainActor
    func standaloneClockSkewDwellCompressorStopAndUnreachableOnExit1() async throws {
        let dir = try makeTempDir(prefix: "PB-P6-3")
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        let configURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let u1 = ACUnitConfig(id: UUID(), name: "Living", host: "192.0.2.41", airconId: "cc0000000041", outdoorGroupID: "main")
        let u2 = ACUnitConfig(id: UUID(), name: "Guest", host: "192.0.2.42", airconId: "cc0000000042", outdoorGroupID: "other")
        try AppConfigStore(fileURL: configURL).save(AppConfig(units: [u1, u2]))
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        try POSIXSafeFileIO.writeAtomicFile0600(
            try JSONEncoder().encode(AppIdentity(operatorId: opId, deviceId: "mac-p63test01", pairedAirconIds: ["cc0000000041", "cc0000000042"])),
            to: idURL
        )

        let condenser = SimulatedSCMZSOutdoorCondenser(busPropagationDwell: 0.30, strictSafetyTraps: true)
        let d1 = SimulatedACDevice(
            airconId: "cc0000000041",
            localOperators: [opId],
            state: ACState(power: true, mode: .cool, presetTemp: 22.0, compressorRunning: true),
            outdoorCondenser: condenser,
            strictSafetyTraps: true,
            enforceSingleFlightUART: true
        )
        let d2 = SimulatedACDevice(
            airconId: "cc0000000042",
            localOperators: [opId],
            state: ACState(power: false, mode: .cool, presetTemp: 22.0),
            strictSafetyTraps: true,
            enforceSingleFlightUART: true
        )
        await d1.attachToCondenser()
        await d2.attachToCondenser()

        let factory: @Sendable (ACUnitConfig) -> UnitHTTPTransportProtocol = { u in u.id == u1.id ? d1 : d2 }
        let wallNow = Date()
        let runner = StandaloneCLIRunner(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: factory,
            nowProvider: { wallNow },
            minRequestInterval: .zero,
            condenserReversalDwell: .milliseconds(350),
            enforceRiskDisclaimer: false
        )

        // 1. Standalone `off` records 180 s compressor stop in hvac-runtime.json (``)
        let offRes = await runner.run(arguments: ["polarbar", "off", "Living"], lockTimeoutSeconds: 2.0)
        #expect(offRes.exitCode == 0)
        let rtStore = SharedHVACRuntimeStore(stateDirectoryURL: dir)
        var rt = try rtStore.load()
        #expect(rt.lastCompressorStopAtByGroup["main"] != nil)

        // 2. Negative NTP clock skew (`releasedAt = wallNow + 2.0 s` while condenser physics clock runs normally):
        // StandaloneCLIRunner MUST sleep full 350 ms dwell so condenser sees >= 0.30 s elapsed!
        rt.lastCycleReleaseByGroup["main"] = CycleReleaseRecord(cycleGroup: .cooling, releasedAt: wallNow.addingTimeInterval(2.0))
        try rtStore.save(rt)

        let skewedHeat = await runner.run(arguments: ["polarbar", "heat", "Living", "22"], lockTimeoutSeconds: 2.0)
        #expect(skewedHeat.exitCode == 0)
        let d1StateAfterSkew = await d1.state
        #expect(d1StateAfterSkew.power == true && d1StateAfterSkew.mode == .heat)
        #expect(await condenser.violations.isEmpty)

        // 3. Last-known-ON unit drops offline -> `all-off` MUST return exit 1 (`failed: true`)!
        await d1.setInjectECONNREFUSED(50)
        await d2.setInjectECONNREFUSED(50) // u2 was never ON -> skipped cleanly, u1 was ON -> exit 1!
        let failAllOff = await runner.run(arguments: ["polarbar", "all-off", "--json"], lockTimeoutSeconds: 2.0)
        #expect(failAllOff.exitCode == 1)

        // Fresh AppModel sees persisted lastKnownPowerByKey == true for unreachable Living -> failed: true!
        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: factory,
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()
        let appAllOff = await model.executeConservativeAllOff()
        let livingOutcome = appAllOff.first { $0.unitID == u1.id }
        let guestOutcome = appAllOff.first { $0.unitID == u2.id }
        #expect(livingOutcome?.failed == true)
        #expect(guestOutcome?.failed == false)
    }

    @Test("Per-aid atomic HomeKit PUT rejects partial invalid commands while keeping unconditional Emergency OFF")
    func perAidAtomicPutValidationAndEmergencyOff() throws {
        let dir = try makeTempDir(prefix: "PB-P6-4")
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = HAPPairingStore(stateDirectoryURL: dir)
        _ = try store.loadOrCreate()
        let db = HAPAccessoryDatabase(pairingStore: store, initialSnapshot: makeSampleHAPSnapshot())

        // 1. Active=1 + invalid TargetHeaterCoolerState=0 -> zero pendingCommands, aid 2 in rollbackAIDs
        var prep: HAPPreparedWrite? = nil
        var subs = Set<String>()
        let badModeBody = Data("{\"characteristics\":[{\"aid\":2,\"iid\":102,\"value\":1},{\"aid\":2,\"iid\":104,\"value\":0}]}".utf8)
        let badModeOut = try db.handlePutCharacteristics(body: badModeBody, preparedWrite: &prep, subscribedEVKeys: &subs, onIdentify: { _ in })
        #expect(badModeOut.pendingCommands.isEmpty)
        #expect(badModeOut.rollbackAIDs.contains(2))
        let badModeObj = try JSONSerialization.jsonObject(with: try #require(badModeOut.responseJSON)) as? [String: Any]
        let badModeItems = badModeObj?["characteristics"] as? [[String: Any]] ?? []
        #expect(badModeItems.first(where: { ($0["iid"] as? Int) == 102 })?["status"] as? Int == HAPStatusCode.serviceCommunicationFailure.rawValue)
        #expect(badModeItems.first(where: { ($0["iid"] as? Int) == 104 })?["status"] as? Int == HAPStatusCode.invalidValueInWrite.rawValue)

        // 2. Active=1 + invalid threshold 5.0 C -> zero pendingCommands, aid 2 in rollbackAIDs
        let badTempBody = Data("{\"characteristics\":[{\"aid\":2,\"iid\":102,\"value\":1},{\"aid\":2,\"iid\":107,\"value\":5.0}]}".utf8)
        let badTempOut = try db.handlePutCharacteristics(body: badTempBody, preparedWrite: &prep, subscribedEVKeys: &subs, onIdentify: { _ in })
        #expect(badTempOut.pendingCommands.isEmpty)
        #expect(badTempOut.rollbackAIDs.contains(2))

        // 3. Active=0 + invalid TargetHeaterCoolerState=0 -> Emergency OFF still executes!
        let offBody = Data("{\"characteristics\":[{\"aid\":2,\"iid\":102,\"value\":0},{\"aid\":2,\"iid\":104,\"value\":0}]}".utf8)
        let offOut = try db.handlePutCharacteristics(body: offBody, preparedWrite: &prep, subscribedEVKeys: &subs, onIdentify: { _ in })
        #expect(offOut.pendingCommands.count == 1)
        #expect(offOut.pendingCommands.first?.isEmergencyOff == true)
    }

    @Test("Immediate HomeKit snapshot sync on CRUD/result=1 eviction and UnitClient Emergency-OFF comfort-drift resilience")
    @MainActor
    func immediateHomeKitSyncAndUnitClientEmergencyOffResilience() async throws {
        let dir = try makeTempDir(prefix: "PB-P6-5")
        defer { try? FileManager.default.removeItem(at: dir) }

        let opId = "11111111-2222-4333-8444-555555555555"
        let configURL = dir.appendingPathComponent("config.json")
        let idURL = dir.appendingPathComponent("identity.json")
        let u1 = ACUnitConfig(id: UUID(), name: "Studio", host: "192.0.2.51", airconId: "cc0000000051", outdoorGroupID: "standalone")
        try AppConfigStore(fileURL: configURL).save(AppConfig(units: [u1]))
        let idStore = IdentityStore(fileURL: idURL, legacyDefaults: nil)
        try POSIXSafeFileIO.writeAtomicFile0600(
            try JSONEncoder().encode(AppIdentity(operatorId: opId, deviceId: "mac-p65test01", pairedAirconIds: ["cc0000000051"])),
            to: idURL
        )

        let testClock = MutableTestClock()
        let d1 = SimulatedACDevice(
            airconId: "cc0000000051",
            localOperators: [opId],
            state: ACState(power: true, mode: .cool, presetTemp: 24.0),
            nowProvider: { testClock.now() }
        )

        final class ClockAdvancingEmergencyOffTransport: UnitHTTPTransportProtocol, @unchecked Sendable {
            private let device: SimulatedACDevice
            private let clock: MutableTestClock
            private let lock = NSLock()
            var armOnNextLockCheck = false
            private var getsAfterSet = 0

            init(device: SimulatedACDevice, clock: MutableTestClock) {
                self.device = device
                self.clock = clock
            }

            func arm() {
                lock.withLock {
                    armOnNextLockCheck = true
                    getsAfterSet = 0
                }
            }

            func send(host: String, port: Int, scheme: String, command: String, body: Data) async throws -> (data: Data, usedScheme: String) {
                let shouldAdvance = lock.withLock { () -> Bool in
                    guard armOnNextLockCheck else { return false }
                    if command == "getAirconStat" {
                        getsAfterSet += 1
                        if getsAfterSet == 2 {
                            armOnNextLockCheck = false
                            return true
                        }
                    }
                    return false
                }
                if shouldAdvance {
                    clock.advance(by: 2.0)
                }
                return try await device.send(host: host, port: port, scheme: scheme, command: command, body: body)
            }
        }

        let transport1 = ClockAdvancingEmergencyOffTransport(device: d1, clock: testClock)
        // 1. UnitClient Emergency-OFF resilience under < 4.0 s concurrent presetTemp drift
        let client = UnitClient(
            config: u1,
            operatorId: opId,
            deviceId: "mac-p65test01",
            initiallyPaired: true,
            transport: transport1,
            pinStore: idStore,
            minInterval: .zero,
            nowProvider: { testClock.now() }
        )
        _ = try await client.getAirconStat() // seed < 4.0 s snapshot cache with presetTemp 24.0
        await d1.simulateIRRemotePress(lockDuration: 5) { $0.presetTemp = 23.0 } // active lock + comfort drift
        // Comfort write MUST still throw externalOverrideDetected (`Suites 11 & 14`)
        do {
            _ = try await client.applyChange { $0.presetTemp = 26.0 }
            Issue.record("Expected externalOverrideDetected for comfort write")
        } catch UnitClientError.externalOverrideDetected {
            // expected
        }
        // Re-seed cache, drift comfort again with expired lock, then send Emergency OFF -> MUST succeed!
        _ = try await client.getAirconStat()
        await d1.simulateExternalLANLock(holder: "mac-other9999", secondsRemaining: 0)
        await d1.simulateIRRemotePress(lockDuration: 0) { $0.presetTemp = 21.5 }
        // Force result=2 once via active external LAN lock for 1 s + presetTemp drift
        await d1.simulateIRRemotePress(lockDuration: 0) { $0.presetTemp = 21.0 }
        await d1.simulateExternalLANLock(holder: "mac-other9999", secondsRemaining: 1)
        transport1.arm()
        let offConfirmed = try await client.applyMutations([{ $0.power = false }])
        #expect(offConfirmed.state.power == false)
        #expect(offConfirmed.state.presetTemp == 21.0)

        // 2. AppModel CRUD + write-error result=1 immediately updates HAPBridgeServer /accessories & c#
        let pairingStore = HAPPairingStore(stateDirectoryURL: dir)
        let pairingState = try pairingStore.loadOrCreate()
        let model = AppModel(
            configStore: AppConfigStore(fileURL: configURL),
            identityStore: idStore,
            transportFactory: { _ in d1 },
            logger: DiagnosticLogger(enableFileLogging: false),
            minRequestInterval: .zero,
            debounceInterval: .zero,
            autoStartPolling: false,
            enforceRiskDisclaimer: false
        )
        await model.refreshAll()
        try await model.startHomeKitBridgeForTesting()
        defer { model.stopHomeKitBridgeForTesting() }

        let port = try #require(model.homeKitListeningPort)
        let hapClient = Suite26HAPClient(name: "P6-5-Ctrl")
        try await hapClient.connect(to: port)
        defer { hapClient.disconnect() }
        try await hapClient.performPairSetup(setupCode: pairingState.setupCode)
        try await hapClient.performPairVerify()

        // Remove only unit -> immediately disappears from GET /accessories!
        let cBeforeRemove = model.homeKitConfigurationNumber
        model.removeUnit(u1.id, recordUndo: false)
        #expect(model.homeKitConfigurationNumber > cBeforeRemove)
        let accAfterRemove = try await hapClient.sendHTTPAndRead(method: "GET", path: "/accessories")
        let accRemoveObj = try JSONSerialization.jsonObject(with: accAfterRemove.body) as? [String: Any]
        let accRemoveList = accRemoveObj?["accessories"] as? [[String: Any]] ?? []
        #expect(accRemoveList.count == 1) // Bridge aid=1 only

        // Add unit -> immediately appears in GET /accessories!
        let cBeforeAdd = model.homeKitConfigurationNumber
        #expect(model.addUnit(u1))
        await model.refresh(unitID: u1.id)
        #expect(model.homeKitConfigurationNumber > cBeforeAdd)

        // Update unit name -> immediately visible in GET /accessories!
        var renamed = u1
        renamed.name = "StudioRenamed"
        #expect(model.updateUnit(renamed))
        let accAfterRename = try await hapClient.sendHTTPAndRead(method: "GET", path: "/accessories")
        let accRenameStr = String(data: accAfterRename.body, encoding: .utf8) ?? ""
        #expect(accRenameStr.contains("StudioRenamed"))

        // Factory reset module WITHOUT prior poll, then execute write -> result=1 eviction immediately downgrades HeaterCooler -> TemperatureSensor!
        await d1.factoryResetLocalAccounts()
        let cBeforeEvict = model.homeKitConfigurationNumber
        _ = await model.executeConservativeIntent(.turnOn, for: u1.id, source: .homeKit)
        #expect(model.homeKitConfigurationNumber > cBeforeEvict)
        let accAfterEvict = try await hapClient.sendHTTPAndRead(method: "GET", path: "/accessories")
        let evictObj = try JSONSerialization.jsonObject(with: accAfterEvict.body) as? [String: Any]
        let evictList = evictObj?["accessories"] as? [[String: Any]] ?? []
        let unitAcc = try #require(evictList.first(where: { ($0["aid"] as? Int ?? 0) >= 2 }))
        let services = unitAcc["services"] as? [[String: Any]] ?? []
        let serviceTypes = services.compactMap { $0["type"] as? String }
        #expect(serviceTypes.contains("8A"))
        #expect(!serviceTypes.contains("BC"))
    }
}
