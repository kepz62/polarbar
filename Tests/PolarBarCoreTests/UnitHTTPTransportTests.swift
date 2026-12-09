// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// UnitHTTPTransportTests.swift — Suite 5: Single-Write HTTP & Retry Tests
//
// Verifies contiguous single-write HTTP/1.1 framing, early Content-Length
// completion, ConnectionSession ARC retention, fast-fail ECONNREFUSED retry
// recovery (< 1.5 s), and HTTPS -> HTTP TLS fallback.
// ============================================================================

import Darwin
import Foundation
import Network
import Testing
@testable import PolarBarCore

@Suite("UnitHTTPTransport HTTP Framing & Retry Tests")
struct UnitHTTPTransportTests {
    /// Synchronously binds an ephemeral TCP port on 127.0.0.1 and closes it immediately,
    /// returning an unused port number without risking async NWListener cancellation races.
    private func allocateUnusedLoopbackPort() throws -> UInt16 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        #expect(fd >= 0)
        defer { Darwin.close(fd) }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindResult = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        #expect(bindResult == 0)

        var boundAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameResult = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }
        #expect(nameResult == 0)
        return UInt16(bigEndian: boundAddr.sin_port)
    }

    @Test("Builds single contiguous HTTP/1.1 POST buffer with accurate Content-Length")
    func buildHTTPRequestFormat() throws {
        let jsonBody = Data("{\"apiVer\":\"1.0\",\"command\":\"getDeviceInfo\"}".utf8)
        let requestData = try UnitHTTPTransport.buildHTTPRequest(
            host: "192.0.2.10",
            port: 51443,
            command: "getDeviceInfo",
            body: jsonBody
        )

        let raw = try #require(String(data: requestData, encoding: .utf8))
        let expectedPrefix = [
            "POST /beaver/command/getDeviceInfo HTTP/1.1",
            "Host: 192.0.2.10:51443",
            "Content-Type: application/json",
            "Content-Length: \(jsonBody.count)",
            "Connection: close",
            "",
            "{\"apiVer\":\"1.0\",\"command\":\"getDeviceInfo\"}"
        ].joined(separator: "\r\n")

        #expect(raw == expectedPrefix)
    }

    @Test("Parses 200 OK HTTP response and respects Content-Length")
    func parseHTTPResponseSuccess() throws {
        let json = "{\"result\":0,\"contents\":{\"airconId\":\"aabbccddeeff\"}}"
        let rawString = [
            "HTTP/1.1 200 OK",
            "content-type: application/json",
            "Content-Length: \(json.utf8.count)",
            "Connection: close",
            "",
            json + "EXTRA_TRAILING_BYTES"
        ].joined(separator: "\r\n")

        let parsed = try UnitHTTPTransport.parseHTTPResponse(Data(rawString.utf8))
        #expect(parsed.statusCode == 200)
        #expect(parsed.headers["content-type"] == "application/json")
        #expect(String(data: parsed.body, encoding: .utf8) == json)
    }

    @Test("Rejects malformed HTTP response without header separator")
    func parseHTTPResponseRejectsMalformed() {
        #expect(throws: UnitHTTPTransportError.malformedResponse) {
            try UnitHTTPTransport.parseHTTPResponse(Data("HTTP/1.1 200 OK\r\n".utf8))
        }
    }

    @Test("Detects complete HTTP body via Content-Length before EOF")
    func detectsEarlyContentLengthCompletion() {
        let body = "{\"result\":0}"
        let partial = "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n{\"result"
        let complete = "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"

        #expect(UnitHTTPTransport.hasCompleteHTTPBody(Data(partial.utf8)) == false)
        #expect(UnitHTTPTransport.hasCompleteHTTPBody(Data(complete.utf8)) == true)
    }

    @Test("End-to-end NWListener loopback verifies ConnectionSession retention and early Content-Length completion")
    func loopbackNWListenerEndToEnd() async throws {
        let queue = DispatchQueue(label: "io.github.kepz62.polarbar.test-loopback")
        let listener = try NWListener(using: .tcp, on: .any)
        defer { listener.cancel() }

        final class ServerState: @unchecked Sendable {
            var activeConnection: NWConnection?
            var receivedRequest: Data = Data()
            var portContinuation: CheckedContinuation<UInt16, Error>?
        }
        let serverState = ServerState()
        let expectedJSON = "{\"command\":\"getDeviceInfo\",\"apiVer\":\"1.0\",\"result\":0,\"contents\":{\"airconId\":\"aabbccddeeff\"}}"

        let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
            serverState.portContinuation = continuation

            listener.newConnectionHandler = { conn in
                serverState.activeConnection = conn
                conn.start(queue: queue)

                func readRequest() {
                    conn.receive(minimumIncompleteLength: 1, maximumLength: 16384) { data, _, _, _ in
                        if let data {
                            serverState.receivedRequest.append(data)
                        }
                        if UnitHTTPTransport.hasCompleteHTTPBody(serverState.receivedRequest) {
                            let responseStr = [
                                "HTTP/1.1 200 OK",
                                "Content-Type: application/json",
                                "Content-Length: \(expectedJSON.utf8.count)",
                                "Connection: close",
                                "",
                                expectedJSON
                            ].joined(separator: "\r\n")
                            conn.send(content: Data(responseStr.utf8), completion: .contentProcessed { _ in })
                        } else {
                            readRequest()
                        }
                    }
                }
                readRequest()
            }

            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if let boundPort = listener.port?.rawValue, let cont = serverState.portContinuation {
                        serverState.portContinuation = nil
                        cont.resume(returning: boundPort)
                    }
                case .failed(let error):
                    if let cont = serverState.portContinuation {
                        serverState.portContinuation = nil
                        cont.resume(throwing: error)
                    }
                default:
                    break
                }
            }

            listener.start(queue: queue)
        }

        let requestPayload = Data("{\"apiVer\":\"1.0\",\"command\":\"getDeviceInfo\",\"contents\":{}}".utf8)
        let testLogger = DiagnosticLogger(enableFileLogging: false)
        let transport = UnitHTTPTransport(connectTimeoutSeconds: 3.0, readTimeoutSeconds: 3.0, logger: testLogger)
        let (responseData, usedScheme) = try await transport.send(
            host: "127.0.0.1",
            port: Int(port),
            scheme: "http",
            command: "getDeviceInfo",
            body: requestPayload
        )

        #expect(usedScheme == "http")
        let decoded = try JSONDecoder().decode(UnitCommandResponse<DeviceInfoContents>.self, from: responseData)
        #expect(decoded.result == 0)
        #expect(decoded.contents?.airconId == "aabbccddeeff")
    }

    @Test("ECONNREFUSED fast-fails and retries after 500 ms, succeeding on attempt 2 in under 1.5 s")
    func econnrefusedRetriesAndRecovers() async throws {
        let targetPort = try allocateUnusedLoopbackPort()
        let device = SimulatedACDevice(airconId: "aabbccddeeff")

        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        let serverListener = try NWListener(using: params, on: NWEndpoint.Port(rawValue: targetPort)!)
        defer { serverListener.cancel() }

        let serverQueue = DispatchQueue(label: "io.github.kepz62.polarbar.test-retry-server")
        serverListener.newConnectionHandler = { conn in
            conn.start(queue: serverQueue)
            var buf = Data()
            func readLoop() {
                conn.receive(minimumIncompleteLength: 1, maximumLength: 16384) { data, _, isComplete, _ in
                    if let data { buf.append(data) }
                    if UnitHTTPTransport.hasCompleteHTTPBody(buf) || isComplete {
                        let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
                        let body = buf.range(of: sep).map { Data(buf[$0.upperBound...]) } ?? Data()
                        Task {
                            do {
                                let json = try await device.handleHTTPRequest(command: "getDeviceInfo", body: body)
                                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(json.count)\r\nConnection: close\r\n\r\n"
                                var out = Data(resp.utf8)
                                out.append(json)
                                conn.send(content: out, completion: .contentProcessed { _ in conn.cancel() })
                            } catch {
                                conn.cancel()
                            }
                        }
                    } else {
                        readLoop()
                    }
                }
            }
            readLoop()
        }

        // Start listening 180 ms later (during UnitHTTPTransport's 500 ms retry window after attempt 1 hits ECONNREFUSED).
        let starterTask = Task {
            try await Task.sleep(for: .milliseconds(180))
            serverListener.start(queue: serverQueue)
        }
        defer { starterTask.cancel() }

        let testLogger = DiagnosticLogger(enableFileLogging: false)
        let transport = UnitHTTPTransport(connectTimeoutSeconds: 4.0, readTimeoutSeconds: 4.0, logger: testLogger)
        let start = ContinuousClock.now
        let (data, _) = try await transport.send(
            host: "127.0.0.1",
            port: Int(targetPort),
            scheme: "http",
            command: "getDeviceInfo",
            body: Data("{\"apiVer\":\"1.0\",\"command\":\"getDeviceInfo\",\"contents\":{}}".utf8)
        )
        let elapsed = ContinuousClock.now - start

        #expect(elapsed < .milliseconds(1500))
        let decoded = try JSONDecoder().decode(UnitCommandResponse<DeviceInfoContents>.self, from: data)
        #expect(decoded.contents?.airconId == "aabbccddeeff")
    }

    @Test("Closed port ECONNREFUSED fails with connectionRefused in under 1.5 s without waiting 6 s connect timeout")
    func closedPortFastFails() async throws {
        let unusedPort = try allocateUnusedLoopbackPort()

        let testLogger = DiagnosticLogger(enableFileLogging: false)
        let transport = UnitHTTPTransport(connectTimeoutSeconds: 6.0, readTimeoutSeconds: 4.0, logger: testLogger)
        let start = ContinuousClock.now

        await #expect(throws: UnitHTTPTransportError.connectionRefused) {
            _ = try await transport.send(
                host: "127.0.0.1",
                port: Int(unusedPort),
                scheme: "http",
                command: "getDeviceInfo",
                body: Data("{}".utf8)
            )
        }
        let elapsed = ContinuousClock.now - start
        #expect(elapsed < .milliseconds(1500))
    }

    @Test("HTTPS rejects plain HTTP peer with tlsError and never silently downgrades to HTTP (H-2)")
    func httpsNeverDowngradesToHttpOnTLSError() async throws {
        let device = SimulatedACDevice(airconId: "aabbccddeeff")
        let server = LoopbackACServer(device: device)
        let port = try await server.start()
        defer { server.stop() }

        let testLogger = DiagnosticLogger(enableFileLogging: false)
        let transport = UnitHTTPTransport(connectTimeoutSeconds: 3.0, readTimeoutSeconds: 3.0, logger: testLogger)
        do {
            _ = try await transport.send(
                host: "127.0.0.1",
                port: Int(port),
                scheme: "https",
                command: "getDeviceInfo",
                body: Data("{\"apiVer\":\"1.0\",\"command\":\"getDeviceInfo\",\"contents\":{}}".utf8)
            )
            Issue.record("Expected HTTPS send to plain HTTP peer to throw .tlsError")
        } catch let error as UnitHTTPTransportError {
            if case .tlsError = error {
                // Expected fail-closed behavior.
            } else {
                Issue.record("Expected .tlsError, got \(error)")
            }
        }
        let commands = await device.receivedCommands
        #expect(commands.isEmpty)
    }
}
