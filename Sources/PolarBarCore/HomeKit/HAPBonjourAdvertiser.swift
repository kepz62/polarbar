// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// HAPBonjourAdvertiser.swift — Hardened `<dnssd.h>` `_hap._tcp` Advertiser
//
// Advertises the HomeKit Bridge over Bonjour (`_hap._tcp`) strictly using
// Apple `<dnssd.h>` (`DNSServiceRegister` / `DNSServiceUpdateRecord`) on a
// dedicated serial dispatch queue (``):
//   - Always defers `DNSServiceRefDeallocate` via `queue.async` (including
//     inside `DNSServiceRegisterReply` error callbacks) so C stack unwinding
//     never races Swift ARC deallocation.
//   - Publishes standard HAP TXT keys (`c#`, `ff=0`, `id`, `md="PolarBar Bridge"`,
//     `pv=1.1`, `s#=1`, `sf`, `ci=2`, `sh`).
// ============================================================================

import dnssd
import Foundation

/// Serial `<dnssd.h>` Bonjour advertiser for `_hap._tcp`.
public final class HAPBonjourAdvertiser: @unchecked Sendable {
    public static let serviceType = "_hap._tcp"
    public static let modelName = "PolarBar Bridge"

    fileprivate final class RegistrationBox: @unchecked Sendable {
        var serviceRef: DNSServiceRef?
        var active = true
        var unmanagedReleased = false
        weak var owner: HAPBonjourAdvertiser?
        let queue: DispatchQueue

        init(owner: HAPBonjourAdvertiser, queue: DispatchQueue) {
            self.owner = owner
            self.queue = queue
        }

        func releaseUnmanagedOnce() {
            guard !unmanagedReleased else { return }
            unmanagedReleased = true
            Unmanaged.passUnretained(self).release()
        }
    }

    private struct Config: Equatable {
        let port: UInt16
        let bridgeDeviceID: String
        let configurationNumber: UInt16
        let isPaired: Bool
        let setupHash: String
    }

    private let queue = DispatchQueue(label: "io.github.kepz62.polarbar.hap-bonjour")
    private let lock = NSLock()
    private var currentBox: RegistrationBox?
    private var desiredConfig: Config?
    private var generation: UInt64 = 0

    internal var isAdvertising: Bool {
        lock.withLock { desiredConfig != nil || currentBox != nil }
    }

    internal func flushQueueForTesting() {
        queue.sync {}
    }

    public init() {}

    deinit {
        stop()
    }

    /// Registers `_hap._tcp` on `port` with the provided HAP TXT fields (`` generation-fenced).
    public func start(
        port: UInt16,
        bridgeDeviceID: String,
        configurationNumber: UInt16,
        isPaired: Bool,
        setupHash: String
    ) {
        let config = Config(
            port: port,
            bridgeDeviceID: bridgeDeviceID,
            configurationNumber: configurationNumber,
            isPaired: isPaired,
            setupHash: setupHash
        )
        let txtData = Self.encodeTXTRecord(
            bridgeDeviceID: bridgeDeviceID,
            configurationNumber: configurationNumber,
            isPaired: isPaired,
            setupHash: setupHash
        )

        let (myGen, previousBox) = lock.withLock { () -> (UInt64, RegistrationBox?) in
            desiredConfig = config
            generation &+= 1
            let prev = currentBox
            currentBox = nil
            return (generation, prev)
        }

        queue.async { [weak self] in
            if let previousBox {
                Self.teardownOnQueue(previousBox)
            }
            guard let self else { return }
            let stillDesired = self.lock.withLock {
                self.generation == myGen && self.desiredConfig == config
            }
            guard stillDesired else { return }

            let box = RegistrationBox(owner: self, queue: self.queue)
            var sdRef: DNSServiceRef?
            let rawPtr = Unmanaged.passRetained(box).toOpaque()

            let err = txtData.withUnsafeBytes { txtBuf -> DNSServiceErrorType in
                DNSServiceRegister(
                    &sdRef,
                    0,
                    0,
                    Self.modelName,
                    Self.serviceType,
                    nil,
                    nil,
                    port.bigEndian,
                    UInt16(txtBuf.count),
                    txtBuf.baseAddress,
                    hapDNSServiceRegisterReply,
                    rawPtr
                )
            }

            if err == kDNSServiceErr_NoError, let sdRef {
                box.serviceRef = sdRef
                if DNSServiceSetDispatchQueue(sdRef, self.queue) == kDNSServiceErr_NoError {
                    let committed = self.lock.withLock { () -> Bool in
                        guard self.generation == myGen, self.desiredConfig == config else {
                            return false
                        }
                        self.currentBox = box
                        return true
                    }
                    if committed {
                        return
                    }
                }
                box.active = false
                box.serviceRef = nil
                DNSServiceRefDeallocate(sdRef)
            } else {
                box.active = false
            }
            box.releaseUnmanagedOnce()
        }
    }

    /// Updates live TXT record (`c#`, `sf`, `sh`) without dropping the Bonjour registration.
    public func updateTXT(
        bridgeDeviceID: String,
        configurationNumber: UInt16,
        isPaired: Bool,
        setupHash: String
    ) {
        let txtData = Self.encodeTXTRecord(
            bridgeDeviceID: bridgeDeviceID,
            configurationNumber: configurationNumber,
            isPaired: isPaired,
            setupHash: setupHash
        )
        queue.async { [weak self] in
            guard let self else { return }
            let action = self.lock.withLock { () -> (box: RegistrationBox?, restartPort: UInt16?) in
                guard let oldDesired = self.desiredConfig else { return (nil, nil) }
                let updated = Config(
                    port: oldDesired.port,
                    bridgeDeviceID: bridgeDeviceID,
                    configurationNumber: configurationNumber,
                    isPaired: isPaired,
                    setupHash: setupHash
                )
                self.desiredConfig = updated
                if let box = self.currentBox, box.active, box.serviceRef != nil {
                    return (box, nil)
                }
                return (nil, updated.port)
            }
            if let restartPort = action.restartPort {
                self.start(
                    port: restartPort,
                    bridgeDeviceID: bridgeDeviceID,
                    configurationNumber: configurationNumber,
                    isPaired: isPaired,
                    setupHash: setupHash
                )
                return
            }
            guard let box = action.box, box.active, let sdRef = box.serviceRef else { return }
            _ = txtData.withUnsafeBytes { txtBuf in
                DNSServiceUpdateRecord(
                    sdRef,
                    nil,
                    0,
                    UInt16(txtBuf.count),
                    txtBuf.baseAddress,
                    0
                )
            }
        }
    }

    /// Stops Bonjour advertising and defers `DNSServiceRefDeallocate` cleanly on `queue` (``, ``).
    public func stop() {
        let box = lock.withLock { () -> RegistrationBox? in
            desiredConfig = nil
            generation &+= 1
            let existing = currentBox
            currentBox = nil
            return existing
        }
        guard let box else { return }
        queue.async {
            Self.teardownOnQueue(box)
        }
    }

    private static func teardownOnQueue(_ box: RegistrationBox) {
        box.active = false
        if let sdRef = box.serviceRef {
            box.serviceRef = nil
            DNSServiceRefDeallocate(sdRef)
        }
        box.releaseUnmanagedOnce()
    }

    /// Encodes a DNS TXT record (`[len][key=value]...`) for `_hap._tcp`.
    public static func encodeTXTRecord(
        bridgeDeviceID: String,
        configurationNumber: UInt16,
        isPaired: Bool,
        setupHash: String
    ) -> Data {
        let pairs: [(String, String)] = [
            ("c#", "\(configurationNumber)"),
            ("ff", "0"),
            ("id", bridgeDeviceID),
            ("md", modelName),
            ("pv", "1.1"),
            ("s#", "1"),
            ("sf", isPaired ? "0" : "1"),
            ("ci", "2"),
            ("sh", setupHash)
        ]
        var data = Data()
        for (k, v) in pairs {
            let entry = Data("\(k)=\(v)".utf8)
            guard entry.count <= 255 else { continue }
            data.append(UInt8(entry.count))
            data.append(entry)
        }
        return data
    }

    fileprivate static func handleRegisterCallback(
        box: RegistrationBox,
        errorCode: DNSServiceErrorType
    ) {
        guard errorCode != kDNSServiceErr_NoError else { return }
        // Defer deallocation asynchronously outside C callback frame (``).
        box.queue.async {
            box.owner?.lock.withLock {
                if box.owner?.currentBox === box {
                    box.owner?.currentBox = nil
                }
            }
            Self.teardownOnQueue(box)
        }
    }
}

private func hapDNSServiceRegisterReply(
    _ sdRef: DNSServiceRef?,
    _ flags: DNSServiceFlags,
    _ errorCode: DNSServiceErrorType,
    _ name: UnsafePointer<CChar>?,
    _ regtype: UnsafePointer<CChar>?,
    _ domain: UnsafePointer<CChar>?,
    _ context: UnsafeMutableRawPointer?
) {
    _ = (sdRef, flags, name, regtype, domain)
    guard let context else { return }
    let regBox = Unmanaged<HAPBonjourAdvertiser.RegistrationBox>.fromOpaque(context).takeUnretainedValue()
    HAPBonjourAdvertiser.handleRegisterCallback(box: regBox, errorCode: errorCode)
}
