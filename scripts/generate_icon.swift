#!/usr/bin/env swift
// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// generate_icon.swift — Pure CoreGraphics Vector Icon Generator for PolarBar
//
// Renders `Resources/AppIcon.icns` (and `.github/assets/app-icon.png` for
// README display) across all macOS iconset resolutions using
// 100% original vector paths (zero Apple SF Symbols) and strips all ancillary
// PNG text/timestamp/EXIF chunks (`tEXt`, `zTXt`, `iTXt`, `tIME`, `eXIf`)
// before invoking `iconutil` so zero host metadata is embedded.
// ============================================================================

import AppKit
import Foundation

struct IconSpec {
    let filename: String
    let pixels: Int
}

let specs: [IconSpec] = [
    IconSpec(filename: "icon_16x16.png", pixels: 16),
    IconSpec(filename: "icon_16x16@2x.png", pixels: 32),
    IconSpec(filename: "icon_32x32.png", pixels: 32),
    IconSpec(filename: "icon_32x32@2x.png", pixels: 64),
    IconSpec(filename: "icon_128x128.png", pixels: 128),
    IconSpec(filename: "icon_128x128@2x.png", pixels: 256),
    IconSpec(filename: "icon_256x256.png", pixels: 256),
    IconSpec(filename: "icon_256x256@2x.png", pixels: 512),
    IconSpec(filename: "icon_512x512.png", pixels: 512),
    IconSpec(filename: "icon_512x512@2x.png", pixels: 1024)
]

func color(hex: UInt32, alpha: CGFloat = 1.0) -> NSColor {
    let r = CGFloat((hex >> 16) & 0xFF) / 255.0
    let g = CGFloat((hex >> 8) & 0xFF) / 255.0
    let b = CGFloat(hex & 0xFF) / 255.0
    return NSColor(srgbRed: r, green: g, blue: b, alpha: alpha)
}

/// Removes ancillary text, timestamp, and EXIF chunks from a PNG byte stream.
func stripAncillaryPNGMetadata(_ png: Data) throws -> Data {
    let signature: [UInt8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
    guard png.count > 8, Array(png.prefix(8)) == signature else {
        throw NSError(domain: "GenerateIcon", code: 10, userInfo: [NSLocalizedDescriptionKey: "Invalid PNG signature"])
    }
    let forbiddenTypes: Set<String> = ["tEXt", "zTXt", "iTXt", "tIME", "eXIf"]
    var out = Data(signature)
    var offset = 8
    while offset + 12 <= png.count {
        let lenBytes = png[offset..<(offset + 4)]
        let length = lenBytes.reduce(0) { ($0 << 8) | Int($1) }
        let typeData = png[(offset + 4)..<(offset + 8)]
        let chunkType = String(data: typeData, encoding: .ascii) ?? ""
        let totalChunkLen = 12 + length
        guard length >= 0, offset + totalChunkLen <= png.count else {
            throw NSError(domain: "GenerateIcon", code: 11, userInfo: [NSLocalizedDescriptionKey: "Truncated PNG chunk"])
        }
        if !forbiddenTypes.contains(chunkType) {
            out.append(png[offset..<(offset + totalChunkLen)])
        }
        offset += totalChunkLen
        if chunkType == "IEND" {
            break
        }
    }
    return out
}

func renderIconPNG(pixels: Int) throws -> Data {
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixels,
        pixelsHigh: pixels,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .calibratedRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else {
        throw NSError(domain: "GenerateIcon", code: 1, userInfo: [NSLocalizedDescriptionKey: "Failed to create NSBitmapImageRep"])
    }
    rep.size = NSSize(width: pixels, height: pixels)

    guard let context = NSGraphicsContext(bitmapImageRep: rep) else {
        throw NSError(domain: "GenerateIcon", code: 2, userInfo: [NSLocalizedDescriptionKey: "Failed to create NSGraphicsContext"])
    }

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = context
    context.imageInterpolation = .high
    defer { NSGraphicsContext.restoreGraphicsState() }

    let s = CGFloat(pixels)
    NSColor.clear.setFill()
    NSRect(x: 0, y: 0, width: s, height: s).fill()

    // Apple HIG macOS squircle metrics (~9.765% outer margin, 22.4% corner radius)
    let margin = s * 0.09765
    let tileW = s - margin * 2.0
    let tileRect = NSRect(x: margin, y: margin, width: tileW, height: tileW)
    let cornerR = tileW * 0.224
    let squircle = NSBezierPath(roundedRect: tileRect, xRadius: cornerR, yRadius: cornerR)

    // Soft outer tile shadow
    NSGraphicsContext.saveGraphicsState()
    let tileShadow = NSShadow()
    tileShadow.shadowColor = NSColor.black.withAlphaComponent(0.28)
    tileShadow.shadowOffset = NSSize(width: 0, height: -s * 0.018)
    tileShadow.shadowBlurRadius = s * 0.035
    tileShadow.set()
    color(hex: 0x0B2545).setFill()
    squircle.fill()
    NSGraphicsContext.restoreGraphicsState()

    // Clip all interior artwork to the squircle
    NSGraphicsContext.saveGraphicsState()
    squircle.addClip()

    // Arctic twilight-to-glacier diagonal gradient
    let bgGradient = NSGradient(colorsAndLocations:
        (color(hex: 0x38BDF8), 0.0),
        (color(hex: 0x0284C7), 0.46),
        (color(hex: 0x0B1F3A), 1.0)
    )
    bgGradient?.draw(in: tileRect, angle: -55.0)

    // Subtle aurora frost glow arc in upper center
    let glowR = tileW * 0.72
    let glowRect = NSRect(
        x: tileRect.midX - glowR * 0.5,
        y: tileRect.maxY - glowR * 0.62,
        width: glowR,
        height: glowR
    )
    let glowGrad = NSGradient(colorsAndLocations:
        (color(hex: 0xBAE6FD, alpha: 0.26), 0.0),
        (color(hex: 0xBAE6FD, alpha: 0.0), 1.0)
    )
    glowGrad?.draw(in: NSBezierPath(ovalIn: glowRect), relativeCenterPosition: .zero)

    // ========================================================================
    // 1. Upper Artwork: Sleek Wall-Mounted Split-AC Bar ("PolarBar")
    // ========================================================================
    let acW = tileW * 0.68
    let acH = tileW * 0.19
    let acX = tileRect.midX - acW * 0.5
    let acY = tileRect.minY + tileW * 0.68
    let acRect = NSRect(x: acX, y: acY, width: acW, height: acH)
    let acPath = NSBezierPath(roundedRect: acRect, xRadius: acH * 0.34, yRadius: acH * 0.34)

    NSGraphicsContext.saveGraphicsState()
    let acShadow = NSShadow()
    acShadow.shadowColor = NSColor.black.withAlphaComponent(0.22)
    acShadow.shadowOffset = NSSize(width: 0, height: -s * 0.012)
    acShadow.shadowBlurRadius = s * 0.022
    acShadow.set()
    color(hex: 0xF8FAFC).setFill()
    acPath.fill()
    NSGraphicsContext.restoreGraphicsState()

    // Subtle ice-blue lower bevel on AC body
    let acBodyGrad = NSGradient(colorsAndLocations:
        (color(hex: 0xFFFFFF), 0.0),
        (color(hex: 0xE0F2FE), 1.0)
    )
    acBodyGrad?.draw(in: acPath, angle: -90.0)

    // Recessed horizontal louver outlet slot along the bottom of the AC bar
    let slotW = acW * 0.80
    let slotH = max(1.5, acH * 0.19)
    let slotRect = NSRect(
        x: tileRect.midX - slotW * 0.5,
        y: acRect.minY + acH * 0.17,
        width: slotW,
        height: slotH
    )
    let slotPath = NSBezierPath(roundedRect: slotRect, xRadius: slotH * 0.5, yRadius: slotH * 0.5)
    color(hex: 0x0369A1, alpha: 0.78).setFill()
    slotPath.fill()

    // Tiny emerald/cyan status indicator pill on the right face of the AC bar
    let ledD = max(1.5, acH * 0.18)
    let ledRect = NSRect(
        x: acRect.maxX - acW * 0.13,
        y: acRect.midY + acH * 0.08,
        width: ledD,
        height: ledD
    )
    color(hex: 0x10B981).setFill()
    NSBezierPath(ovalIn: ledRect).fill()

    // ========================================================================
    // 2. Middle Artwork: Three Crisp Frosty Breeze Waves Flowing Downward
    // ========================================================================
    let waveStroke = max(1.2, s * 0.020)
    let waveTopY = acRect.minY - tileW * 0.028
    let waveBotY = tileRect.minY + tileW * 0.47
    let waveOffsets: [(dx: CGFloat, sway: CGFloat, alpha: CGFloat)] = [
        (-tileW * 0.16, -tileW * 0.045, 0.78),
        (0.0,            tileW * 0.040, 0.92),
        ( tileW * 0.16,  tileW * 0.045, 0.78)
    ]
    for w in waveOffsets {
        let path = NSBezierPath()
        let startX = tileRect.midX + w.dx * 0.82
        let endX = tileRect.midX + w.dx * 1.12
        let midY = (waveTopY + waveBotY) * 0.5
        path.move(to: NSPoint(x: startX, y: waveTopY))
        path.curve(
            to: NSPoint(x: endX, y: waveBotY),
            controlPoint1: NSPoint(x: startX + w.sway, y: midY + (waveTopY - waveBotY) * 0.18),
            controlPoint2: NSPoint(x: endX - w.sway, y: midY - (waveTopY - waveBotY) * 0.18)
        )
        path.lineWidth = waveStroke
        path.lineCapStyle = .round
        color(hex: 0xE0F2FE, alpha: w.alpha).setStroke()
        path.stroke()
    }

    // ========================================================================
    // 3. Lower Artwork: Friendly Minimalist Vector Polar Bear Peeking Up
    // ========================================================================
    let bearCenterX = tileRect.midX
    let headW = tileW * 0.54
    let headH = tileW * 0.44
    let headRect = NSRect(
        x: bearCenterX - headW * 0.5,
        y: tileRect.minY - headH * 0.20,
        width: headW,
        height: headH
    )

    // Rounded polar bear ears (left & right), drawn before head dome so inner ears tuck naturally behind forehead
    let earD = tileW * 0.165
    let innerEarD = earD * 0.56
    let earY = headRect.maxY - earD * 0.44
    let earOffsetX = headW * 0.37

    NSGraphicsContext.saveGraphicsState()
    let bearShadow = NSShadow()
    bearShadow.shadowColor = NSColor.black.withAlphaComponent(0.24)
    bearShadow.shadowOffset = NSSize(width: 0, height: s * 0.008)
    bearShadow.shadowBlurRadius = s * 0.024
    bearShadow.set()

    for sign in [-1.0, 1.0] as [CGFloat] {
        let cx = bearCenterX + sign * earOffsetX
        let earRect = NSRect(x: cx - earD * 0.5, y: earY - earD * 0.5, width: earD, height: earD)
        color(hex: 0xF8FAFC).setFill()
        NSBezierPath(ovalIn: earRect).fill()
    }
    NSGraphicsContext.restoreGraphicsState()

    for sign in [-1.0, 1.0] as [CGFloat] {
        let cx = bearCenterX + sign * earOffsetX
        let innerRect = NSRect(x: cx - innerEarD * 0.5, y: earY - innerEarD * 0.5, width: innerEarD, height: innerEarD)
        color(hex: 0xBAE6FD).setFill()
        NSBezierPath(ovalIn: innerRect).fill()
    }

    // Bear head dome (masks lower half of ears cleanly)
    NSGraphicsContext.saveGraphicsState()
    bearShadow.set()
    let headPath = NSBezierPath(ovalIn: headRect)
    color(hex: 0xFFFFFF).setFill()
    headPath.fill()
    NSGraphicsContext.restoreGraphicsState()

    // Soft glacial shading on bear head
    let headGrad = NSGradient(colorsAndLocations:
        (color(hex: 0xFFFFFF), 0.0),
        (color(hex: 0xE2E8F0), 1.0)
    )
    headGrad?.draw(in: headPath, angle: -90.0)

    // Ice-tinted snout muzzle oval
    let muzzleW = headW * 0.38
    let muzzleH = headH * 0.34
    let muzzleRect = NSRect(
        x: bearCenterX - muzzleW * 0.5,
        y: headRect.minY + headH * 0.24,
        width: muzzleW,
        height: muzzleH
    )
    color(hex: 0xE0F2FE).setFill()
    NSBezierPath(ovalIn: muzzleRect).fill()

    // Rounded dark navy nose
    let noseW = muzzleW * 0.42
    let noseH = muzzleH * 0.36
    let noseRect = NSRect(
        x: bearCenterX - noseW * 0.5,
        y: muzzleRect.maxY - noseH * 1.25,
        width: noseW,
        height: noseH
    )
    color(hex: 0x0F172A).setFill()
    NSBezierPath(roundedRect: noseRect, xRadius: noseH * 0.48, yRadius: noseH * 0.48).fill()

    // Happy relaxed closed eyes enjoying the cool air (only drawn above 24 px so 16x16 stays crisp)
    if pixels >= 32 {
        let eyeSpanW = headW * 0.11
        let eyeY = headRect.minY + headH * 0.60
        let eyeOffsetX = headW * 0.20
        let eyeLineW = max(1.2, s * 0.016)
        for sign in [-1.0, 1.0] as [CGFloat] {
            let cx = bearCenterX + sign * eyeOffsetX
            let eye = NSBezierPath()
            eye.move(to: NSPoint(x: cx - eyeSpanW * 0.5, y: eyeY))
            eye.curve(
                to: NSPoint(x: cx + eyeSpanW * 0.5, y: eyeY),
                controlPoint1: NSPoint(x: cx - eyeSpanW * 0.22, y: eyeY + eyeSpanW * 0.48),
                controlPoint2: NSPoint(x: cx + eyeSpanW * 0.22, y: eyeY + eyeSpanW * 0.48)
            )
            eye.lineWidth = eyeLineW
            eye.lineCapStyle = .round
            color(hex: 0x0F172A).setStroke()
            eye.stroke()
        }
    } else {
        // Crisp dot eyes at 16x16 so facial expression remains legible at menu/Finder tiny sizes
        let dotD = max(1.4, headW * 0.09)
        let eyeY = headRect.minY + headH * 0.60
        let eyeOffsetX = headW * 0.20
        for sign in [-1.0, 1.0] as [CGFloat] {
            let cx = bearCenterX + sign * eyeOffsetX
            color(hex: 0x0F172A).setFill()
            NSBezierPath(ovalIn: NSRect(x: cx - dotD * 0.5, y: eyeY - dotD * 0.5, width: dotD, height: dotD)).fill()
        }
    }

    // Crisp glass rim highlight inside the squircle border
    let insetHalf = max(0.5, s * 0.008)
    let highlightRect = tileRect.insetBy(dx: insetHalf, dy: insetHalf)
    let highlightPath = NSBezierPath(
        roundedRect: highlightRect,
        xRadius: max(1.0, cornerR - insetHalf),
        yRadius: max(1.0, cornerR - insetHalf)
    )
    highlightPath.lineWidth = max(1.0, s * 0.012)
    NSColor.white.withAlphaComponent(0.24).setStroke()
    highlightPath.stroke()

    NSGraphicsContext.restoreGraphicsState()

    guard let rawPNG = rep.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "GenerateIcon", code: 4, userInfo: [NSLocalizedDescriptionKey: "Failed to encode PNG"])
    }
    return try stripAncillaryPNGMetadata(rawPNG)
}

let scriptURL = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
let repoRoot = scriptURL.deletingLastPathComponent().deletingLastPathComponent()
let resourcesDir = repoRoot.appendingPathComponent("Resources", isDirectory: true)
let outputICNS = resourcesDir.appendingPathComponent("AppIcon.icns", isDirectory: false)
let githubAssetsDir = repoRoot
    .appendingPathComponent(".github", isDirectory: true)
    .appendingPathComponent("assets", isDirectory: true)
let outputReadmePNG = githubAssetsDir.appendingPathComponent("app-icon.png", isDirectory: false)

let fileManager = FileManager.default
try fileManager.createDirectory(at: resourcesDir, withIntermediateDirectories: true)
try fileManager.createDirectory(at: githubAssetsDir, withIntermediateDirectories: true)

let tempIconset = fileManager.temporaryDirectory
    .appendingPathComponent("PolarBarAppIcon-\(UUID().uuidString).iconset", isDirectory: true)
try fileManager.createDirectory(at: tempIconset, withIntermediateDirectories: true)
defer { try? fileManager.removeItem(at: tempIconset) }

for spec in specs {
    let png = try renderIconPNG(pixels: spec.pixels)
    try png.write(to: tempIconset.appendingPathComponent(spec.filename))
}

let process = Process()
process.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
process.arguments = ["-c", "icns", tempIconset.path, "-o", outputICNS.path]
try process.run()
process.waitUntilExit()

if process.terminationStatus != 0 {
    fputs("iconutil exited with status \(process.terminationStatus)\n", stderr)
    exit(process.terminationStatus)
}

/// Post-processes the compiled `.icns` container because `iconutil` re-encodes
/// PNG payloads with `eXIf` chunks and appends an `NSKeyedArchiver` `info` block.
func stripICNSMetadata(_ icns: Data) throws -> Data {
    guard icns.count >= 8, String(data: icns.prefix(4), encoding: .ascii) == "icns" else {
        throw NSError(domain: "GenerateIcon", code: 20, userInfo: [NSLocalizedDescriptionKey: "Invalid ICNS magic"])
    }
    let pngMagic: [UInt8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
    var body = Data()
    var pos = 8
    while pos + 8 <= icns.count {
        let typeBytes = icns[pos..<(pos + 4)]
        let ostype = String(data: typeBytes, encoding: .isoLatin1) ?? ""
        let elemLen = icns[(pos + 4)..<(pos + 8)].reduce(0) { ($0 << 8) | Int($1) }
        guard elemLen >= 8, pos + elemLen <= icns.count else {
            throw NSError(domain: "GenerateIcon", code: 21, userInfo: [NSLocalizedDescriptionKey: "Malformed ICNS element"])
        }
        if ostype != "info" && ostype != "TOC " {
            var payload = Data(icns[(pos + 8)..<(pos + elemLen)])
            if payload.count > 8, Array(payload.prefix(8)) == pngMagic {
                payload = try stripAncillaryPNGMetadata(payload)
            }
            let newElemLen = UInt32(8 + payload.count).bigEndian
            body.append(typeBytes)
            withUnsafeBytes(of: newElemLen) { body.append(contentsOf: $0) }
            body.append(payload)
        }
        pos += elemLen
    }
    var out = Data("icns".utf8)
    let totalLen = UInt32(8 + body.count).bigEndian
    withUnsafeBytes(of: totalLen) { out.append(contentsOf: $0) }
    out.append(body)
    return out
}

let rawICNS = try Data(contentsOf: outputICNS)
let scrubbedICNS = try stripICNSMetadata(rawICNS)
try scrubbedICNS.write(to: outputICNS, options: .atomic)

guard let verifyImg = NSImage(contentsOf: outputICNS), !verifyImg.representations.isEmpty else {
    fputs("Error: Scrubbed AppIcon.icns failed NSImage validation\n", stderr)
    exit(1)
}

let readmePNG = try renderIconPNG(pixels: 256)
try readmePNG.write(to: outputReadmePNG, options: .atomic)

print("Generated metadata-clean \(outputICNS.path) (\(verifyImg.representations.count) representations) and \(outputReadmePNG.path)")
