# Contributing to PolarBar

Thank you for your interest in contributing to **PolarBar**!

> [!NOTE]
> PolarBar is an independent personal hobby project maintained on a best-effort basis without commercial backing, warranty, or guaranteed review SLAs.

## Before You Start

1. **Read [`AGENTS.md`](AGENTS.md) first.** All human and AI-assisted pull requests must strictly follow the architectural, physical-HVAC safety, zero-PII, and security invariants documented there:
   - Keep all vendor/protocol-specific wire logic encapsulated inside `Sources/PolarBarCore/Connectors/<ConnectorName>/` behind `ACDeviceConnector` and `ACUnitSessionProtocol`.
   - Never bypass `ConservativeClimateController`, per-unit single-flight request spacing, Multi-Split opposing-cycle dwell/re-poll interlocks, or the 4-slot pairing safeguards.
   - Never weaken `#if DEBUG` zero-log Release gating or the first-launch risk disclaimer gate (`enforceRiskDisclaimer: true`).
2. **Never include personal network data or real device credentials.**
   - Scrub all real LAN IP addresses, MAC addresses / `airconId`s, `operatorId`s, `deviceId`s, HomeKit setup codes, and macOS `/Users/<name>` paths from issues, logs, and pull requests.
   - Use **RFC 5737 TEST-NET** addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and synthetic hex identifiers (`aabbccddeeff`) in all tests and examples.
3. **Preserve zero external Swift package dependencies.** PolarBar builds exclusively against Apple's native macOS 14+ system frameworks (`SwiftUI`, `AppKit`, `Network`, `Security`, `CryptoKit`, `CoreImage`, `IOKit`).

## Development & Verification Checklist

Run all four checks locally on macOS 14+ before opening a pull request:

```bash
swift build                      # Debug compilation
swift build -c release           # Zero-log Release compilation
swift test                       # Full unit, emulator, crypto & hygiene suite
./scripts/build_app.sh           # App bundle packaging & codesign verification
```

If you add or modify any user-facing GUI localization key, update all 6 tables (`deFallback`, `enFallback`, and `jaFallback` in `Sources/PolarBarCore/Localization/L10n.swift` plus `Resources/{de,en,ja}.lproj/Localizable.strings`) so `JapaneseLocalizationAndParityTests` passes.

## Adding a New AC Device Connector

Contributions extending `LocalRACConnector` across untested firmware revisions (`modelNr` variants) or adding new clean-room local-LAN `ACDeviceConnector` implementations are especially welcome:

- Place connector code under `Sources/PolarBarCore/Connectors/<ConnectorName>/`.
- Expose hardware capabilities through `ACUnitCapabilities` so UI controls and safety planners adapt automatically without view-layer branching.
- Add deterministic conformance and protocol-emulator tests under `Tests/PolarBarCoreTests/`.

## Licensing (Inbound = Outbound)

Pursuant to Section 5 of the [Apache License, Version 2.0](LICENSE), any contribution intentionally submitted for inclusion in PolarBar is licensed under the terms and conditions of the Apache License, Version 2.0, without any additional terms or conditions, and must carry `// SPDX-License-Identifier: Apache-2.0` on new source files. Only submit clean-room code that you have the legal right to contribute—never include proprietary SDK snippets or decompiled firmware code.
