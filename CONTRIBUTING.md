# Contributing to PolarBar

Thanks for helping improve **PolarBar**.

> [!NOTE]
> PolarBar is a vibe-coded (AI-assisted) personal open-source hobby project (`0.9.0`, pre-1.0) maintained best-effort with no commercial backing, warranty, or review SLAs.

## Rules for Contributors

1. **Read [`AGENTS.md`](AGENTS.md) first.** Both human and AI-assisted PRs must keep its invariants intact:
   - Keep manufacturer/protocol wire code inside `Sources/PolarBarCore/Connectors/<ConnectorName>/` behind `ACDeviceConnector` and `ACUnitSessionProtocol`.
   - Never bypass `ConservativeClimateController`, per-unit request spacing, Multi-Split dwell/re-poll switches, or 4-slot pairing safeguards.
   - Never weaken `#if DEBUG` zero-log Release gating or `enforceRiskDisclaimer: true`.
2. **Zero real personal or network data.**
   - Strip real LAN IPs, MACs / `airconId`s, `operatorId`s, `deviceId`s, HomeKit PINs, and `/Users/<name>` paths from issues, logs, and PRs.
   - Use **RFC 5737 TEST-NET** IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and synthetic hex IDs (`aabbccddeeff`) in tests and examples.
3. **Keep zero external Swift package dependencies.** Build only against Apple's macOS 26+ system frameworks on Apple Silicon (`arm64`: `SwiftUI`, `AppKit`, `Network`, `Security`, `CryptoKit`, `CoreImage`, `IOKit`).

## Verification Gates

Run all four checks on an Apple Silicon Mac running macOS 26+ before opening a PR:

```bash
swift build                      # Debug build
swift build -c release           # Zero-log Release build
swift test                       # Full unit, emulator, crypto & hygiene suite
./scripts/build_app.sh           # Signed PolarBar.app verification
```

If you change any GUI localization key, update all 6 tables (`deFallback`, `enFallback`, `jaFallback` in `Sources/PolarBarCore/Localization/L10n.swift` and `Resources/{de,en,ja}.lproj/Localizable.strings`) so `JapaneseLocalizationAndParityTests` passes.

## Adding or Extending a Connector

- Put protocol code under `Sources/PolarBarCore/Connectors/<ConnectorName>/`.
- Report hardware features via `ACUnitCapabilities` instead of branching inside views.
- Add emulator and conformance tests in `Tests/PolarBarCoreTests/`.

## Licensing (Inbound = Outbound)

Under Section 5 of the [Apache License, Version 2.0](LICENSE), all submitted contributions are licensed under Apache-2.0 with no extra terms, and new Swift/shell files must start with `// SPDX-License-Identifier: Apache-2.0`. Submit only clean-room code you have the right to contribute; never include proprietary SDK code or decompiled firmware.
