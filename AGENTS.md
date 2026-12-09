# AGENTS.md — Guardrails for AI Coding Agents & Automated Contributors

This file defines **mandatory architectural, physical-hardware safety, security, privacy, and licensing invariants** for any AI coding agent (Claude Code, Codex, Cursor, Antigravity, Copilot, etc.) or human contributor modifying **PolarBar**.

Violating any invariant below can damage physical HVAC equipment, orphan hardware controller slots, leak personal network metadata, or break security isolation. Read this document completely before proposing edits.

---

## 1. Strict Modular Connector Boundary (Zero Deeply Coupled Protocol Logic)

PolarBar separates generic HVAC UX, safety arbitration, Apple HomeKit bridging, and CLI/IPC orchestration from device-specific wire protocols:

- **Where device-specific logic belongs:** Everything specific to a manufacturer's wire protocol, port numbers, mDNS service types, HTTP endpoints, JSON envelopes, Base64 bitmasks, CRC algorithms, temperature lookup tables, or hardware slot limits **must** live inside `Sources/PolarBarCore/Connectors/<ConnectorName>/` behind `ACDeviceConnector` and `ACUnitSessionProtocol` (`Sources/PolarBarCore/Connectors/ACDeviceConnector.swift`).
- **Forbidden outside `Connectors/<ConnectorName>/`:**
  - Never inspect raw firmware `modelNr` / `modelNrRaw` bytes, Base64 `airconStat` frames, or wire command strings (`/beaver/command`, `_beaver._tcp`) inside `PolarBarUI`, `HAP*`, `CLI*`, or `ConservativeClimateController`.
  - Never hardcode device default ports (e.g. `51443`) or fixed slot counts (e.g. `4`) inside SwiftUI views; query `ACConnectorRegistry.shared` and `ACUnitCapabilities` (`supportsHorizontalVane`, `supports3DAuto`, `supportsSelfClean`, `supportsFrostProtection`, `supportsVacantMode`, `pairingModel.maxSlots`, `defaultPort`, `defaultScheme`) instead.
- **Adding a new AC family:** Create a new folder `Sources/PolarBarCore/Connectors/<NewConnector>/`, implement `ACDeviceConnector` and an `actor` conforming to `ACUnitSessionProtocol`, register it in `ACConnectorRegistry`, and add conformance tests in `Tests/PolarBarCoreTests/ConnectorConformanceTests.swift`.

---

## 2. Physical HVAC, Compressor & Firmware Safety Invariants

PolarBar controls real compressors, reversing valves, and embedded Wi-Fi microcontrollers over UART. **Never take shortcuts around physical safety:**

1. **Never bypass `ConservativeClimateController` or single-flight actor serialization:**
   - Embedded AC Wi-Fi adapters communicate with indoor unit mainboards over low-baud UART and will lock up or drop frames under concurrent TCP floods. Every unit session must remain a single-flight `actor` enforcing `minimumRequestSpacingMilliseconds` (`>= 1100 ms` on `LocalRACConnector`).
   - All GUI, HomeKit (`HAPBridgeServer`), IPC (`ControlIPCServer`), and standalone CLI (`StandaloneCLIRunner`) writes must pass through the conservative safety planner and respect `SharedHVACRuntimeStore` (`runtime-state.json`) across processes.
2. **Multi-Split vs. Single-Split (`standalone`) outdoor condenser safety:**
   - Keep `"standalone"` (`ACUnitConfig.isStandaloneOutdoorUnit == true`) as the default for newly discovered and manually added units so Single-Split homes are never hit with false mode-conflict lockouts.
   - For shared Multi-Split groups (`!unit.isStandaloneOutdoorUnit`), **never** send opposing heating/cooling cycles simultaneously, and **never** allow `.auto` alongside another active sibling on the same shared outdoor condenser.
   - In-place opposing-cycle transitions (`ON(.heat) -> ON(.cool)` or group switches) must execute `Phase 1 Power OFF -> >= 4.0 s condenser/bus dwell -> live post-dwell status re-poll -> Phase 2 Power ON`. Never skip the post-dwell re-poll.
3. **Emergency Power-OFF must NEVER be blocked:**
   - Even when an active `E*` hardware fault code is present (which blocks `power: true`) or when a unit reports an external Vacant Property temperature (`10.0–33.0 °C`), turning a unit **OFF** (`power: false`, `turnAllOff()`, `polarbar off`, `polarbar all-off`) must always succeed.
4. **Protect the 4-slot hardware pairing table:**
   - Never automatically pair on startup without explicit user action.
   - `deleteAccountInfo` / `unpair()` / `unpairAllUnits()` must **only** ever delete this Mac's own `operatorId` and must **never** touch foreign UUIDs in `remoteList` (which belong to the user's smartphone or cloud app).
   - Removing a paired unit in Settings must offer `Unpair & Remove` first so hardware slots are not orphaned.
5. **Wire-format landmines (`LocalRACConnector`):**
   - Never use default `JSONEncoder` without `.withoutEscapingSlashes` when encoding `/beaver/command` payloads—escaped `\/` in timezones (`Europe\/Berlin`, `America\/New_York`) or Base64 `airconStat` strings causes embedded firmware parsers to reject commands or corrupt state.
   - Never clamp `presetTemp` blindly on read when `power == false` or in `.fan`/Vacant modes, or re-encoding a minor fan edit will overwrite specialized setpoints.

---

## 3. Security, Privacy & Zero-PII Rules

1. **Zero real personal/network data anywhere in the repository:**
   - Never commit real LAN IP addresses (`192.168.x.x`), real MAC addresses / `airconId`s, real `operatorId` / `deviceId` UUIDs, developer usernames, `/Users/<name>` paths, or personal room names in code, comments, tests, screenshots, or documentation.
   - In **all** unit tests and examples, use **RFC 5737 TEST-NET** addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and synthetic hex IDs (`aabbccddeeff`, `cc0000000001`). Note that `AppConfigStoreTests.sourceHygieneScan()` fails the test suite if literal `"192.168."` appears in `Sources/` or `Tests/`.
2. **Transport, TLS pinning, SSRF & DNS-rebinding defenses:**
   - Never weaken `EndpointSecurityValidator` (private RFC-1918 / RFC-4193 LAN host enforcement, pre-connect DNS resolution pinning to a validated literal IP so DNS rebinding cannot redirect requests to WAN or loopback).
   - Never auto-downgrade an `"https"` unit to `"http"`, and never auto-clear a mismatched TOFU TLS SHA-256 certificate pin without explicit destructive user confirmation (`trustNewCertificate`). TLS 1.2 -> TLS 1.3 fallback is permitted **only** on protocol/cipher negotiation failure, **never** on `.tlsCertificateMismatch`.
3. **Filesystem & IPC permissions (`POSIXSafeFileIO`):**
   - All state directories must be `0700` and all config/secret/socket files (`config.json`, `identity.json`, `homekit-state.json`, `runtime-state.json`, `app.lock`, `control.sock`) must be `0600` using `O_NOFOLLOW` symlink-safe POSIX operations.
   - Never disable bidirectional `getpeereid` same-UID verification on `ControlIPCServer` or `ControlIPCClient`.
4. **Strict `#if DEBUG` zero-log Release invariant:**
   - Production Release builds (`swift build -c release`, `./scripts/build_app.sh`) must remain **100% silent**—zero `~/Library/Logs/PolarBar/` directory creation, zero disk log writes, zero in-memory ring-buffer retention, and zero Debug Console UI scenes. Keep all logging bodies wrapped in `#if DEBUG`.
   - Even inside `#if DEBUG`, redact `$HOME` (`~`), `operatorId`, `deviceId`, `airconId`, and HomeKit PIN/setup/LTK secrets via `DiagnosticLogger.sanitizeAndRedact`.
5. **Mandatory fail-closed First-Launch Risk Disclaimer gate:**
   - Never change the production default `enforceRiskDisclaimer: Bool = true` on `AppModel.init` or `StandaloneCLIRunner.init`, and never default `AppConfig.riskDisclaimerAccepted` to `true`. Before user acceptance, zero network packets, discovery probes, HomeKit listeners, or CLI hardware commands (`exit 77`) may execute.

---

## 4. Localization, Licensing & Asset Hygiene

- **6-way localization parity:** Every user-facing GUI string key must exist simultaneously in `L10n.swift` (`deFallback`, `enFallback`, `jaFallback`) **and** `Resources/{de,en,ja}.lproj/Localizable.strings` with identical printf format specifiers (`%@`, `%d`). Watch out for literal `%` signs in prose (e.g. `"100% of"` parses as octal `% o`!). The `polarbar` CLI must remain 100% invariant English regardless of `AppConfig.language`.
- **Neutral defaults & non-affiliation:** Default language must remain `.system` with English (`"en"`) fallback for unsupported locales. Keep UI/type/bundle naming vendor-neutral (`PolarBar`).
- **Licensing & icons:** Include `// SPDX-License-Identifier: Apache-2.0` at the top of every new Swift or shell script file. Never rasterize Apple SF Symbols into `Resources/AppIcon.icns` or README images (`scripts/generate_icon.swift` uses pure CoreGraphics vector paths and strips all PNG/ICNS metadata chunks).

---

## 5. Required Verification Before Completing Any Change

Before considering any change complete, run and pass all four checks:

```bash
swift build                      # Debug build (#if DEBUG active)
swift build -c release           # Production zero-log Release build
swift test                       # Full unit, safety, crypto & hygiene suite
./scripts/build_app.sh           # Signed PolarBar.app bundle verification
```

Clean up temporary build outputs (`rm -rf build`) if leaving the working tree for release packaging.
