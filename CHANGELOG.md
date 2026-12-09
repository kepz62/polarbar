# Changelog

All notable changes to **PolarBar** are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`0.y.z` pre-1.0 hobby development).

## [0.9.0] - 2026-12-08

First public pre-1.0 release of **PolarBar**, a vibe-coded (AI-assisted) personal open-source hobby project.

### Added
- **macOS Menu Bar & Window App (`PolarBar.app`)** for macOS 26.0+ on Apple Silicon (`arm64`) using only native Apple system frameworks (zero external Swift packages).
- **Connector Boundary (`ACDeviceConnector`)** isolating protocol codecs, discovery, and transport under `Sources/PolarBarCore/Connectors/` behind `ACUnitCapabilities` and `ACConnectorRegistry`.
- **`LocalRACConnector`** for port `51443` (`/beaver/command`, mDNS `_beaver._tcp`, `/24` and custom RFC-1918 IoT VLAN `/24` discovery), TOFU SHA-256 TLS pinning, TLS 1.2 <-> 1.3 fallback, V1 (`025/200`, `010/131`) and V2 (`033/222`, `010/142`, `054/999`, `apiVer: "2.0"` / `opemode: 0`) pairing, unescaped JSON framing, CRC-16/CCITT-FALSE `airconStat` codec, and `modelNr` capability detection.
- **HVAC Safety & Locking (`ConservativeClimateController`, `SharedHVACRuntimeStore`)** with `standalone` Single-Split default, Multi-Split shared-condenser conflict checks, `OFF -> 4 s dwell -> live re-poll -> ON` cross-cycle switching, `180 s` compressor anti-short-cycle tracking, `E*` fault power-on blocks, unconditional Emergency OFF, and 60 s external write-lease tracking.
- **Local HomeKit Bridge (`HAPBridgeServer`)** implementing HAP-IP R2 (`SRP-3072`, `Ed25519`, `X25519`, `ChaCha20-Poly1305`, `HKDF-SHA-512`), QR / 8-digit PIN setup, `HeaterCooler` and indoor/outdoor `TemperatureSensor` accessories, `EVENT/1.0` notifications, and optional `IOPMAssertion` sleep prevention.
- **Bundled `polarbar` CLI** communicating via a `0600` `getpeereid`-verified Unix socket or standalone `0600` `flock` (`app.lock`).
- **4-Slot Pairing Safeguards** with `Unpair & Remove` and bulk **Unpair All Units…** that only delete this Mac's `operatorId`.
- **Fail-Closed First-Launch Risk Disclaimer** blocking GUI, HomeKit, IPC, and CLI (`exit 77`) hardware traffic until accepted, plus an **About & Legal** settings tab.
- **Zero-Log Release Builds (`#if DEBUG`)** with redacted `debug.log` and in-app Debug Console restricted to `--debug` builds.
- **English, Deutsch, and 日本語 UI** (`.system` default with English fallback) and `°C` / `°F` / System units.
