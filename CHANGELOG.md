# Changelog

All notable changes to **PolarBar** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`0.y.z` pre-1.0 initial public development series).

## [0.9.0] - 2026-12-08

### Added
- **Native macOS Menu Bar & Desktop Split-AC Controller (`PolarBar.app`)** for macOS 14.0+ with zero external Swift package dependencies.
- **Modular `ACDeviceConnector` Architecture** (`ACDeviceConnector`, `ACUnitCapabilities`, `ACUnitSessionProtocol`, `ACConnectorRegistry`) isolating protocol-specific drivers under `Sources/PolarBarCore/Connectors/`.
- **`LocalRACConnector` Local-LAN Driver** supporting mDNS (`_beaver._tcp`) + `/24` LAN and optional custom RFC-1918 IoT-VLAN `/24` discovery, Trust-On-First-Use (TOFU) SHA-256 TLS leaf pinning, automatic TLS 1.2 <-> TLS 1.3 handshake recovery, automatic Account Management V1 (`025/200`, `010/131`) and V2 (`033/222`, `010/142`, `054/999`, `apiVer: "2.0"` / `opemode: 0`) protocol selection, unescaped JSON framing, CRC-16/CCITT-FALSE `airconStat` codec, and automatic `modelNr` capability adaptation.
- **Conservative Physical HVAC Safety Engine** (`ConservativeClimateController`, `SharedHVACRuntimeStore`) with `standalone` Single-Split default, Multi-Split shared-condenser mode-conflict prevention, `OFF -> 4 s dwell -> live re-poll -> ON` cross-cycle transitions, `180 s` compressor anti-short-cycle tracking, `E*` hardware-fault power-on interlocks, unconditional Emergency OFF, and 60-second external remote write-lease awareness.
- **Built-In Local Apple HomeKit Bridge (`HAPBridgeServer`)** implementing HAP-IP R2 (`SRP-3072`, `Ed25519`, `X25519`, `ChaCha20-Poly1305`, `HKDF-SHA-512`), QR / 8-digit PIN setup, `HeaterCooler` and indoor/outdoor `TemperatureSensor` accessories, multi-controller `EVENT/1.0` push updates, and optional `IOPMAssertion` idle-sleep prevention.
- **Bundled `polarbar` CLI & Hardened Local IPC** communicating with the running app over a `0600` bidirectional `getpeereid`-verified Unix domain socket or executing standalone under an `0600` `flock` (`app.lock`).
- **4-Slot Hardware Pairing Management** including safe `Unpair & Remove` and bulk **Unpair All Units…** before uninstallation without touching foreign cloud/smartphone slots.
- **First-Launch Risk & Non-Affiliation Disclaimer Gate** blocking all GUI, background, HomeKit, IPC, and CLI (`exit 77`) hardware communication until explicitly accepted, plus an **About & Legal** settings tab.
- **Compile-Time Zero-Log Production Release Gating (`#if DEBUG`)** ensuring production builds create zero log files or ring buffers on disk, while `--debug` contributor builds provide full redacted wire diagnostics.
- **Trilingual Localization & Temperature Units** supporting English, Deutsch, and 日本語 (`.system` default with English fallback) and Celsius (`°C`), Fahrenheit (`°F`), or System display units.
