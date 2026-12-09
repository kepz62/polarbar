<p align="center">
  <img src=".github/assets/app-icon.png" width="112" height="112" alt="PolarBar App Icon">
</p>

<h1 align="center">PolarBar</h1>

<p align="center">
  <strong>Native macOS Menu Bar Controller, Local Apple HomeKit Bridge &amp; CLI for Local-LAN Split-AC Systems</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/Platform-macOS_14%2B-0284C7" alt="Platform: macOS 14+">
  <img src="https://img.shields.io/badge/Swift-Zero_External_Dependencies-F05138" alt="Swift: Zero External Dependencies">
</p>

> [!CAUTION]
> **Independent Hobby Project — Physical Equipment Risk & Non-Affiliation Notice**
>
> **PolarBar** is an independent, non-commercial personal open-source project (`0.9.0`, pre-1.0). It is **not affiliated with, endorsed by, authorized by, or sponsored by Mitsubishi Heavy Industries, Ltd., Apple Inc., or any of their subsidiaries or affiliates.**
>
> Controlling physical air-conditioning, heating, compressor, and electrical equipment with unofficial third-party software carries inherent risks—including equipment malfunction, compressor or reversing-valve wear, voided manufacturer warranties, freezing/overheating, water leaks, electrical faults, fire, property damage, or personal injury. PolarBar is provided strictly **"AS IS"** without warranty of any kind ([LICENSE](LICENSE), [NOTICE](NOTICE)). **You use PolarBar entirely at your own risk.** On first launch, PolarBar blocks all network and hardware communication until you explicitly review and accept this risk disclaimer.

---

## Overview

**PolarBar** (`PolarBar.app` + bundled `polarbar` CLI) brings native, cloud-free local LAN control to compatible split air-conditioning systems on macOS 14 Sonoma and newer:

- **100% Local LAN & Zero External Dependencies** — Communicates directly with your indoor units over your local network (HTTPS with Trust-On-First-Use SHA-256 certificate pinning and automatic TLS 1.2 / TLS 1.3 negotiation). Zero cloud accounts, zero telemetry, zero third-party Swift packages.
- **Native SwiftUI Menu Bar & Responsive Desktop Dashboard** — Notch-safe menu bar status item with live room temperatures, 412 pt quick-control popover, right-click context menu, and adaptive 1-, 2-, or multi-unit desktop dashboard.
- **Conservative Physical HVAC Safety Engine** — Enforces single-flight per-unit serialization (`>= 1.1 s` request spacing), Single-Split (`standalone`) vs. shared Multi-Split outdoor condenser mode-conflict protection, `OFF -> 4 s dwell -> live re-poll -> ON` cross-cycle transitions, `180 s` compressor anti-short-cycle tracking, `E*` hardware-fault power-on interlocks (while keeping **Emergency OFF** unconditionally available), and 60-second external IR/LAN remote lease awareness.
- **Built-In Local Apple HomeKit Bridge (HAP-IP R2)** — Exposes paired indoor units as native `HeaterCooler` accessories (and unpaired units or outdoor condenser thermistors as `TemperatureSensor` accessories) to Apple Home with QR / 8-digit PIN pairing, multi-hub `EVENT/1.0` push notifications, and optional idle-sleep prevention (`IOPMAssertion`).
- **Bundled `polarbar` CLI for SSH & Automation** — Talks to the running menu bar app over a `0600` peer-UID-verified (`getpeereid`) Unix domain socket, or falls back seamlessly to `flock`-coordinated standalone execution when the GUI is not running.
- **Multilingual & Unit-Flexible** — Ships with full **English**, **Deutsch**, and **日本語** localizations (following your macOS language automatically by default) and **°C / °F / System** temperature display formatting.

---

## Modular Connector Architecture

 Device-specific wire protocols, binary codecs, transport framing, and LAN discovery are isolated behind the [`ACDeviceConnector`](Sources/PolarBarCore/Connectors/ACDeviceConnector.swift) and [`ACUnitSessionProtocol`](Sources/PolarBarCore/Connectors/ACDeviceConnector.swift) contracts rather than coupled into the UI, safety planner, HomeKit bridge, or CLI:

```mermaid
flowchart LR
    UI["PolarBarUI\nMenu Bar, Dashboard & Settings"] --> Core["AppModel & ConservativeClimateController\nDevice-Agnostic Safety & State Engine"]
    HK["HAPBridgeServer\nLocal HomeKit HAP-IP R2"] --> Core
    CLI["polarbar CLI\n0600 Unix Socket IPC / Standalone"] --> Core
    Core --> Reg["ACConnectorRegistry\nACDeviceConnector + ACUnitCapabilities"]
    Reg --> RAC["LocalRACConnector\nPort 51443 JSON + Base64 airconStat + CRC16"]
    Reg -.-> Ext["Future Connectors\nOther Local-LAN Split-AC Families"]
```

Capabilities such as supported modes, fan speeds, vertical/horizontal vane counts, 3D Auto, Self-Clean, Frost Protection (`10 °C`), Vacant Property setpoints, and hardware pairing slot limits are reported dynamically via `ACUnitCapabilities`, allowing the UI and safety engine to adapt automatically per unit.

---

## Hardware Compatibility

PolarBar's built-in `LocalRACConnector` speaks the local LAN port `51443` (`/beaver/command`, mDNS `_beaver._tcp`) protocol used by Wi-Fi-equipped room air conditioners compatible with the Smart M-Air local interface:

| Hardware Category | Example Series / Modules | Status | Notes |
| --- | --- | --- | --- |
| **Tested Wall-Split + Multi-Split** | `SRK-ZS` indoor units (`WF-RAC-HTTPS` Wi-Fi module, firmware `025/200` V1 and `033/222` Account Management V2) on `SCM-ZS` Multi-Split outdoor condenser | **Tested on Hardware** | Dual-axis vanes, 3D Auto, Self-Clean, `10 °C` Frost Protection, indoor/outdoor thermistors, cycle kWh, V1 4-slot + V2 (`apiVer: "2.0"`, `opemode: 0`) shared-slot pairing, write-lease safety |
| **Compatible Wall / Floor / Ducted / Cassette Units** | `SRK-ZSX`, `SRK-ZR`, `SRK-ZS-WF`, `SRK-ZT`, `SRF-ZS`, `SRR-ZS`, `FDTC` with built-in or adapter `WF-RAC` / `WCBN4612L` Wi-Fi (`modelNr` `0`–`3`; V1 `010/131`–`029/999` & V2 `010/142`, `033/222`, `054/999`) | **Protocol-Compatible (Community Verification Welcome)** | Automatic V1/V2 envelope selection, `modelNr == 0` / single-axis capability adaptation, TLS 1.2 <-> 1.3 recovery, and `result: 2/11/12` lease codes supported |

### Single-Split vs. Multi-Split Outdoor Grouping

- **Single-Split Homes (Default: `Standalone`)**: Newly discovered and manually added units default to **`Standalone (Single-Split)`**, giving each indoor unit its own independent condenser lifecycle so one room's heating or cooling mode never restricts another room.
- **Multi-Split Homes (`Main` or Custom Group ID)**: If two or more indoor units share a single physical outdoor condenser (which has a single 4-way refrigerant reversing valve), assign those units to the same outdoor group (`Main` or a custom name like `upstairs`). PolarBar will automatically prevent opposing heating/cooling conflicts across that shared outdoor unit and sequence group-wide mode switches safely (`OFF -> 4 s dwell -> re-poll -> ON`).
- **Separate IoT VLANs**: If your AC units live on a dedicated RFC-1918 `/24` IoT VLAN where mDNS multicast is not bridged, enter the `/24` prefix (for example `10.0.20.0/24`) in Onboarding or **Settings -> Units -> Network Discovery** to scan that subnet directly.

---

## Build & Run from Source

### Requirements

- **macOS 14.0 (Sonoma)** or newer (Apple Silicon `arm64` or Intel `x86_64`)
- **Xcode 16+** or **Xcode Command Line Tools** (`xcode-select --install`, Swift 6+)

### 1. Build `PolarBar.app` (Production Zero-Log Release)

```bash
git clone https://github.com/kepz62/polarbar.git
cd polarbar
./scripts/build_app.sh
open "build/PolarBar.app"
```

Production release builds compile out all file and `os.Logger` diagnostic logging at compile time (`#if DEBUG` no-ops) so `PolarBar.app` writes zero background log files to disk.

If you want to move the built bundle into `/Applications`:

```bash
cp -R "build/PolarBar.app" /Applications/
```

> [!NOTE]
> **macOS Gatekeeper & Local Ad-Hoc Code Signing**
>
> By default, `./scripts/build_app.sh` signs `PolarBar.app` and its embedded `polarbar` CLI locally with an ad-hoc signature (`CODESIGN_IDENTITY=-`). Locally built bundles have no quarantine attribute and launch directly. If you copy an unsigned/unnotarized prebuilt archive across machines via a web browser, macOS Gatekeeper will block it until you build locally from source or sign and notarize with an Apple Developer ID (`CODESIGN_IDENTITY="Developer ID Application: ..." NOTARIZE_PROFILE="..." ./scripts/build_app.sh`).

### 2. Contributor Debug Build & Test Suite

To enable the in-app **Debug Console** window and redacted `~/Library/Logs/PolarBar/debug.log` diagnostics while debugging hardware compatibility:

```bash
./scripts/build_app.sh --debug
open "build/PolarBar.app"
```

Run the full automated unit, protocol-emulator, HomeKit crypto, and HVAC safety test suite:

```bash
swift test
```

---

## `polarbar` Command-Line Interface

`PolarBar.app` bundles the `polarbar` executable at `PolarBar.app/Contents/MacOS/polarbar`. Create an alias or symlink on your `PATH` for convenient local or SSH control:

```bash
ln -sf "/Applications/PolarBar.app/Contents/MacOS/polarbar" /usr/local/bin/polarbar
```

### Usage Examples

```bash
polarbar status                     # UTF-8 table of all configured units
polarbar status --json              # Machine-readable invariant JSON output
polarbar status "Office"            # Filter by exact name, unique prefix, or UUID
polarbar on "Office"                # Power on preserving last mode & setpoint
polarbar cool "Office" 23.5         # Cool to 23.5 °C (0.5 °C steps, 18.0..30.0 °C)
polarbar heat "Living Room" 21      # Heat to 21.0 °C (or 10.0 °C Frost Protection)
polarbar auto "Bedroom" 22
polarbar dry "Bedroom" 24
polarbar fan "Office"
polarbar temp "Office" 22.5         # Adjust target setpoint in 0.5 °C steps
polarbar off "Office"               # Power off single unit
polarbar all-off                    # Best-effort power off across all paired units
```

### Exit Codes & Environment

| Exit Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Unit unreachable, active `E*` hardware fault block, or external 60 s write-lock lease |
| `2` | Multi-Split shared-condenser mode conflict or unit is unpaired (read-only) |
| `64` | Invalid CLI usage, out-of-range setpoint, or ambiguous unit name prefix |
| `75` | Timed out waiting for `app.lock` while another operation was in progress |
| `77` | Risk disclaimer has not yet been accepted in `PolarBar.app` |
| `78` | Configuration file (`config.json`) missing or malformed |

Set `POLARBAR_CONFIG_PATH=/path/to/config.json` to target an explicit configuration file (parent directory is also used for `identity.json`, `hvac-runtime.json`, `app.lock`, and IPC socket discovery).

---

## Apple HomeKit Bridge Setup

1. Pair your AC units in **Settings (`⌘,`) -> Pairing** first (paired units bridge as controllable `HeaterCooler` accessories; unpaired units bridge as read-only `TemperatureSensor` accessories).
2. Open **Settings -> HomeKit** and toggle **Enable HomeKit Bridge**.
3. Open **Apple Home** on your iPhone, iPad, or Mac, choose **Add Accessory**, and scan the displayed QR code (or enter the 8-digit setup code).
4. Enable **Prevent Mac Sleep While Bridge Is Active** if this Mac serves as an always-on HomeKit bridge (note: MacBook lids must remain open or connected to external power/display per macOS clamshell power rules).

> [!IMPORTANT]
> PolarBar's HomeKit bridge is an independent, non-commercial, uncertified personal hobby implementation and is not MFi-certified by or affiliated with Apple Inc.

---

## Before Uninstalling PolarBar (Important 4-Slot Hardware Note)

Compatible Wi-Fi AC adapters store **at most 4 controller accounts** in non-volatile hardware memory (shared across official cloud/smartphone apps and local LAN controllers).

**Before deleting `PolarBar.app` or `~/Library/Application Support/PolarBar/`:**
1. Make sure your AC units are powered on standby and reachable on Wi-Fi.
2. Open **Settings (`⌘,`) -> Pairing** and click **Unpair All Units…** (or unpair individual units).
3. PolarBar will send `deleteAccountInfo` strictly for this Mac's `operatorId`, freeing your hardware slots cleanly while leaving your smartphone/cloud pairings untouched.

### Local Storage Locations

- `~/Library/Application Support/PolarBar/config.json` (`0600`) — Unit endpoints, condenser groups, preferences, and disclaimer acceptance flag (see [`config.example.json`](config.example.json)).
- `~/Library/Application Support/PolarBar/identity.json` (`0600`) — Local `operatorId`, `deviceId`, paired unit IDs, and pinned TOFU TLS SHA-256 certificate fingerprints.
- `~/Library/Application Support/PolarBar/homekit-state.json` (`0600`) — HomeKit Ed25519 LTSK, setup PIN/salt, and paired controller public keys.
- `~/Library/Application Support/PolarBar/hvac-runtime.json` (`0600`) — Cross-process write-lease and condenser reversal dwell timestamps.

---

## Contributing, Agent Guidelines & Security

- Contribution workflow & synthetic-fixture rules: [CONTRIBUTING.md](CONTRIBUTING.md)
- Mandatory architectural, hardware-safety, and privacy guardrails for AI coding agents: [AGENTS.md](AGENTS.md)
- Vulnerability reporting policy: [SECURITY.md](SECURITY.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)

## License

Copyright 2026 kepz62 and PolarBar Contributors. Licensed under the [Apache License, Version 2.0](LICENSE). Redistributors must preserve the attribution, non-affiliation, and physical-risk notices in [NOTICE](NOTICE).
