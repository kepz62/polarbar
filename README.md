<p align="center">
  <img src=".github/assets/app-icon.png" width="112" height="112" alt="PolarBar App Icon">
</p>

<h1 align="center">PolarBar</h1>

<p align="center">
  <strong>macOS Menu Bar Controller, Local Apple HomeKit Bridge &amp; CLI for Local-LAN Split-AC Systems</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/Platform-macOS_26%2B_(Apple_Silicon)-0284C7" alt="Platform: macOS 26+ (Apple Silicon)">
  <img src="https://img.shields.io/badge/Swift-Zero_External_Dependencies-F05138" alt="Swift: Zero External Dependencies">
</p>

> [!CAUTION]
> **Vibe-Coded Personal Hobby Project: Physical Equipment Risk & Non-Affiliation**
>
> **PolarBar** (`0.9.0`, pre-1.0) is an independent, vibe-coded (AI-assisted) personal open-source hobby project. It is **not affiliated with, endorsed by, authorized by, or sponsored by Mitsubishi Heavy Industries, Ltd., Apple Inc., or any of their subsidiaries or affiliates.**
>
> Controlling physical air-conditioning, heating, compressor, and electrical equipment with unofficial AI-assisted software carries real risks: unexpected state changes, compressor or reversing-valve damage, coil icing or overheating, water leaks, voided warranties, electrical faults, fire, property damage, or personal injury. Never rely on PolarBar for life-safety, medical, server-room, pet/plant, or unattended freeze protection. PolarBar is provided **"AS IS"** without warranty ([LICENSE](LICENSE), [NOTICE](NOTICE)). **Use strictly at your own risk.** On first launch, all network and hardware communication stays blocked until you accept the risk disclaimer.

---

## Overview

**PolarBar** (`PolarBar.app` + bundled `polarbar` CLI) gives Apple Silicon Macs running macOS 26 Tahoe and newer direct, cloud-free local LAN control over compatible split air conditioners:

- **Local LAN Only, Zero External Packages:** Talks directly to indoor units over local Wi-Fi (HTTPS with Trust-On-First-Use SHA-256 certificate pinning and automatic TLS 1.2 / 1.3 fallback). No cloud accounts, no tracking, and zero third-party Swift packages.
- **Native Menu Bar & Desktop Window:** Notch-safe menu bar item showing live room temperatures, a 412 pt quick-control popover, a right-click menu, and an adaptive window for 1, 2, or more units.
- **Physical Safety & Locking:** Serializes requests per unit (`>= 1.1 s` spacing), defaults new units to Single-Split (`standalone`), blocks opposing heating/cooling conflicts on shared Multi-Split outdoor condensers (`OFF -> 4 s dwell -> live re-poll -> ON`), tracks `180 s` compressor anti-short-cycle windows, blocks power-on on `E*` faults while keeping **Emergency OFF** always available, and respects 60-second IR/external write locks.
- **Local Apple HomeKit Bridge (HAP-IP R2):** Bridges paired indoor units as `HeaterCooler` accessories (and unpaired units or optional outdoor sensors as `TemperatureSensor` accessories) with QR / 8-digit PIN pairing, multi-hub `EVENT/1.0` push updates, and optional idle-sleep prevention (`IOPMAssertion`).
- **Bundled `polarbar` CLI:** Connects to the running app over a `0600` `getpeereid`-verified Unix socket, or runs standalone under an `0600` `flock` (`app.lock`) when the GUI is closed.
- **Trilingual UI & Units:** Supports **English**, **Deutsch**, and **日本語** (follows macOS language by default) with **°C / °F / System** formatting.

---

## Modular Connector Architecture

Wire protocols, binary codecs, framing, and LAN discovery live behind [`ACDeviceConnector`](Sources/PolarBarCore/Connectors/ACDeviceConnector.swift) and [`ACUnitSessionProtocol`](Sources/PolarBarCore/Connectors/ACDeviceConnector.swift), isolated from the UI, safety planner, HomeKit bridge, and CLI:

```mermaid
flowchart LR
    UI["PolarBarUI\nMenu Bar, Dashboard & Settings"] --> Core["AppModel & ConservativeClimateController\nSafety & State Engine"]
    HK["HAPBridgeServer\nLocal HomeKit HAP-IP R2"] --> Core
    CLI["polarbar CLI\n0600 Unix Socket IPC / Standalone"] --> Core
    Core --> Reg["ACConnectorRegistry\nACDeviceConnector + ACUnitCapabilities"]
    Reg --> RAC["LocalRACConnector\nPort 51443 JSON + Base64 airconStat + CRC16"]
    Reg -.-> Ext["Future Connectors\nOther Local-LAN Split-AC Families"]
```

Each connector reports supported modes, fan speeds, vertical/horizontal vanes, 3D Auto, Self-Clean, Frost Protection (`10 °C`), Vacant Property setpoints, and pairing slot limits via `ACUnitCapabilities`.

---

## Hardware Compatibility

`LocalRACConnector` implements the local LAN port `51443` (`/beaver/command`, mDNS `_beaver._tcp`) protocol used by Wi-Fi-equipped room air conditioners compatible with the Smart M-Air local interface:

| Hardware Category | Example Series / Modules | Status | Notes |
| --- | --- | --- | --- |
| **Tested Wall-Split + Multi-Split** | `SRK-ZS` indoor units (`WF-RAC-HTTPS` Wi-Fi module, firmware `025/200` V1 and `033/222` Account Management V2) on `SCM-ZS` Multi-Split outdoor condenser | **Tested on Hardware** | Dual-axis vanes, 3D Auto, Self-Clean, `10 °C` Frost Protection, indoor/outdoor thermistors, cycle kWh, V1 4-slot + V2 (`apiVer: "2.0"`, `opemode: 0`) shared-slot pairing, write-lease handling |
| **Compatible Wall / Floor / Ducted / Cassette Units** | `SRK-ZSX`, `SRK-ZR`, `SRK-ZS-WF`, `SRK-ZT`, `SRF-ZS`, `SRR-ZS`, `FDTC` with built-in or adapter `WF-RAC` / `WCBN4612L` Wi-Fi (`modelNr` `0`–`3`; V1 `010/131`–`029/999` & V2 `010/142`, `033/222`, `054/999`) | **Protocol-Compatible (Community Reports Welcome)** | Automatic V1/V2 envelope selection, `modelNr == 0` / single-axis vane adaptation, TLS 1.2 <-> 1.3 fallback, `result: 2/11/12` lease codes |

### Single-Split vs. Multi-Split Outdoor Grouping

- **Single-Split (Default: `Standalone`):** Newly added units default to **`Standalone (Single-Split)`**, so each room operates independently.
- **Multi-Split (`Main` or Custom Group ID):** If multiple indoor units share one physical outdoor condenser (which has a single 4-way reversing valve), assign them to the same group (`Main` or a custom name like `upstairs`). PolarBar blocks opposing heating/cooling conflicts across that condenser and sequences group mode switches (`OFF -> 4 s dwell -> re-poll -> ON`).
- **Separate IoT VLANs:** If AC modules sit on an RFC-1918 `/24` IoT VLAN without bridged mDNS, enter the `/24` subnet (e.g. `10.0.20.0/24`) in Onboarding or **Settings -> Units -> Network Discovery** to scan it directly.

---

## Build & Run from Source

### Requirements

- **macOS 26.0 (Tahoe)** or newer on **Apple Silicon (`arm64`)**
- **Xcode 26+** or **Xcode Command Line Tools** (`xcode-select --install`, Swift 6.2+)

### 1. Build `PolarBar.app` (Zero-Log Release)

```bash
git clone https://github.com/kepz62/polarbar.git
cd polarbar
./scripts/build_app.sh
open "build/PolarBar.app"
```

Release builds compile out all disk and `os.Logger` diagnostic logging (`#if DEBUG`), so `PolarBar.app` writes no background logs.

To install into `/Applications`:

```bash
cp -R "build/PolarBar.app" /Applications/
```

> [!NOTE]
> **Gatekeeper & Ad-Hoc Signing**
>
> `./scripts/build_app.sh` ad-hoc signs `PolarBar.app` and `polarbar` locally (`CODESIGN_IDENTITY=-`), which launches directly without quarantine issues. If you transfer an unnotarized zip via a browser to another Mac, Gatekeeper will block it unless you build locally or sign and notarize with an Apple Developer ID (`CODESIGN_IDENTITY="Developer ID Application: ..." NOTARIZE_PROFILE="..." ./scripts/build_app.sh`).

### 2. Debug Build & Test Suite

For the in-app **Debug Console** and redacted `~/Library/Logs/PolarBar/debug.log` wire diagnostics:

```bash
./scripts/build_app.sh --debug
open "build/PolarBar.app"
```

Run the automated test suite:

```bash
swift test
```

---

## `polarbar` Command-Line Interface

`PolarBar.app` bundles `polarbar` at `PolarBar.app/Contents/MacOS/polarbar`. Symlink it onto your `PATH` for terminal or SSH use:

```bash
ln -sf "/Applications/PolarBar.app/Contents/MacOS/polarbar" /usr/local/bin/polarbar
```

### Usage Examples

```bash
polarbar status                     # UTF-8 status table
polarbar status --json              # Machine-readable JSON output
polarbar status "Office"            # Filter by exact name, unique prefix, or UUID
polarbar on "Office"                # Power on with last mode & setpoint
polarbar cool "Office" 23.5         # Cool to 23.5 °C (0.5 °C steps, 18.0..30.0 °C)
polarbar heat "Living Room" 21      # Heat to 21.0 °C
polarbar temp "Office" 22.5         # Set target temperature (18.0..30.0 °C)
polarbar off "Office"               # Power off single unit
polarbar all-off                    # Best-effort power off for all paired units
```

### Exit Codes & Environment

| Exit Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Unit unreachable, active `E*` fault block, or external 60 s write lock |
| `2` | Multi-Split shared-condenser conflict or unit unpaired (read-only) |
| `64` | Invalid CLI syntax, out-of-range temperature, or ambiguous unit prefix |
| `75` | Timed out waiting for `app.lock` |
| `77` | Risk disclaimer not yet accepted in `PolarBar.app` |
| `78` | `config.json` missing or malformed |

Set `POLARBAR_CONFIG_PATH=/path/to/config.json` to use a custom config path (its parent directory is also used for `identity.json`, `hvac-runtime.json`, `app.lock`, and the IPC socket).

---

## Apple HomeKit Bridge Setup

1. Pair your AC units in **Settings (`⌘,`) -> Pairing & Diagnostics** first (paired units bridge as `HeaterCooler`; unpaired units bridge as read-only `TemperatureSensor`).
2. Open **Settings -> HomeKit** and turn on **Enable HomeKit Bridge**.
3. In **Apple Home** on iPhone or iPad, tap **Add Accessory**, then scan the QR code or enter the 8-digit setup code.
4. Enable **Prevent Mac Sleep While HomeKit Bridge Is Active** if this Mac acts as an always-on bridge (MacBook lids must remain open or on external power/display per macOS clamshell rules).

> [!IMPORTANT]
> PolarBar's HomeKit bridge is an independent, non-commercial, uncertified personal hobby implementation and is not MFi-certified by or affiliated with Apple Inc.

---

## Before Uninstalling PolarBar (4-Slot Hardware Note)

Compatible Wi-Fi modules store **at most 4 controller accounts** in non-volatile memory (shared between cloud/phone apps and local controllers).

**Before deleting `PolarBar.app` or `~/Library/Application Support/PolarBar/`:**
1. Make sure your AC units are powered on standby and reachable on Wi-Fi.
2. Open **Settings (`⌘,`) -> Pairing & Diagnostics** and click **Unpair All Units…** (or unpair units individually).
3. PolarBar sends `deleteAccountInfo` only for this Mac's `operatorId`, freeing local slots without touching smartphone/cloud pairings.

### Local Storage Locations

- `~/Library/Application Support/PolarBar/config.json` (`0600`): Unit endpoints, condenser groups, preferences, and disclaimer flag (see [`config.example.json`](config.example.json)).
- `~/Library/Application Support/PolarBar/identity.json` (`0600`): Local `operatorId`, `deviceId`, paired unit IDs, and pinned TOFU TLS SHA-256 fingerprints.
- `~/Library/Application Support/PolarBar/homekit-state.json` (`0600`): HomeKit Ed25519 keypair, setup PIN/salt, and paired controller keys.
- `~/Library/Application Support/PolarBar/hvac-runtime.json` (`0600`): Cross-process write-lease and condenser reversal dwell timestamps.

---

## Acknowledgments & Technical Sources

PolarBar is a clean-room Swift implementation with zero third-party code dependencies, built on public interoperability research, published HVAC engineering documentation, and open protocol standards (none of which endorse or are affiliated with PolarBar):

- **Local Wire Protocol & Firmware Interoperability:** [`Mitsubishi-WF-RAC-Integration`](https://github.com/blues-sechseck/Mitsubishi-WF-RAC-Integration) (originally by [`jeatheak`](https://github.com/jeatheak), maintained by [`blues-sechseck`](https://github.com/blues-sechseck), and contributors), [`MHI-AC-Ctrl`](https://github.com/absalom-muc/MHI-AC-Ctrl) (by [`absalom-muc`](https://github.com/absalom-muc) and contributors), [`ioBroker.mhi-wfrac`](https://github.com/hacki11/ioBroker.mhi-wfrac) (by [`hacki11`](https://github.com/hacki11)), and the [`openhab-addons`](https://github.com/openhab/openhab-addons) community.
- **Physical HVAC, Refrigerant & Safety Limits:** Published technical, service, and wireless interface manuals (`SRK-T-250/255/329/359`, `SCM-T-264/307`, `RKW502A200*`/`RKZ012A106*`) via [MHI Thermal Systems](https://www.mhi-mth.co.jp/en/products/detail/room_air-conditioner.html), [MHIAE](https://mhiae.com/), and [S-Klima](https://www.s-klima.de/).
- **Apple HomeKit & Cryptographic Standards:** Apple *HomeKit Accessory Protocol Specification (Non-Commercial Version, Release R2)*, [`apple/HomeKitADK`](https://github.com/apple/HomeKitADK) SRP-3072 test vectors, [`homebridge/fast-srp-hap`](https://github.com/homebridge/fast-srp-hap), and IETF RFCs ([5054](https://www.rfc-editor.org/rfc/rfc5054), [5869](https://www.rfc-editor.org/rfc/rfc5869), [7748](https://www.rfc-editor.org/rfc/rfc7748), [8032](https://www.rfc-editor.org/rfc/rfc8032), [8439](https://www.rfc-editor.org/rfc/rfc8439), [9110](https://www.rfc-editor.org/rfc/rfc9110)/[9112](https://www.rfc-editor.org/rfc/rfc9112), [1918](https://www.rfc-editor.org/rfc/rfc1918)/[4193](https://www.rfc-editor.org/rfc/rfc4193)/[5737](https://www.rfc-editor.org/rfc/rfc5737)).

See **[ACKNOWLEDGMENTS.md](ACKNOWLEDGMENTS.md)** and **[NOTICE](NOTICE)** for the complete bibliography and attribution notices.

---

## Contributing, Agent Guidelines & Security

- Full source attributions and technical bibliography: [ACKNOWLEDGMENTS.md](ACKNOWLEDGMENTS.md)
- Contribution workflow and synthetic-test rules: [CONTRIBUTING.md](CONTRIBUTING.md)
- Mandatory architecture, safety, and privacy guardrails for AI coding agents: [AGENTS.md](AGENTS.md)
- Security and physical-safety reporting: [SECURITY.md](SECURITY.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)

## License

Copyright 2026 kepz62 and PolarBar Contributors. Licensed under the [Apache License, Version 2.0](LICENSE). Redistributions must retain the attribution, non-affiliation, and physical-risk notices in [NOTICE](NOTICE).
