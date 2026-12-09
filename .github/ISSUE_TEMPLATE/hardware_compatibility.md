---
name: Hardware Compatibility Report
about: Report tested compatibility (or quirks) with an AC indoor/outdoor unit or Wi-Fi firmware revision
title: "[Hardware] "
labels: ["hardware-compatibility"]
---

> **Privacy Reminder:** Never post your unit's real MAC address / `airconId`, `operatorId`, HomeKit PIN, or real home LAN IP address!

## Hardware Details
- **Indoor Unit Model(s):** (e.g. `SRK35ZSX-W`, `SRF25ZS-W`, `FDTC25VH`)
- **Outdoor Condenser Topology:** Single-Split (`standalone`) / Multi-Split shared outdoor unit (model if known)
- **Wi-Fi Adapter / Built-in Module & Firmware Version:** (e.g. `WF-RAC`, firmware `025` / `029` / `033`)
- **Transport Protocol Detected:** `HTTPS` (TLS 1.2 / TLS 1.3) or legacy `HTTP`
- **Decoded `modelNr` (if known from `--debug`):** (`0`, `1`, or `2`)

## What Works
- [ ] LAN Discovery (mDNS / `/24` sweep / custom IoT VLAN `/24`)
- [ ] Local Pairing & Unpairing (4-slot inspector accurate)
- [ ] Power, Modes (`Auto`, `Cool`, `Heat`, `Dry`, `Fan`), Target Temperature (`0.5 °C` steps), Fan Speeds
- [ ] Vertical Louver (`UD`) / Horizontal Louver (`LR`) / `3D Auto` / `Self-Clean`
- [ ] Indoor & Outdoor Temperature Telemetry / Cycle Energy (`kWh`)
- [ ] Apple HomeKit Bridge (`HeaterCooler` & `TemperatureSensor`)
- [ ] `polarbar` CLI

## Observed Quirks or Unsupported Features
Describe any controls, status banners, or response codes that behaved unexpectedly:
