# Acknowledgments & Technical Sources

**PolarBar** is a clean-room Swift application built exclusively against Apple's standard macOS system frameworks (`SwiftUI`, `AppKit`, `Network`, `Security`, `CryptoKit`, `CoreImage`, and `IOKit`). It bundles **zero** third-party source code, **zero** external Swift packages, **zero** proprietary vendor SDKs, and **zero** decompiled firmware or redistributed vendor manuals.

However, PolarBar's local-network interoperability, firmware quirk handling, physical compressor and reversing-valve safety guardrails, and HomeKit cryptography would not have been possible without the open-source researchers, community maintainers, technical manual authors, and standards bodies cited below.

> [!IMPORTANT]
> **Clean-Room Reference & Upstream Non-Endorsement**
>
> All external projects, technical manuals, cryptographic test suites, and open standards listed in this document were consulted strictly as factual interoperability, hardware-limit, and protocol-verification references. **None of the credited individuals, open-source projects, standards organizations, or hardware manufacturers are affiliated with PolarBar, endorse PolarBar, or bear any responsibility or liability for PolarBar's behavior.**

---

## 1. Local Wire Protocol & OTA Firmware Interoperability

Because compatible room air-conditioner Wi-Fi modules do not have an officially published local LAN API specification for TCP port `51443` (`/beaver/command`, mDNS `_beaver._tcp`), `LocalRACConnector` relies on factual wire-format research documented by the open-source smart-home community:

- **`Mitsubishi-WF-RAC-Integration`** — originally created by **[`jeatheak`](https://github.com/jeatheak)**, maintained by **[`blues-sechseck`](https://github.com/blues-sechseck)**, and community contributors (*MIT License*):
  - Active upstream repository: https://github.com/blues-sechseck/Mitsubishi-WF-RAC-Integration
  - Original repository: https://github.com/jeatheak/Mitsubishi-WF-RAC-Integration
  - **Referenced concepts:** HTTP/HTTPS `:51443` `/beaver/command/<cmd>` JSON command envelopes (`getDeviceInfo`, `getAirconStat`, `setAirconStat`, `updateAccountInfo`, `deleteAccountInfo`), Base64 `airconStat` `COMMAND` + `RECEIVE` binary frame layout, `modelNr` capability flags, vertical/horizontal vane bitmasks, TLV sensor telemetry tags (`0x80 0x20` indoor return-air temperature, `0x80 0x10` outdoor ambient temperature, `0x94 0x10` `0.25 kWh` energy counter), 8-bit ADC thermistor lookup curves, CRC-16/CCITT-FALSE framing, and community issue-tracker documentation of 2025–2026 Account Management V2 OTA firmware behavior (`WF-RAC-HTTPS 033/222`, `WF-RAC 010/142`, `WCBN4612L 054/999`: `apiVer: "2.0"`, MAC-shared account slot, and `opemode: 0`).
- **`MHI-AC-Ctrl`** — **[`absalom-muc`](https://github.com/absalom-muc)** and contributors (*MIT License*):
  - Repository: https://github.com/absalom-muc/MHI-AC-Ctrl
  - **Referenced concepts:** Hardware and `CNS` internal accessory-bus documentation (`Hardware.md`, `SPI.md`) describing indoor mainboard register semantics, `9600 bps` serial accessory link constraints (motivating single-flight `>= 1.1 s` TCP request serialization), thermistor behavior, defrost/compressor status flags, and hardware fault mapping.
- **ioBroker & openHAB `WF-RAC` / Smart M-Air Communities:**
  - **`ioBroker.mhi-wfrac`** by **[`hacki11`](https://github.com/hacki11)** and contributors: https://github.com/hacki11/ioBroker.mhi-wfrac
  - **openHAB Add-ons** community discussions and contributors: https://github.com/openhab/openhab-addons
  - **Referenced concepts:** Cross-checking regional indoor unit variants (`SRK`, `SRF`, `SRR`, `FDTC`) and OTA firmware regression behavior across local integrations.

---

## 2. Physical HVAC Hardware, Refrigerant & Safety Documentation

PolarBar's `ConservativeClimateController`, Multi-Split shared-condenser conflict rules, and pairing-slot protections are grounded in physical operating envelopes published in manufacturer technical, service, and wireless interface manuals *(cited under nominative fair use; PolarBar is completely unaffiliated with Mitsubishi Heavy Industries, Ltd. or its distributors)*:

- **Wall-Split Indoor Unit Technical Manuals (`SRK-ZS`, `SRK-ZSX`, `SRK-ZR`, `SRK-ZT`):**
  - *Mitsubishi Heavy Industries Thermal Systems — Inverter Wall Mounted Type Room Air-Conditioner Technical Manuals*, series **`SRK-T-250`**, **`SRK-T-255`**, **`SRK-T-329`**, and **`SRK-T-359`**.
  - **Referenced physical limits:** `CNS` internal serial interface constraints, `18.0–30.0 °C` (`0.5 °C` step) standard setpoint window, `10.0 °C` Night Setback / Frost Protection mode (`.heat` only), MCU-managed fan behavior in `.dry` mode, ~2-hour post-shutoff `Self-Clean` drying operation, and `E1`–`E59` indoor/outdoor fault codes (blocking `power: true` while keeping Emergency `power: false` available at all times).
- **Multi-Split Outdoor Condenser Technical Manuals (`SCM-ZS`):**
  - *Mitsubishi Heavy Industries Thermal Systems — Inverter Multi System Air-Conditioners Technical Manuals*, series **`SCM-T-264`** and **`SCM-T-307`**.
  - **Referenced physical limits:** Single shared 4-way refrigerant reversing valve (`20S`) cycle exclusivity across indoor units on one outdoor condenser, `Terminal 3` inter-unit serial bus polling latency requiring two-phase cross-cycle transitions (`Phase 1 Power OFF -> >= 4.0 s dwell -> live post-dwell status re-poll -> Phase 2 Power ON`), Operation Mode Conflict Standby (including `.auto` conflict rules alongside active siblings), and the outdoor PCB's 3-minute (`180 s`) compressor pressure-equalization restart delay.
- **Wireless LAN Interface User's & Installation Manuals (`WF-RAC` / Built-in `-WF` / `WCBN4612L`):**
  - Document series **`RKW502A200*`** and **`RKZ012A106*`**.
  - **Referenced physical limits:** 2.4 GHz `802.11b/g/n` module transport, mDNS `_beaver._tcp` on port `51443`, the **4-account non-volatile pairing table limit** (motivating PolarBar's explicit opt-in pairing and own-`operatorId`-only unpairing), and the Smart M-Air *Vacant Property* setpoint envelope (`10.0–17.5 °C` in `.heat`, `30.5–33.0 °C` in `.cool`).
- **Public Technical & Datasheet Portals:**
  - MHI Thermal Systems (Global): https://www.mhi-mth.co.jp/en/products/detail/room_air-conditioner.html
  - MHI Air-Conditioning Europe (MHIAE): https://mhiae.com/
  - S-Klima (Stulz GmbH technical library): https://www.s-klima.de/

---

## 3. Apple HomeKit (`HAP-IP`) & Cryptographic Reference Vectors

PolarBar's optional local HomeKit bridge (`HAPBridgeServer`, `HAPSRP3072`, `HAPCryptoSession`) is an independent, non-commercial, uncertified personal hobby implementation verified against public specifications and test vectors:

- **Apple *HomeKit Accessory Protocol Specification (Non-Commercial Version, Release R2)*:**
  - Service and characteristic schemas for `AccessoryInformation` (`0x3E`), `HeaterCooler` (`0xBC`), and `TemperatureSensor` (`0x8A`), plus `Pair-Setup`, `Pair-Verify`, `/pairings`, `EVENT/1.0` push notifications, and `POST /identify`.
- **Apple `HomeKitADK`** (*Apache License 2.0*):
  - Repository: https://github.com/apple/HomeKitADK
  - **Referenced test vectors & notes:** Public cryptographic notes (`Documentation/crypto.md`), 3072-bit SRP-6a reference test vectors (`Tests/HAPCryptoTest.c`), `PAD384(A)` server proof (`M2`) padding rules, and non-trivial 8-digit setup-code rejection rules (`HAPAccessorySetupIsValidSetupCode`).
- **`Homebridge/fast-srp-hap`** (*MIT License*):
  - Repository: https://github.com/homebridge/fast-srp-hap
  - **Referenced concepts:** Secondary independent cross-verification of HAP SRP-6a `M1` vs. `M2` leading-zero padding behavior.

---

## 4. IETF Network, HTTP & Cryptographic Standards (RFCs)

PolarBar's pure-Swift transport, endpoint validation, and cryptographic layers implement the following public IETF specifications (https://www.rfc-editor.org/):

- **[RFC 5054](https://www.rfc-editor.org/rfc/rfc5054):** Using the Secure Remote Password (SRP) Protocol for TLS Authentication (`3072`-bit safe prime `N`, generator `g = 5`).
- **[RFC 5869](https://www.rfc-editor.org/rfc/rfc5869):** HMAC-based Extract-and-Expand Key Derivation Function (`HKDF-SHA-512`).
- **[RFC 7748](https://www.rfc-editor.org/rfc/rfc7748):** Elliptic Curves for Security (`X25519` key agreement and `§6.1` all-zero shared-secret rejection).
- **[RFC 8032](https://www.rfc-editor.org/rfc/rfc8032):** Edwards-Curve Digital Signature Algorithm (`Ed25519`).
- **[RFC 8439](https://www.rfc-editor.org/rfc/rfc8439):** `ChaCha20` and `Poly1305` for IETF Protocols (authenticated HAP session framing).
- **[RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) & [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112):** HTTP Semantics and HTTP/1.1 message syntax, header field-name validation, and anti-smuggling framing.
- **[RFC 1123](https://www.rfc-editor.org/rfc/rfc1123), [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918), [RFC 4193](https://www.rfc-editor.org/rfc/rfc4193) & [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737):** Hostname syntax, private IPv4/IPv6 ULA local-LAN SSRF and DNS-rebinding guards, and `TEST-NET` documentation/unit-test IP blocks.
