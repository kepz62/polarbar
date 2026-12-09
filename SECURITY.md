# Security Policy

## Project Scope

**PolarBar** (`0.9.0`, pre-1.0) is an independent, vibe-coded (AI-assisted) personal open-source hobby project provided strictly **"AS IS"** without warranty, support contract, or guaranteed response SLA ([LICENSE](LICENSE), [NOTICE](NOTICE)).

Because PolarBar controls physical HVAC hardware over your LAN, stores pairing credentials (`0600`), opens a Unix IPC socket (`getpeereid`), and runs an optional local HomeKit bridge, security and physical-safety reports are reviewed best-effort.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.9.x` (latest `main`) | Best-effort security & safety fixes |
| `< 0.9.0` | Unsupported |

## Reporting a Security Vulnerability

**Do not open a public GitHub issue for undisclosed security vulnerabilities** (such as IPC auth bypass, SSRF / DNS-rebinding bypass, TLS pinning bypass, or HomeKit cryptographic bugs).

Report security issues privately via **GitHub Private Vulnerability Reporting**:

1. Open the **Security** tab of this repository.
2. Click **Report a vulnerability** (`Security Advisories -> New draft security advisory`).
3. Include:
   - Affected component (`UnitHTTPTransport`, `EndpointSecurityValidator`, `ControlIPCServer`, `HAPBridgeServer`, `ConservativeClimateController`, etc.);
   - Minimal reproduction or PoC using **synthetic RFC 5737 IPs / synthetic IDs only** (redact real MACs, `operatorId`s, and home network details);
   - Host, LAN, or physical-equipment impact.

## Physical HVAC Safety Bugs

Bugs that risk unsafe hardware commands (such as Multi-Split mode collisions, compressor short-cycling, or blocked Power-OFF paths) without an exploitable security boundary can be reported either privately or via the public Bug Report template with personal network info redacted.
