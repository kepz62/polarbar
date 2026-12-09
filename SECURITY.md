# Security Policy

## Project Scope & Expectations

**PolarBar** is an independent, non-commercial personal open-source hobby project provided strictly **"AS IS"** without warranty, support contract, or guaranteed response SLA (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

That said, because PolarBar communicates with physical HVAC hardware over a local network, manages local pairing credentials (`0600`), exposes a local Unix domain IPC socket (`getpeereid`), and runs an optional local HomeKit Accessory Protocol (HAP-IP) bridge, we take host, network, cryptographic, and physical-hardware safety issues seriously.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.9.x` (latest `main`) | Best-effort security & safety fixes |
| `< 0.9.0` | Unsupported |

## Reporting a Vulnerability Privately

**Please do NOT open a public GitHub Issue for undisclosed security vulnerabilities** (such as local privilege escalation, IPC authentication bypass, SSRF / DNS-rebinding bypass, TLS certificate-pinning bypass, or HomeKit HAP cryptographic flaws).

Instead, please report vulnerabilities privately through **GitHub Private Vulnerability Reporting** on this repository:

1. Navigate to the **Security** tab of this GitHub repository.
2. Click **Report a vulnerability** (`Security Advisories -> New draft security advisory`).
3. Include:
   - Affected component (`UnitHTTPTransport`, `EndpointSecurityValidator`, `ControlIPCServer`, `HAPBridgeServer`, `ConservativeClimateController`, etc.);
   - Minimal reproduction steps or proof-of-concept using **synthetic RFC 5737 IPs / synthetic IDs only** (please redact all real MACs, `operatorId`s, and home network details);
   - Assessment of host, LAN, or physical-equipment impact.

Maintainers review private advisories on a best-effort volunteer basis and will coordinate disclosure once a fix is available on `main`.

## Physical Hardware Safety Issues

Bugs that could cause unsafe HVAC commands (such as Multi-Split opposing-cycle collisions, compressor short-cycling, or blocked Power-OFF paths) without an exploitable security boundary may be reported either via Private Vulnerability Reporting or via the public Bug Report template (with personal network identifiers redacted).
