# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |

## Design & Operational Guarantees
- **Read-Only Execution:** Cortex inspects host security posture without modifying registry keys, terminating processes, or installing kernel drivers or services.
- **Zero Outbound Network Connections:** Cortex operates offline and does not phone home or transmit telemetry.
- **Data Sanitization:** Avoid committing host-specific reports (`.dat`, `.seal.json`, `.pocket.json`, `cortex_report_*.txt`) or passphrases to version control.

## Reporting a Vulnerability
If you discover a security vulnerability in Cortex (such as a cryptographic flaw, parser panic, or unintended privilege/file-write issue):

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately to the repository maintainers via GitHub Security Advisories (or direct contact).
3. Include a clear description of the issue, affected version, and reproduction steps.

We will acknowledge receipt promptly and work on a fix and coordinated disclosure.
