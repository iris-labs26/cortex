# Changelog

All notable changes to **Cortex** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-12-14 — Initial Public Release

### Added
- **19 Concurrent Read-Only Security Sensors:**
  - *Core Posture:* SecurityCenter2 & active AV/EDR watchers, Secure Boot / VBS / TPM posture, 9 registry hardening checks, driver footprint, listening TCP ports & UAC, and system vitals.
  - *DISA STIG Compliance:* Credential Guard (`WN11-CC-000075`), Exploit Mitigations / CET / DEP / ASLR (`WN11-CC-000080`), and Windows Defender Application Control (`WN11-CC-000090`).
  - *EDR Countermeasures:* In-memory `ntdll.dll` inline hook scanner, kernel filesystem minifilter altitude enumeration, and ETW Threat-Intelligence / autologger radar.
  - *Deep-Kernel & Post-Quantum Readiness:* Vulnerable driver (BYOVD) blocklist & `DriverRadar`, kernel `EtwTiScanner`, UEFI NVRAM & DBX revocation (`UefiSensor`), `MemoryAnomalyRadar`, kernel `NetRadar`, `HvciRadar` (VBS/HVCI/DMA/DRTM), and `PqcRadar`.
- **Dual-Head Operator Interface:**
  - Native `egui` / `eframe` desktop cockpit with 8 interactive tabs, dark/light themes, real-time scanning radar, and individual or full (`SCAN ALL`) sensor execution.
  - Interactive `ratatui` terminal cockpit (`--cli`) and quiet headless mode (`--headless`) with zero disk writes unless `--output <dir>` is passed.
- **MITRE ATT&CK Mapping & Remediation Playbooks:**
  - Maps findings to MITRE ATT&CK techniques and computes per-tactic Adversary Feasibility Index (AFI) scores.
  - Generates platform-specific CAT I / II / III read-only remediation commands and verification queries.
- **Cryptographic Report Sealing & Offline Decoder (`cortex-decode`):**
  - Seals reports using **Hybrid ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM** (`CRTXPQC1` envelope) with interactive passphrase prompts.
  - Emits tamper-evident SHA-256 Merkle tree custody seals (`.seal.json`) with optional hardware TPM 2.0 PCR quotes.
  - Standalone `cortex-decode` CLI verifies Merkle inclusion proofs, decrypts `.dat` payloads, and supports `--json` and `--llm-prompt` output.
- **Open-Source Community Baseline:**
  - Added MIT `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, and standardized GitHub documentation.
