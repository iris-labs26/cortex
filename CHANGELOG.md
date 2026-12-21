# Changelog

All notable changes to **Cortex** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.1.0] - 2026-12-21 — Unified Binary & GUI Vault Decryption

### Changed
- **Unified Single-Binary Architecture (`cortex --decode` / `cortex decode`):**
  - Merged `cortex-decode` into the primary `cortex` binary via `src/decoder.rs`, eliminating the separate executable while preserving `CRTXPQC1` (`ML-KEM-1024 + AES-256-GCM`) and legacy pre-PQC `.dat` decryption, 5-leaf Merkle verification, `--json`, and `--llm-prompt`.
- **GUI Decrypt Modal (`DECRYPT (.DAT)` / `D`):**
  - Added a `DECRYPT (.DAT)` button on the Ready/Scanner screen and a `DECRYPT` button (hotkey `D`) in the Dashboard footer with native OS file picker (`GetOpenFileNameW` on Windows, `zenity` on Linux), masked passphrase input with `zeroize`, **Decrypt & Load Cockpit** (loads `.dat` `Snapshot` into all 8 dashboard tabs), and **Decrypt & Save File** (`.decrypted.json` / `.decrypted.txt` with `0o600` POSIX permissions).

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
- **Cryptographic Report Sealing & Unified Offline Decoder (`--decode` + GUI Decrypt):**
  - Seals reports using **Hybrid ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM** (`CRTXPQC1` envelope) with interactive passphrase prompts.
  - Emits tamper-evident SHA-256 Merkle tree custody seals (`.seal.json`) with optional hardware TPM 2.0 PCR quotes.
  - Unified `cortex --decode` CLI and GUI **`DECRYPT (.DAT)`** modal verify Merkle inclusion proofs, decrypt `.dat` / `.txt.dat` payloads, load snapshots into the 8-tab cockpit, and support `--json` and `--llm-prompt` output.
- **Open-Source Community Baseline:**
  - Added MIT `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, and standardized GitHub documentation.
