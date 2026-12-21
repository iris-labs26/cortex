<div align="center">
  <img src="docs/assets/cortex-logo.svg" alt="Cortex Logo" width="120" height="120" />
  <h1>Cortex</h1>
  <p><strong>Portable, zero-install Windows &amp; Linux endpoint security auditor, DISA STIG checker, MITRE ATT&amp;CK mapper, and post-quantum forensic reporter in Rust</strong></p>
  <p>
    <a href="https://github.com/iris-labs26/cortex/releases"><img src="https://img.shields.io/badge/release-v1.1.0-blue.svg" alt="Release v1.1.0" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License: MIT" /></a>
    <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-2024%20edition-orange.svg" alt="Rust 2024 Edition" /></a>
    <a href="https://github.com/iris-labs26/cortex/actions"><img src="https://img.shields.io/badge/CI-Windows%20%26%20Ubuntu-brightgreen.svg" alt="CI: Windows & Ubuntu" /></a>
    <a href="#platform-support--honest-scope"><img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20%7C%20Linux-lightgrey.svg" alt="Platform: Windows | Linux" /></a>
  </p>
</div>

> *"In the world of zero-days, my existence came to help bring awareness to the current state of your security."*

Most security tools either require heavy installers, send your system telemetry to the cloud, or bury you in cryptic logs without explaining what is actually at risk.

**Cortex** was built to do the opposite. Think of it as a **portable security X-ray** you can carry on a USB drive or run from any folder:

- **Zero-install & read-only:** Drop it on a machine, run a scan, and close it—no installers, no kernel drivers, no Windows services, and no system changes.
- **100% offline:** Cortex never opens an outbound network socket. Your host data never leaves your hands.
- **Built for humans:** Instead of raw hex or noisy dumps, Cortex grades your defenses, shows which attack paths are open in plain English, and gives you copy-paste commands you can review before running anything yourself.
- **Protected if you save it:** When you choose to export a report, Cortex locks it with **Hybrid Post-Quantum Encryption (ML-KEM-1024 + AES-256-GCM)** and a tamper-evident **SHA-256 Merkle seal**.

> **Quick Navigation:** [Screenshots](#screenshots) · [Common Use Cases](#common-use-cases) · [How It Works](#how-it-works-in-60-seconds) · [Why Cortex?](#why-cortex) · [Platform Support](#platform-support--honest-scope) · [Quick Start](#quick-start) · [Interface & Metrics](#understanding-the-interface--metrics) · [19-Sensor Inventory](#19-sensor-inventory) · [Cryptographic Sealing](#cryptographic-sealing--attestation) · [CLI Reference](#cli-reference) · [Documentation](#documentation) · [Testing](#testing--verification) · [FAQ](#frequently-asked-questions-faq)

---

## Screenshots

### 1. Desktop GUI (`egui` — Elevated Windows Cockpit)
*Executive triad gauges, Guided Brief verdict bar, 4-pillar scorecard, plain-English priority findings with `[COPY]` fixes, `DECRYPT [D]` modal, Vim-style keyboard navigation (`[h/l]`, `[j/k]`, `[g/G]`), and Dark/Light toggle.*

![Cortex Desktop GUI Dashboard](docs/assets/cortex-gui-dashboard.png)

### 2. Interactive Terminal Cockpit (`--cli` — 8-Tab Ratatui TUI)
*Works over SSH or as an automatic fallback when OpenGL 2.0+ is unavailable, with `[c]`/`[v]` Playbook command copying, `[e]` encrypted export, and `[r]` live rescan.*

![Cortex Interactive Terminal Cockpit](docs/assets/cortex-tui-cockpit.png)

### 3. Quiet Headless Output (`--headless` — Unified 8-Tab Report)
*Structured ANSI/plain-text audit summary printed to `stdout` with zero disk writes unless `--output <dir>` is supplied.*

![Cortex Headless 8-Tab Report](docs/assets/cortex-headless-report.png)

---

## Common Use Cases

People typically reach for **Cortex** when they need fast, offline answers without installing an agent:

- **Windows 10 / 11 Hardening & DISA STIG Audit:** Check UEFI Secure Boot, VBS, Core Isolation (HVCI), Credential Guard (`LsaIso`), LSA RunAsPPL, WDAC, CET Shadow Stacks, SMBv1, and WDigest in one pass.
- **EDR / Antivirus & Kernel Integrity Inspection:** Verify whether AV/EDR agents (`SecurityCenter2`), filesystem minifilter altitudes (`320000–329999`), ETW Threat-Intelligence (`ETW-TI`), and `ntdll.dll` syscall stubs (inline `JMP` hooks) are intact—plus detect known vulnerable BYOVD drivers (`RTCore64.sys`, `gdrv.sys`, `dbutil_2_3.sys`).
- **Air-Gapped Incident Response & USB Triage:** Run directly from an encrypted USB drive (`--headless --output <vault>`) with zero host writes and post-quantum encrypted evidence (`ML-KEM-1024 + AES-256-GCM` + TPM 2.0 `PCR[0,7,11]` + SHA-256 Merkle proofs).
- **MITRE ATT&CK Exposure & Remediation Planning:** Visualize which adversary kill-chains (`VECTOR A–D`) are open on an endpoint and get prioritized CAT I / II / III verification and fix commands.
- **Post-Quantum Cryptography (PQC) Readiness Check:** Audit Windows 11 24H2+ Schannel `ML-KEM` hybrid TLS curves or Linux `OpenSSL 3.5+` / `OpenSSH` quantum-safe key exchange support.

---

## How It Works (In 60 Seconds)

If you are new to Cortex, here is the entire workflow in three simple steps:

1. **Launch (Nothing Changes on Your PC):** Run `cortex.exe` (Windows) or `./cortex` (Linux). By default it opens a clean desktop window in a **Ready** state—nothing runs automatically until you click **`SCAN ALL (19 SENSORS)`** (or **`RUN`** on a single check). Prefer a terminal or SSH? Use `--cli` for an interactive terminal cockpit or `--headless` for a quick text report.
2. **See Where You Stand:** In a few seconds, Cortex checks 19 security layers and summarizes them into three easy-to-read gauges (**Defense Strength**, **Watcher Scrutiny**, and **Attack Risk**), 8 organized tabs, a MITRE ATT&CK map, and a **Playbook** of exact commands to verify or fix each gap.
3. **Save & Verify Offline (Optional):** By default, Cortex writes **zero report files** to disk. If you choose to export (via the UI or `--output <dir>`), it creates an encrypted `.dat` archive and a `.seal.json` integrity proof that you can unlock and verify later on another machine using `cortex --decode` or the GUI **`DECRYPT (.DAT)`** button.

---

## Why Cortex?

| What You Get | What It Means in Plain English | Under the Hood (Technical) |
| :--- | :--- | :--- |
| **Zero-Install & Read-Only** | Run from a USB stick or folder without installing anything or altering OS settings. | Static MSVC (`+crt-static`) on Windows and static-PIE `musl` on Linux; zero outbound sockets; `--headless` and `--cli` write zero report files unless `--output` or `[e]` is used. |
| **19 Concurrent Checks** | Audits antivirus/EDR visibility, open ports, UEFI Secure Boot, memory guards, and OS hardening in seconds. | Tokio multi-thread orchestrator (`CortexEngine::run_audit`) running 19 async/blocking tasks over `mpsc` + `oneshot` channels. |
| **GUI + Terminal Modes** | Use the modern desktop window, or a keyboard-driven terminal cockpit if graphics aren't available. | Native `egui`/`eframe` 8-tab cockpit (`1180×780`, Dark/Light themes) with automatic fallback to `ratatui` TUI when OpenGL 2.0+ is unavailable. |
| **Actionable Playbooks** | Explains *why* a missing setting matters and gives copyable fix & verify commands—never auto-executed. | Maps exposed controls across 13 MITRE ATT&CK techniques and 8 tactics with Adversary Feasibility Index (AFI) weights and OS-specific CAT I/II/III directives. |
| **Post-Quantum Protection** | Locks exported reports with your passphrase and proves not a single byte was tampered with. | `CRTXPQC1` hybrid envelope (**FIPS 203 ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM**) paired with a 5-leaf SHA-256 Merkle tree and Windows TBS TPM 2.0 `PCR[0, 7, 11]` quotes. |

---

## Platform Support & Honest Scope

Cortex compiles and runs on both **Windows** and **Linux**, **but its security sensors are primarily built for Windows 10/11 endpoints**. Please read this matrix before interpreting scores on Linux or non-elevated Windows accounts:

| Environment | What Actually Runs | Scoring & Operational Notes |
| :--- | :--- | :--- |
| **Windows 10/11 (Elevated Administrator)** | **Full native audit** across all 19 sensors (WMI `SecurityCenter2`, Registry, ToolHelp, `GetExtendedTcpTable`, `ntdll.dll` prologue disassembly, minifilter altitudes, ETW/ELAM, DISA STIGs, UEFI/HVCI/BYOVD, Schannel PQC, and TPM 2.0 via `tbs.dll`). | Primary production target. Manifest embeds `requireAdministrator` via `build.rs`. |
| **Windows 10/11 (Standard User)** | Engine runs safely without crashing, but HKLM/admin-restricted sensors degrade. | Unreadable registry keys return `AccessDenied` (not false passes) so posture is never artificially inflated. |
| **Linux (`x86_64` GNU or musl)** | **Live Linux probes:** `VitalsSensor` (CPU/RAM/uptime via `sysinfo`), `SurfaceSensor` (listening TCP ports from `/proc/net/tcp{,6}`), and `PqcRadar` (`openssl version`, `openssl list -tls-groups`, `ssh -Q kex`, `/proc/crypto`). | Windows-only probes (`WMI`, `Registry`, `DISA STIG`, `Minifilter`, `HookScanner`, `TBS TPM`) mark themselves `Not Applicable` (`scored = false`) or return `Unsupported` stubs. **Use Linux builds to verify the engine, UI, cryptography, Linux vitals, and Linux OpenSSL/SSH PQC readiness—not as a comprehensive Linux kernel audit.** |

### Note on the Pre-Flight Environment Check (`--ignore-stealth`)
Before starting, Cortex runs a quick environment check (`check_stealth_env()`) for debuggers, timing anomalies, or VM/sandbox hardware profiles. If you are testing inside a virtual machine (like VirtualBox/VMware), container, or lab debugger:
- **Interactive terminal:** Cortex asks `[?] Continue audit in this environment? [y/N]:` before proceeding.
- **Automated runs / VMs:** Pass `--ignore-stealth` (or set `CORTEX_IGNORE_STEALTH=1`) to skip the prompt and run immediately.

---

## Quick Start

### Option 1: Download Pre-Built Binaries (Recommended — No Rust Required)

Grab the ready-to-run archive from **[GitHub Releases](https://github.com/iris-labs26/cortex/releases)** (`Cortex-v1.1.0-Release.tar.gz` + `Cortex-v1.1.0-Release.tar.gz.sha256`). It bundles standalone Windows (`cortex.exe`) and Linux (`cortex`) binaries along with `SHA256SUMS` and `GUIDE.txt`:

**Windows (PowerShell):**
```powershell
# 1. Download and extract the release archive
Invoke-WebRequest -Uri "https://github.com/iris-labs26/cortex/releases/latest/download/Cortex-v1.1.0-Release.tar.gz" -OutFile "Cortex-v1.1.0-Release.tar.gz"
tar -xzf .\Cortex-v1.1.0-Release.tar.gz
cd .\cortex-1.1.0

# 2. Verify SHA-256 checksums against SHA256SUMS
Get-FileHash .\windows-msvc\cortex.exe -Algorithm SHA256
Get-Content .\SHA256SUMS

# 3. Launch (run PowerShell as Administrator for full Windows telemetry)
.\windows-msvc\cortex.exe
```

**Linux (Bash):**
```bash
# 1. Download, verify archive checksum, and extract
curl -LO https://github.com/iris-labs26/cortex/releases/latest/download/Cortex-v1.1.0-Release.tar.gz
curl -LO https://github.com/iris-labs26/cortex/releases/latest/download/Cortex-v1.1.0-Release.tar.gz.sha256
sha256sum -c Cortex-v1.1.0-Release.tar.gz.sha256
tar -xzf Cortex-v1.1.0-Release.tar.gz
cd cortex-1.1.0

# 2. Verify binary checksums and launch (add --ignore-stealth inside VMs/containers)
sha256sum -c SHA256SUMS
./linux-musl/cortex
```
> Inside the extracted `cortex-1.1.0/` folder, open `GUIDE.txt` for a complete offline cheat sheet of every command and TUI shortcut.

### Option 2: Build from Source

**Prerequisites:**
- [Rust](https://www.rust-lang.org/tools/install) (stable toolchain, 2024 edition)
- **Windows:** Visual Studio Build Tools (MSVC C++ workload)
- **Linux:** `gcc` / `build-essential` (plus `musl-tools` if building static musl binaries)

```bash
git clone https://github.com/iris-labs26/cortex.git
cd cortex
cargo build --release
```

This produces the unified `cortex` binary in `target/release/`.

### Running Cortex

**1. Desktop GUI (Default):**
```bash
# Windows (run from an elevated Administrator prompt for full sensor coverage)
.\target\release\cortex.exe

# Linux (add --ignore-stealth inside VMs or containers)
./target/release/cortex --ignore-stealth
```
> Click **`SCAN ALL (19 SENSORS)`** to audit the whole host, click **`RUN`** next to any individual sensor module, or click **`DECRYPT (.DAT)`** (or press `D` in the dashboard) to decrypt and load a sealed `.dat` report into the cockpit.

**2. Interactive Terminal Cockpit (TUI):**
```bash
# Writes 0 files to disk unless --output <dir> is passed or [e] is pressed
./target/release/cortex --cli --ignore-stealth
```
> Inside the TUI: use `1–8` / `←`/`→` to switch tabs, `↑`/`↓` to select rows in `5. MITRE ATT&CK` and `6. PLAYBOOK`, `c` / `v` to copy the selected Playbook Fix / Verify command, `e` to prompt for a passphrase & export `.dat`, and `r` to rescan.

**3. Quiet Headless Mode (8-Tab stdout, Zero Disk Writes):**
```bash
# Prints the unified non-redundant 8-tab report to stdout and writes 0 files to disk
./target/release/cortex --headless --ignore-stealth
```

**4. Export Encrypted Reports & Verify Offline:**
```bash
# Encrypt-by-default: writes sys_diag_<ts>.dat + sys_diag_<ts>.seal.json
# Prompts for a masked passphrase + confirmation on interactive TTYs when CORTEX_REPORT_PASSPHRASE is unset
./target/release/cortex --headless --ignore-stealth --output ./vault

# Also write plaintext cortex_report_<ts>.txt alongside the encrypted .dat
./target/release/cortex --headless --plaintext --ignore-stealth --output ./vault

# Decrypt, verify Merkle proofs, and print the formatted intelligence report offline
./target/release/cortex --decode ./vault/sys_diag_<ts>.dat
```

---

## Understanding the Interface & Metrics

### Headline Gauges
| Gauge | Meaning | Interpretation |
| :--- | :--- | :--- |
| **Defense Strength (`confidence_score`)** | Weighted composite score of scored hardening sensors (`Armor`, `Registry`, `Integrity`, `Surface`, `Vitals`, `STIG`, `Kernel`). | **Higher = safer.** (`>= 80%` `HEALTHY`, `50–79%` `CAUTION`, `< 50%` `EXPOSED`). |
| **Watcher Scrutiny (`scrutiny_score`)** | Independent measure of active defensive visibility (EDR/AV agents, minifilters, ETW sessions, `ntdll` monitoring). | **Higher = more active monitoring.** Reported separately so defensive monitoring is not conflated with OS hardening. |
| **Attack Risk (`Avg AFI`)** | Average Adversary Feasibility Index across 8 MITRE ATT&CK tactics derived from detected gaps. | **Lower = safer.** Highlights which attack paths are easiest given the host's missing controls. |

### 8 Cockpit Tabs & Keyboard Shortcuts
| Key | Tab Name | Purpose |
| :---: | :--- | :--- |
| `1` | `1. OVERVIEW` | Executive quadrant grid (`THE WATCHERS`, `THE ARMOR`, `THE SURFACE`, `SYSTEM VITALS`) |
| `2` | `2. EDR RADAR` | Filesystem minifilter altitude ladder (`320000–329999`) & `ntdll.dll` inline hook disassembly |
| `3` | `3. KERNEL & PQC` | Vulnerable drivers (BYOVD), ETW-TI, UEFI Secure Boot/DBX, memory mitigations, NetRadar, HVCI/VBS, and PQC readiness |
| `4` | `4. DISA STIG` | Compliance matrix for Credential Guard, Exploit Mitigations (CET/DEP/ASLR), and WDAC |
| `5` | `5. MITRE ATT&CK` | Tactic feasibility breakdown and projected multi-step attack paths (`VECTOR A–D`) |
| `6` | `6. PLAYBOOK` | Prioritized CAT I / II / III read-only remediation commands and verification queries |
| `7` | `7. REPORT PREVIEW` | Formatted plain-text report, custody seal JSON, and optional AI schema preview |
| `8` | `8. CUSTODY & MERKLE` | Hardware TPM 2.0 PCR quote state and 5-leaf SHA-256 Merkle tree inclusion proofs |

In the desktop GUI, use `1–8` or `←`/`→` to switch tabs, `T` to toggle Dark/Light mode, `G` for Guided Brief vs. Technical Analyst mode, `F` to filter findings, and `?` for shortcuts.

---

## 19-Sensor Inventory

```mermaid
flowchart LR
    Engine["CortexEngine (Tokio Multi-Thread)"] --> Sensors["19 Concurrent Sensors"]
    Sensors --> Snapshot["Snapshot (Weighted Scores + 4 Quadrants)"]
    Snapshot --> UI["GUI (egui) / TUI (ratatui)"]
    Snapshot --> MITRE["MITRE ATT&CK + Playbook"]
    Snapshot --> Crypto["CRTXPQC1 (.dat) + Merkle/TPM (.seal.json)"]
    Crypto --> Decode["cortex --decode / GUI Decrypt"]
```

| Group | Sensors | Source Module |
| :--- | :--- | :--- |
| **Core Posture (6)** | `WatcherSensor`, `ArmorSensor`, `RegistrySensor` (9 checks), `IntegritySensor`, `SurfaceSensor`, `VitalsSensor` | `src/sensors/*.rs` |
| **DISA STIG (3)** | `CredentialGuardSensor` (`WN11-CC-000075`), `ExploitMitigationSensor` (`WN11-CC-000080`), `WdacSensor` (`WN11-CC-000090`) | `src/sensors/stigs/` |
| **EDR Countermeasures (3)** | `HookScanner` (`0xE9`/`0xFF 25`/`0x48B8` in `ntdll.dll`), `MinifilterSensor`, `EtwRadar` | `src/sensors/countermeasures/` |
| **Deep-Kernel & PQC (7)** | `DriverRadar` (BYOVD catalog), `EtwTiScanner`, `UefiSensor` (Secure Boot/DBX), `MemoryAnomalyRadar`, `NetRadar`, `HvciRadar` (VBS/HVCI/DMA/DRTM), `PqcRadar` | `src/sensors/kernel/` |

---

## Cryptographic Sealing & Attestation

### Hybrid Post-Quantum Envelope (`CRTXPQC1`)
Encrypted `.dat` files (`sys_diag_*.dat` and `*.txt.dat`) use a custom authenticated wire format (`src/exporter.rs`, `src/utils/crypto_helper.rs`):

```text
[ "CRTXPQC1" (8 B) ] || [ ML-KEM-1024 Ciphertext (1568 B) ] || [ AES-GCM Nonce (12 B) ] || [ Ciphertext + 16 B Tag ]
```

1. **Key Derivation:** An operator passphrase (entered via GUI/TUI modal prompt) feeds `HKDF-SHA256` to produce a 32-byte `classical_key`. On Windows when no passphrase is supplied, `HKDF-SHA256` binds to `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`. If neither is available, Cortex refuses to seal rather than using a static key.
2. **Post-Quantum KEM:** `classical_key` is mixed with a **NIST FIPS 203 ML-KEM-1024** shared secret via `HKDF-SHA256` to derive the 256-bit `AES-256-GCM` content key.
3. **Offline Decoding:** `cortex --decode` (and the GUI `DECRYPT` modal) supports both `CRTXPQC1` and legacy pre-PQC `[nonce || ciphertext]` payloads, validates the 5-leaf SHA-256 Merkle tree (`Armor`, `Scores`, `Surface`, `Vitals`, `Watchers`), and rejects any modified byte.

### Hardware Attestation (`.seal.json`)
`create_forensic_custody_seal()` binds the snapshot's SHA-256 Merkle root, UTC timestamp, and Windows TBS hardware TPM 2.0 `PCR[0, 7, 11]` digest (`tbs.dll`) into `iris.attestation.v1`. On non-Windows hosts or systems without TPM 2.0, TPM status is explicitly recorded as `Unsupported`, `NotDetected`, or `Disabled`.

---

## CLI Reference

### `cortex`
| Flag | Description |
| :--- | :--- |
| `--cli` | Launch the interactive 8-tab `ratatui` terminal cockpit (`c`/`v` copy Playbook fixes, `e` passphrase exfiltration, `r` rescan; writes 0 files unless `--output` or `e` is used). |
| `--headless` | Print the full non-redundant 8-tab report to `stdout` and exit (zero disk writes unless `--output` is given; encrypt-by-default when persisting). |
| `--output <dir>` | Write exported artifacts (`.dat`, `.seal.json`, optional `.txt`) to `<dir>`. |
| `--plaintext` | Opt in to writing plaintext `cortex_report_*.txt` when using `--headless --output <dir>`. |
| `--no-plaintext` | Always suppress plaintext `cortex_report_*.txt` output (overrides `--plaintext`). |
| `--pocket` | Also emit `.pocket.json` and `.pocket.v2.json` offline AI/RAG envelopes when persisting reports. |
| `--ignore-stealth` / `--force-audit` | Bypass VM/sandbox/debugger environment checks (`CORTEX_IGNORE_STEALTH=1` does the same). |

### Offline Decryption (`cortex --decode`)
| Usage | Description |
| :--- | :--- |
| `cortex --decode <report.dat>` | Decrypt `.dat` (prompts interactively for passphrase if needed), verify Merkle leaves, and print the readable report. |
| `cortex --decode <report.dat> --json` | Print raw decrypted JSON snapshot. |
| `cortex --decode <report.dat> --llm-prompt` | Emit a sanitized, self-contained prompt summarizing posture, exposed techniques, and remediation hints for offline LLM triage. |

---

## Documentation

| Topic | Document |
| :--- | :--- |
| **System Architecture** | [docs/Overview/Cortex-System-Architecture.md](docs/Overview/Cortex-System-Architecture.md) |
| **Master Command Reference** | [docs/Overview/Cortex-Master-Command-Reference.md](docs/Overview/Cortex-Master-Command-Reference.md) |
| **Cryptography & Merkle Verification** | [docs/Overview/Cortex-Cryptography-and-Merkle-Verification-Reference.md](docs/Overview/Cortex-Cryptography-and-Merkle-Verification-Reference.md) |
| **Quantum-Safe (PQC) Readiness** | [docs/Overview/Cortex-Quantum-Safe-Readiness-Reference.md](docs/Overview/Cortex-Quantum-Safe-Readiness-Reference.md) |
| **Operator Playbook** | [docs/OPERATOR_PLAYBOOK.md](docs/OPERATOR_PLAYBOOK.md) |
| **Windows 11 Field Verification** | [docs/WINDOWS_11_FIELD_VERIFICATION_PLAYBOOK.md](docs/WINDOWS_11_FIELD_VERIFICATION_PLAYBOOK.md) |
| **Developer Guide & Cross-Compilation** | [docs/DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md) |
| **Project State & Changelog** | [PROJECT_STATE.md](PROJECT_STATE.md), [CHANGELOG.md](CHANGELOG.md) |

---

## Testing & Verification

```bash
# Formatting and strict lint check
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

# Run all 239 Cargo tests (unit, bin, decoder, adversarial simulation, Linux harness)
cargo test
```

---

## Frequently Asked Questions (FAQ)

<details>
<summary><strong>Does Cortex modify registry keys, services, or system settings?</strong></summary>
<p>No. Cortex is strictly read-only. Remediation commands in the <strong>Playbook</strong> and <strong>DISA STIG</strong> tabs are shown for manual operator review and copy-paste only—nothing is ever auto-executed.</p>
</details>

<details>
<summary><strong>Why did Cortex open the terminal cockpit (TUI) instead of the GUI inside VirtualBox?</strong></summary>
<p>The desktop GUI uses <code>eframe</code> / <code>egui_glow</code>, which requires <strong>OpenGL 2.0+</strong>. VirtualBox Windows guests without 3D Acceleration + Guest Additions fall back to Microsoft's OpenGL 1.1 software renderer, triggering Cortex's automatic TUI fallback. Enable <code>VBoxSVGA</code> + 3D Acceleration + Guest Additions to use the GUI, or see <a href="docs/issues/virtualbox-windows-tui-fallback.md">docs/issues/virtualbox-windows-tui-fallback.md</a>.</p>
</details>

<details>
<summary><strong>Why does Cortex warn about a VM / sandbox when starting?</strong></summary>
<p>Cortex includes an anti-analysis pre-flight check (debugger, timing, and VM/low-RAM probes). Pass <code>--ignore-stealth</code> (or set <code>CORTEX_IGNORE_STEALTH=1</code>) when auditing inside VirtualBox, VMware, QEMU, or containers.</p>
</details>

<details>
<summary><strong>Why doesn't <code>--headless --output ./vault</code> write a <code>.txt</code> file by default?</strong></summary>
<p>Headless persistence is <strong>encrypt-by-default</strong> so sensitive vulnerability findings never sit in cleartext on target media. It writes <code>sys_diag_*.dat</code> and <code>.seal.json</code>, and prompts for a passphrase on interactive terminals. Pass <code>--plaintext</code> if you also want <code>cortex_report_*.txt</code>.</p>
</details>

<details>
<summary><strong>Why do Post-Quantum TLS fixes fail on Windows 10?</strong></summary>
<p>Native Schannel ML-KEM hybrid TLS curves (<code>Enable-TlsEccCurve -Name "x25519_mlkem768"</code>) require <strong>Windows 11 24H2+</strong> or <strong>Windows Server 2025+</strong> (or OpenSSL 3.5+ on Linux).</p>
</details>

---

## Contributing, Security & License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, PR standards, and read-only invariants.
- **Security Policy:** See [SECURITY.md](SECURITY.md) for responsible disclosure and supported versions.
- **License:** Distributed under the [MIT License](LICENSE).
