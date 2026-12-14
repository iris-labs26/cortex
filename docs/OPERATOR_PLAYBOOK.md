# Cortex 1.0.0 Operator Playbook

> [!NOTE]
> For targeted Windows 11 host verification, 100-cycle handle soak tests, and TPM 2.0 attestation procedures, refer directly to [docs/WINDOWS_11_FIELD_VERIFICATION_PLAYBOOK.md](docs/WINDOWS_11_FIELD_VERIFICATION_PLAYBOOK.md).

Cortex answers one definitive question: **what defensive posture can this host demonstrate in a single local pass?** It is a read-oriented, non-destructive audit. It never terminates processes, modifies security policies, installs drivers, or transmits data across any network interface.

---

## 1. Core Evaluation Rules & Score Interpretation

1. **The Posture Percentage is a Weighted Composite Mean:**
   - The overall confidence score is calculated from active, applicable sensors.
   - **Scrutiny vs. Hardening:** The *Watchers* category tracks defensive monitoring scrutiny. More active security monitors (EDR agents, minifilters, ETW loggers) *reduce* the feasibility of adversary operations, which is reported separately as **Watcher Scrutiny**.
   - *Armor, Registry, Integrity, Surface,* and *Vitals* raise the hardening score when their respective checks pass.
2. **Linux Executions Validate Engine Proof & Live Vitals:**
   - On Linux hosts, Windows-specific probes (WMI, registry, ToolHelp process enumeration, TCP extended table) route through deterministic fallback stubs. Inapplicable checks set `scored = false` so they do not artificially distort posture.
   - Do not brief Linux test runs as Windows enterprise hardening assessments.
3. **Pillar Display Aggregation:**
   - Findings from the 18 sensors are routed into 4 primary dashboard quadrants:
     - **The Armor:** Host hardening, DISA STIG benchmarks (Credential Guard, Exploit Mitigations, WDAC), UEFI NVRAM status, HVCI/VBS isolation radar, and registry hardening.
     - **The Watchers:** EDR agent processes, filesystem minifilters, userland NTDLL inline hooks, ETW Threat-Intelligence sessions, and ELAM providers.
     - **The Surface:** Listening TCP ports (IPv4/IPv6), UAC `EnableLUA` posture, and kernel network flight recorders (`NetRadar`).
     - **System Vitals:** Host telemetry, CPU/RAM utilization, memory mitigation policies (DEP, ACG, SEHOP), and system uptime.
4. **Zero-Footprint Default (GUI, TUI & Headless):**
   - Running without `--output <dir>` writes zero reports to disk (no `.dat`, no `.seal.json`, no `.txt`).
   - Running with `--headless --output <dir>` is **encrypt-by-default** (writes `.dat` + `.seal.json` and prompts for a masked passphrase + confirmation on interactive TTYs unless `CORTEX_REPORT_PASSPHRASE` is set); pass `--plaintext` to also emit `cortex_report_*.txt`.
5. **Report Key Management:**
   - When exporting an encrypted `.dat` report in the GUI or TUI (`[e]`), Cortex prompts for an operator passphrase. `cortex-decode` likewise prompts interactively on a terminal when opening a passphrase-sealed `.dat` report. If no passphrase is provided on Windows, reports bind the key to `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`.

### Posture Thresholds:

| Mean Score | Status Label | Operational State |
| :---: | :---: | :--- |
| **0.80 – 1.00** | `HEALTHY` | Comprehensive hardening active; security controls verified. |
| **0.50 – 0.79** | `CAUTION` | Partial hardening; baseline gaps or moderate adversary feasibility. |
| **0.00 – 0.49** | `EXPOSED` | Critical security controls disabled, unpatched, or absent. |

---

## 2. Choosing an Execution Flow

```mermaid
flowchart TD
    Start["Target Host In Front Of You"] --> CheckOS{"Operating System?"}
    CheckOS -- Windows Elevated --> WinChoice{"Audit Preference?"}
    WinChoice -- Interactive HUD --> WinGUI["cortex.exe (Aegis-Dark Cockpit)"]
    WinChoice -- Terminal Cockpit --> WinCLI["cortex.exe --cli --ignore-stealth"]
    WinChoice -- Quiet / Scripted --> WinHeadless["cortex.exe --headless --ignore-stealth --output <dir>"]
    
    CheckOS -- Linux Lab / Appliance --> LinuxHeadless["./linux-musl/cortex --headless --ignore-stealth"]
    
    WinHeadless & LinuxHeadless --> CheckMedia{"Keep Encrypted Evidence?"}
    CheckMedia -- Yes --> SealedOutput["Pass --output <vault-dir> (encrypt-by-default)"]
    CheckMedia -- No --> PureQuiet["Omit --output (memory-only audit)"]
```

> [!WARNING]
> `--ignore-stealth` (or `--force-audit`) bypasses hypervisor brand and timing checks. Use it on authorized virtual machines and testbeds. In real-world covert red-team simulations, omit it to allow the engine to cleanly abort upon detecting sandboxes or debuggers.

> [!NOTE]
> `--headless --output <dir>` skips plaintext `cortex_report_*.txt` by default. Pass `--plaintext` if you explicitly want a readable `.txt` beside the sealed `.dat`.

---

## 3. Field Execution Procedures

### 3.1 Windows Elevated Terminal Audit
Launch from an elevated Command Prompt or PowerShell:

```cmd
cortex.exe --ignore-stealth --cli --no-plaintext --output C:\Temp\cortex-out
```

The 8-tab Ratatui terminal cockpit will render. Use `1–8` / `Tab` to switch tabs, `↑`/`↓` to select items in `5 MITRE ATT&CK` and `6 Playbook`, `[c]`/`[v]` to copy the selected Playbook Fix/Verify command, `[e]` to prompt for a passphrase and seal `.dat`, `[r]` to rescan, or `[q]`/`Esc` to exit.

To decode the forensic snapshot on the analyst workstation (you will be prompted for the passphrase):
```cmd
cortex-decode.exe C:\Temp\cortex-out\sys_diag_YYYY-MM-DD_HHMMSS.dat
```

---

## 4. Portable External Media Deployment (Zero Target Footprint)

To maintain absolute compliance with **zero-footprint design** standards during incident response:
- **Zero Host Drops:** Place `cortex` / `cortex.exe` and `cortex-decode` / `cortex-decode.exe` on external encrypted media and pass `--no-plaintext --output <vault-dir>` so target drives (`C:\`, `/`) are never written to.

```powershell
# Windows elevated headless audit to external media vault:
.\cortex.exe --ignore-stealth --headless --no-plaintext --output E:\vault
```

```bash
# Linux headless audit to external media vault:
./cortex --ignore-stealth --headless --no-plaintext --output /mnt/usb/vault
```

---

## 5. Interpreting Deep-Kernel & Telemetry Radar Findings

| Subsystem | Probed Parameters | Interpretation & Threat Indicators |
| :--- | :--- | :--- |
| **DriverRadar** | Microsoft Driver Blocklist, 8 BYOVD Drivers | Detects known vulnerable drivers (`RTCore64.sys`, `gdrv.sys`, `dbutil_2_3.sys`) abused for kernel read/write primitives. |
| **EtwTiScanner** | ELAM Provider `{F4E1897C...}`, Autologgers | Identifies adversary attempts to blind Defender ATP or suppress kernel thread/process creation callbacks. |
| **UefiSensor** | NVRAM `UEFISecureBootEnabled`, DBX Database | Detects unpatched bootkit vulnerabilities (BootHole, BlackLotus) or custom non-standard Secure Boot policies. |
| **MemoryAnomaly**| System DEP/NX, Arbitrary Code Guard (ACG), SEHOP | Verifies kernel-enforced mitigations preventing unbacked RWX memory allocation and reflective DLL injection. |
| **NetRadar** | ETW Network Flight Recorders, Defender C2 Engine | Audits `TCPIPNetworkTrace` and Defender Network Protection to identify suppressed C2 flight recording sessions. |
| **HookScanner** | Userland `ntdll.dll` Syscall Stubs | Distinguishes clean stubs from inline trampolines (`0xE9` JMP, `0xFF 25` RIP-indirect, `0x48B8` MOV RAX). |
| **MinifilterSensor**| Filesystem Minifilter Altitudes | Stratifies registered filter drivers across official Microsoft allocation bands (320000–329999 for EDR). |
| **HvciRadar** | Hypervisor-Enforced Code Integrity, VBS, Kernel DMA, System Guard | Audits virtualization-based security, HVCI lock state, DRTM launch, and kernel shadow stacks. |

---

## 6. Generated Forensic Evidence Manifest

| File Pattern | Description & Format | Handling Guidelines |
| :--- | :--- | :--- |
| `sys_diag_*.dat` | Encrypted Snapshot Payload | Hybrid ML-KEM-1024 + AES-256-GCM ciphertext. Decode with `cortex-decode`. |
| `sys_diag_*.seal.json` | Forensic Custody Seal | Cryptographic seal binding the SHA-256 Merkle root and hardware TPM 2.0 PCR quotes (`iris.attestation.v1`). |
| `cortex_report_*.txt` | Plain-Text Executive Summary | Human-readable 8-tab audit report (emitted in `--headless --output` only when `--plaintext` is passed; always suppressed by `--no-plaintext`). |

---

## 7. Automated Windows 11 Verification Gate

Run the cross-platform 12-gate Windows 11 verification simulator from the repository root:

```bash
python3 tests/simulate_windows_verification.py
```
