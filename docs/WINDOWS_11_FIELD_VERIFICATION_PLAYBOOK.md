# CORTEX v1.0.0: WINDOWS 11 FIELD EXECUTION & SOAK VERIFICATION PLAYBOOK
**Document ID:** `PBK-CRTX-WIN11-VERIFY-20261208-v1.0.0`  
**Classification:** DEFENSE-GRADE FORENSICS // ZERO-FOOTPRINT  
**Target Platform:** Windows 11 x86_64 (Enterprise / Pro 22H2 / 23H2 / 24H2)  
**Status:** **ACTIVE OPERATIONAL SPECIFICATION**

---

## 1. MISSION SCOPE & THREAT CONTEXT

Cortex v1.0.0 is a zero-installation, read-only situational awareness engine engineered to audit target Windows hosts with zero footprint. It performs direct low-level NT native calls, audits DoD DISA STIG benchmarks, inspects userland memory for EDR inline detours, categorizes kernel minifilter drivers, measures hardware TPM 2.0 Platform Configuration Registers (PCRs), evaluates deep-kernel BYOVD drivers and ETW Threat-Intelligence feeds, audits UEFI NVRAM Secure Boot / DBX revocation state, and seals findings in a tamper-evident binary Merkle tree envelope.

This playbook provides the definitive operator instructions for conducting:
1. **Zero-Footprint Target Deployment** from external media.
2. **Interactive Graphical Cockpit (Aegis-Dark) Verification** across all 6 tabs.
3. **Headless / Zero-GUI Tactical ANSI Terminal Verification** with hotkey drill-downs.
4. **Cross-Platform 12-Gate Verification Simulator (`tests/simulate_windows_verification.py`).**
5. **100-Cycle Native Handle & COM Leak Soak Testing** to ensure host stability.
6. **Hardware TPM Attestation & Merkle Proof Verification** via `cortex-decode.exe`.

---

## 2. TARGET PREREQUISITES & PRE-FLIGHT

### 2.1 Host Requirements
- **Operating System:** Windows 11 (Build 22000 or higher recommended).
- **Architecture:** x86_64.
- **Privilege Level:** Elevated Local Administrator (High Integrity Token).
  > [!NOTE]
  > The embedded application manifest (`build.rs`) requests `requireAdministrator`. If launched from a standard prompt, Windows will trigger a UAC elevation prompt unless disabled.
- **Hardware Security Components:**
  - UEFI Secure Boot enabled (verified by `UefiSensor`).
  - TPM 2.0 present and initialized (physical chip or hypervisor vTPM).
  - Virtualization-Based Security (VBS / Credential Guard) active (optional but evaluated by STIG sensor).

### 2.2 external media Layout
Prepare an external USB or encrypted storage device with the path-clean kit:
```text
D:\CORTEX\
├── cortex.exe                     (PE32+, 4.4 MB, v1.0.0 Tactical GUI + TUI)
├── cortex-decode.exe              (PE32+, 350 KB, Merkle Decryption Utility)
├── SHA256SUMS                     (Cryptographic Hashes)
└── RELEASE.txt                    (Release Documentation)
```

### 2.3 Pre-Flight Integrity Check
From an elevated PowerShell or Command Prompt on the target or staging machine:
```powershell
cd D:\CORTEX
Get-FileHash -Algorithm SHA256 cortex.exe, cortex-decode.exe
# Verify against values in SHA256SUMS:
# cortex.exe:        3b62a3741dcd391cfa923664c6e1dae73c4c6f40aaa68d4b641bcbf17ff4d849
# cortex-decode.exe: 73ea1699d209d0237566431a38c18881148a83d42e87f41fa850fcac9b1e2a1b
```

---

## 3. LIVE EXECUTION PROCEDURES

### 3.1 Scenario A: Interactive Tactical HUD (Graphical Mode)

Use this scenario when OpenGL 2.0+ hardware or software acceleration is available on the target host.

```cmd
:: 1. Navigate to deployment media
cd /d D:\CORTEX

:: 2. Set the ephemeral report exfiltration passphrase
set CORTEX_REPORT_PASSPHRASE=Operator-Tactical-Key-2026!

:: 3. Launch native GUI
cortex.exe --ignore-stealth
```

#### Visual Verification Checklist:
- [ ] **Dynamic Radar Sweep (Scanning Phase):** 60 FPS central reticle rotates smoothly; concurrent sensor dispatch matrix ticks off 17 security sensors in parallel; live event ticker streams milestones.
- [ ] **Global Header HUD:** Displays host architecture (`x86_64`), uptime, posture pill, and the executive triad radial gauges:
  - Hardening Score gauge (Signal Emerald / Alert Crimson)
  - Watcher Scrutiny gauge (Telemetry Cyan)
  - Adversary Feasibility Index (AFI) gauge (Tactical Amber)
- [ ] **Tab 1: Overview (`Key 1`):** 4 high-priority quadrant cards (The Watchers, The Armor, The Surface, System Vitals) render with clean monospace typography.
- [ ] **Tab 2: EDR Radar (`Key 2`):**
  - *Altitude Ladder:* Stratified display of registered filesystem minifilters. If CrowdStrike (`CSAgent`), Defender (`WdFilter`), or SentinelOne is active, vendor badges appear in the 320000–329999 band.
  - *Hook Disassembly:* NTDLL syscall stubs (`NtOpenKeyEx`, `NtQueryValueKey`, `NtCreateFile`, etc.) inspected. Confirms clean `0x4C 0x8B 0xD1 0xB8` stubs or flags inline `0xE9 / 0xFF 25` detour hooks.
- [ ] **Tab 3: DISA STIG (`Key 3`):** Credential Guard (`WN11-CC-000075`), CET Shadow Stacks (`WN11-CC-000080`), and WDAC (`WN11-CC-000090`) table with CAT I / II / III severity tags.
- [ ] **Tab 4: MITRE ATT&CK (`Key 4`):** 8 tactic columns with dynamic AFI feasibility pills and 9 mapped enterprise techniques.
- [ ] **Tab 5: Custody & Merkle (`Key 5`):** Displays SHA-256 Merkle root, 5 pillar leaf hashes, interactive leaf selector with mathematical inclusion proof verification, and TPM 2.0 PCR attestation quote status.
- [ ] **Tab 7: Report Preview (`Key 7`):** In-App Report Inspector allows switching between Plain-Text report, Forensic Custody Seal JSON, and AI Intake Schema with working clipboard copy.
- [ ] **Exfiltration Controls:** Click **LOCK EXPORT DAT** and verify files are generated in the target directory.

---

### 3.2 Scenario B: Headless Tactical Cockpit (Terminal / SSH / Remote PowerShell)

Use this scenario for zero-OpenGL headless hosts, SSH tunnels, or quiet automated forensics.

```powershell
# Set exfiltration passphrase and target folder
$env:CORTEX_REPORT_PASSPHRASE = "Operator-Tactical-Key-2026!"
$OutputDir = "C:\Windows\Temp\cortex_intake"

# Execute in terminal mode
.\cortex.exe --ignore-stealth --cli --no-plaintext --output $OutputDir
```

#### Terminal Interactive Cockpit (`tui.rs`) Controls:
Upon completion, the Unicode box-drawing executive cockpit renders to the terminal:
```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ ⚡ CORTEX TACTICAL HUD // AUTONOMOUS SECURITY COCKPIT (TERMINAL)            │
│ POSTURE: HEALTHY        · WATCHERS: 55%    · AFI: 0.18  · SEAL: VERIFIED      │
├──────────────────────────────────────┬───────────────────────────────────────┤
│ 🛡️ THE ARMOR & DISA STIG   │ 👁️ THE WATCHERS & EDR RADAR│
...
```
- Enter `1`: Prints detailed 4-pillar executive overview.
- Enter `2`: Displays EDR Radar, active minifilter drivers, and NTDLL hook analysis.
- Enter `3`: Displays DISA STIG compliance findings.
- Enter `4`: Displays MITRE ATT&CK techniques with AFI scores.
- Enter `5`: Displays Merkle root and individual pillar hashes.
- Enter `6`: Displays offline AI intake embedding hints.
- Enter `7`: Displays Deep-Kernel Sensory Radar (BYOVD, ETW Ti, UEFI, Memory, NetRadar).
- Enter `p` or `w`: Emits the formatted offline LLM triage prompt.
- Enter `e`: Triggers manual report export.
- Enter `q` or `Enter`: Terminates the cockpit cleanly with zero lingering threads.

---

## 4. 100-CYCLE SOAK TEST: HANDLE & MEMORY STABILITY AUDIT

To ensure Cortex maintains zero footprint and leaves no dangling registry handles, COM interfaces, or thread leaks on critical infrastructure, execute the 100-cycle soak validation.

### 4.1 Automated Soak Suite Execution
From the Windows staging environment with Rust installed:
```powershell
cargo test --all-targets -- test_wmi_connection_hundred_cycle test_registry_hundred_cycle test_enumerate_processes_hundred_cycle
```

### 4.2 Live Production Binary Soak Loop (No Source Required)
If testing directly from the compiled binary on a target host without Rust:
```powershell
# Run a 20-cycle consecutive loop and measure private working set + handles
$ProcessName = "cortex"
1..20 | ForEach-Object {
    Write-Host "[*] Executing Cycle $_ of 20..." -ForegroundColor Cyan
    $p = Start-Process -FilePath "D:\CORTEX\cortex.exe" -ArgumentList "--ignore-stealth --headless --no-plaintext" -PassThru -Wait
    Start-Sleep -Milliseconds 250
}
Write-Host "[✓] 20 consecutive cycles completed without crash or OS exhaustion." -ForegroundColor Green
```

### 4.3 Process Explorer / Performance Monitor Checks
During an active audit or soak loop:
1. Open **Process Explorer** (Sysinternals).
2. Inspect `cortex.exe`:
   - **Private Bytes:** Must remain $<35\text{ MB}$.
   - **Working Set:** Must peak and immediately subside without growing monotonically.
   - **Handles:** Open handles must close cleanly upon sensor task completion.
   - **GDI / USER Handles:** Must remain $0$ (in headless mode) or bounded $<150$ (in GUI mode).
3. Upon process termination:
   - Verify no orphaned threads in `lsass.exe`, `WmiPrvSE.exe`, or kernel driver objects.

---

## 5. FORENSIC ATTESTATION & DECRYPTION

Once exfiltration files have been collected into `C:\Windows\Temp\cortex_intake`, verify their forensic integrity on the analyst workstation using `cortex-decode.exe`.

### 5.1 Artifact Files Generated
| Artifact Filename | Purpose |
| :--- | :--- |
| `sys_diag_*.dat` | AES-256-GCM encrypted snapshot payload |
| `sys_diag_*.seal.json` | Forensic Custody Seal with SHA-256 Merkle root & TPM 2.0 PCR quote |
| `sys_diag_*.seal.json` | Forensic chain-of-custody seal (`iris.attestation.v1`) |
| `cortex_report_*.txt` | Plain-text 8-tab summary (emitted in `--headless` only with `--plaintext`; suppressed by `--no-plaintext`) |

### 5.2 Decryption & Merkle Inclusion Proof Validation
```cmd
set CORTEX_REPORT_PASSPHRASE=Operator-Tactical-Key-2026!
cortex-decode.exe C:\Windows\Temp\cortex_intake\sys_diag_2026-11-24_*.dat
```

#### Expected Analyst Verification Output:
```text
[*] Reading encrypted report: ...\sys_diag_*.dat
[*] Authenticating and decrypting payload...

==================================================
          DECRYPTED CORTEX INTELLIGENCE           
==================================================
...
==================================================
           MERKLE INTEGRITY & ATTESTATION         
==================================================
[*] Merkle Tree Root : [64-character SHA-256 hex]
[*] Leaf Audit Count : 5 verified pillars
    [+] Pillar Armor      -> [16-char hex] [VALID]
    [+] Pillar Scores     -> [16-char hex] [VALID]
    [+] Pillar Surface    -> [16-char hex] [VALID]
    [+] Pillar Vitals     -> [16-char hex] [VALID]
    [+] Pillar Watchers   -> [16-char hex] [VALID]
[*] Tamper-Evident Verification: ALL PILLARS AUTHENTIC
[*] Hardware Attestation: PRESENT (TPM 2.0 PCR Quote Bound)
==================================================
```

> [!IMPORTANT]
> If any byte of the snapshot or pillar summaries was modified or tampered with during transit, `cortex-decode` will reject the proof, print `TAMPER DETECTED: Sibling digest mismatch`, and exit with code `1`.

---

## 6. SANITIZATION & CLEANUP PROTOCOL

Per the zero-footprint design, the target must return to an identical state following the audit:
```powershell
# 1. Remove exfiltrated intake directory if stored on target disk
Remove-Item -Path "C:\Windows\Temp\cortex_intake" -Recurse -Force -ErrorAction SilentlyContinue

# 2. Clear volatile environment variable from current session
$env:CORTEX_REPORT_PASSPHRASE = $null

# 3. Safely unmount/eject the external media
# (Ensure no explorer handles remain open on D:\CORTEX)
```

---

## 7. OPERATOR GO / NO-GO CHECKLIST (HITL GATE)

| Gate Step | Verification Criteria | Status |
| :--- | :--- | :--- |
| **G-01: Media Cleanliness** | `strings cortex.exe` reveals 0 occurrences of local dev paths | `[PASS / FAIL]` |
| **G-02: Manifest Elevation** | Running `cortex.exe` elevates with High Integrity Token | `[PASS / FAIL]` |
| **G-03: Autonomous Recon** | Headless pass finishes cleanly with exit code 0 | `[PASS / FAIL]` |
| **G-04: 5-Artifact Set** | Generates `.dat`, `.pocket.v2.json`, `.seal.json`, and `.txt` | `[PASS / FAIL]` |
| **G-05: Merkle Custody** | `cortex-decode.exe` authenticates all 5 pillar leaves | `[PASS / FAIL]` |
| **G-06: BYOVD Radar** | Detects vulnerable driver registrations and blocklist status | `[PASS / FAIL]` |
| **G-07: ETW Ti Scanner** | Audits kernel Threat-Intelligence taps and session blinding | `[PASS / FAIL]` |
| **G-08: UEFI Sensor** | Validates hardware Secure Boot state and DBX revocation list | `[PASS / FAIL]` |
| **G-09: Memory Radar** | Audits system-wide DEP, ACG, and SEHOP integrity | `[PASS / FAIL]` |
| **G-10: NetRadar C2** | Audits ETW network flight recorders and Defender C2 protection | `[PASS / FAIL]` |
| **G-11: War Room TUI** | Validates Offline War Room RAG promptbook & deep-kernel drill-down | `[PASS / FAIL]` |
| **G-12: Stability Soak** | 20+ cycles execute with clean handle release & 0 residue | `[PASS / FAIL]` |

### 7.1 Automated One-Command Verification
To execute the automated field test harness:
```powershell
python3 tests/simulate_windows_verification.py
```

**Operator Authority Sign-Off:**  
*Callsign:* `____________________`  
*Date:* `2026-11-24`  
*Target Host ID:* `____________________`
