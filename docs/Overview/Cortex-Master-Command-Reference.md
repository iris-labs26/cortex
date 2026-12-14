# Cortex 1.0.0 Master Command & Parameter Reference

**Document ID:** `REF-CRTX-CMD-20261208-v1.0.0`  
**Classification:** DEFENSE-GRADE FORENSICS // ZERO-FOOTPRINT  
**Target Architecture:** Rust 2024 Edition. Crate version `1.0.0`.

---

## 1. Primary Engine (`cortex` / `cortex.exe`)

The primary executable conducts the autonomous multi-sensor security reconnaissance audit. It operates across three distinct presentation modes:
1. **Interactive Graphical Cockpit (Aegis-Dark):** Triggered when executed in an interactive desktop session without `--cli` or `--headless`.
2. **Interactive terminal cockpit:** Triggered in a terminal session with `--cli`, or automatically when graphics initialization fails.
3. **Headless Reconnaissance Mode:** Triggered via `--headless` for scripted or background field operations.

### Command-Line Arguments

| Flag / Option | Description & Operational Impact |
| :--- | :--- |
| *(no arguments)* | Launches the full Aegis-Dark 60 FPS graphical HUD cockpit (850×650 min 600×450) featuring real-time radar sweeps, 6-tab navigation, and 5 deep-inspection visualizers. |
| `--cli` | Launches the interactive 8-tab Ratatui terminal cockpit (`[c]`/`[v]` copy Playbook fixes, `[e]` passphrase exfiltration, `[r]` rescan). Writes zero reports unless `--output <dir>` is supplied or `[e]` is pressed. |
| `--headless` | Executes an unattended audit, prints the full non-redundant 8-tab report to `stdout`, and exits immediately. Encrypt-by-default when `--output <dir>` is passed (prompts masked passphrase on TTY if `CORTEX_REPORT_PASSPHRASE` is unset). |
| `--ignore-stealth`<br/>`--force-audit` | Overrides anti-analysis environment detections (virtual machines, debuggers, sandboxes under 2 GB RAM / 2 CPUs). Prevents the process from aborting in lab or staging environments. |
| `--output <dir>` | Directs all generated forensic evidence (`.dat`, `.seal.json`, optional `.txt`, optional `.pocket*.json` with `--pocket`) into the specified directory. |
| `--plaintext` | Opts in to writing the readable 8-tab `cortex_report_*.txt` alongside the encrypted `.dat` when running with `--headless --output <dir>`. |
| `--no-plaintext` | Always suppresses generation of the unencrypted plain-text report (`cortex_report_*.txt`), overriding `--plaintext`. |

---

## 2. Environment Variables

| Variable | Description | Security & Tactical Impact |
| :--- | :--- | :--- |
| `CORTEX_IGNORE_STEALTH` | Setting to `1` or `true` completely bypasses timing loops, debugger checks, and hypervisor brand probes during pre-flight, ensuring uninterrupted audits in virtualized testbeds. |

---

## 3. terminal cockpit Interactive Hotkeys

When running in an interactive terminal session (`--cli` or direct TUI mode), Cortex provides keyboard navigation commands:

| Hotkey / Command | Tactical Drill-Down Action |
| :---: | :--- |
| `[1–8]` / `Tab` | Switch or cycle across the 8 cockpit tabs (`Overview`, `EDR Radar`, `Kernel & PQC`, `DISA STIG`, `MITRE ATT&CK`, `Playbook`, `Report Preview`, `Custody & Merkle`). |
| `[↑↓/jk]` | Scroll pane, or move the selection cursor in `[5 MITRE ATT&CK]` and `[6 Playbook]`. |
| `[c]` / `[v]` | Copy only the selected `[6 Playbook]` Fix (`Command`) or `Verify` command to clipboard. |
| `[e]` | **Manual Exfiltration:** Prompts for a passphrase and seals encrypted `.dat` + `.seal.json`. |
| `[r]` | **Rescan:** Re-runs the full 19-sensor audit live from the TUI. |
| `[w]` | **Offline LLM Triage Prompt:** Writes `cortex_triage.prompt.txt` (into `--output <dir>` if specified). |
| `[q]` / `Esc` | **Clean Exit:** Terminates the cockpit session cleanly and restores terminal state. |

---

## 4. Forensic Decryption Utility (`cortex-decode` / `cortex-decode.exe`)

The standalone decryption tool validates tamper-evident Merkle inclusion proofs, authenticates hardware TPM 2.0 quotes, and decrypts raw `.dat` payloads:

```text
cortex-decode <path-to-sys_diag.dat>
```

### Operational Behavior:
- **Passphrase Handling:** Prompts interactively in a masked terminal prompt when decrypting a passphrase-sealed `.dat` report (or attempts machine-bound decryption via `MachineGuid` on Windows).
- **Integrity Validation:** Validates the 5 Merkle tree pillar leaves (`Armor`, `Watchers`, `Surface`, `Vitals`, `Scores`) against the root hash. If any byte was modified, prints `TAMPER DETECTED: Sibling digest mismatch` and exits with code `1`.
- **Output:** Emits the decrypted JSON snapshot to `stdout` alongside a human-readable attestation table.

---

## 5. Offline LLM Triage Output (`cortex-decode --llm-prompt`)

```text
cortex-decode <path-to-sys_diag.dat> --llm-prompt
```

Emits a sanitized, self-contained prompt summarizing posture scores, exposed MITRE ATT&CK techniques, and remediation hints for offline LLM analysis.
