# Cortex 1.0.0 System Architecture

**Document ID:** `ARCH-CRTX-20261214-v1.0.0`  
**Classification:** DEFENSE-GRADE FORENSICS // ZERO-FOOTPRINT  
**Target Architecture:** Rust 2024 Edition. Crate version `1.0.0`.

---

## 1. Architectural Doctrine & Principles

Cortex is an autonomous, read-only situational awareness engine engineered to audit target Windows and Linux host environments with zero footprint. It is built strictly upon three architectural pillars:

- **zero-install portability (Zero-Footprint):**
  - Single-file compiled binary per OS (`cortex` on Linux musl, `cortex.exe` on Windows MSVC).
  - No installer, no background Windows services, no kernel drivers (`.sys`), and no third-party runtime dependencies (no Docker, no Python, no .NET).
  - Release profile employs `opt-level = 3`, fat Link-Time Optimization (`lto = "fat"`), single codegen unit (`codegen-units = 1`), `panic = "abort"`, and symbol stripping (`strip = true`).
  - Binary binaries undergo automated OPSEC path scrubbing: zero host build paths (`/home/`, `/Users/`, developer usernames) remain in compiled binaries.
- **Asymmetric Compute:**
  - The audited host performs only lightweight, non-destructive telemetry acquisition ($<15$ seconds runtime, $<35$ MB RAM ceiling).
  - Heavy AI orchestration and neural inference are offloaded to an air-gapped analyst workstation via offline LLM triage prompts (`cortex-decode --llm-prompt`).
- **Local Forensics & Zero-Network Sockets:**
  - Cortex never initializes a network socket, never resolves DNS, and never attempts outbound exfiltration.
  - Telemetry is bound locally into AES-256-GCM encrypted snapshots, accompanied by tamper-evident Merkle tree envelopes and hardware TPM 2.0 PCR attestation seals.

---

## 2. Process Topology & Execution Flow

```mermaid
graph TD
    subgraph Launch["1. Process Initialization & Pre-Flight"]
        Start["main() Entry"] --> StealthCheck{"Anti-Analysis Check<br/>check_stealth_env()"}
        StealthCheck -- Violation & Non-Interactive --> Abort["Exit 0 (Stealth Evasion)"]
        StealthCheck -- Violation & Interactive Terminal --> PromptUser{"[y/N] Prompt"}
        PromptUser -- No --> Abort
        PromptUser -- Yes --> TokioInit
        StealthCheck -- Clean Environment --> TokioInit["Tokio Runtime Builder<br/>(Multi-Thread, Manual Lifecycle)"]
    end

    subgraph Engine["2. Asynchronous Core Engine (19 Concurrent Sensors)"]
        TokioInit --> SpawnEngine["CortexEngine::run_audit()"]
        SpawnEngine --> Task01["01: WatcherSensor"]
        SpawnEngine --> Task02["02: ArmorSensor"]
        SpawnEngine --> Task03["03: RegistrySensor"]
        SpawnEngine --> Task04["04: IntegritySensor"]
        SpawnEngine --> Task05["05: SurfaceSensor"]
        SpawnEngine --> Task06["06: VitalsSensor"]
        SpawnEngine --> Task07["07: CredentialGuardSensor"]
        SpawnEngine --> Task08["08: ExploitMitigationSensor"]
        SpawnEngine --> Task09["09: WdacSensor"]
        SpawnEngine --> Task10["10: HookScanner"]
        SpawnEngine --> Task11["11: MinifilterSensor"]
        SpawnEngine --> Task12["12: EtwRadar"]
        SpawnEngine --> Task13["13: DriverRadar (BYOVD)"]
        SpawnEngine --> Task14["14: EtwTiScanner (ELAM)"]
        SpawnEngine --> Task15["15: UefiSensor (NVRAM/DBX)"]
        SpawnEngine --> Task16["16: MemoryAnomalyRadar"]
        SpawnEngine --> Task17["17: NetRadar (Flight Recorder)"]
        SpawnEngine --> Task18["18: HvciRadar (VBS/HVCI/DMA)"]
        SpawnEngine --> Task19["19: PqcRadar (Quantum-Safe PQC)"]
        
        Task01 & Task02 & Task03 & Task04 & Task05 & Task06 & Task07 & Task08 & Task09 & Task10 & Task11 & Task12 & Task13 & Task14 & Task15 & Task16 & Task17 & Task18 & Task19 --> Collector["mpsc Progress Channel & oneshot Final Collector"]
        Collector --> SnapshotGen["Snapshot::from_results()"]
    end

    subgraph Presentation["3. Dual-Head Presentation Surface"]
        SnapshotGen --> ModeDecision{"Execution Mode?"}
        ModeDecision -- "--headless or non-GUI" --> TUI["terminal Cockpit (tui.rs)<br/>Unicode Box-Drawing & Drill-downs [1-7]"]
        ModeDecision -- "--cli" --> CLIProgress["CLI Mode & Terminal Summary"]
        ModeDecision -- Default (Interactive Display) --> GUI["Aegis-Dark Tactical GUI (ui.rs)<br/>6-Tab HUD + 5 Interactive Visualizers"]
        GUI -- OpenGL Failure --> TUI
    end

    subgraph ForensicSealing["4. Cryptographic Attestation & Serialization"]
        SnapshotGen --> Merkle["MerkleTree::from_snapshot()<br/>SHA-256 Binary Tree (5 Pillar Leaves)"]
        SnapshotGen --> TPM["read_tpm_pcr_attestation()<br/>Windows TBS: PCR[0, 7, 11] Quote"]
        Merkle & TPM --> Seal["create_forensic_custody_seal()<br/>iris.attestation.v1 (*.seal.json)"]
        SnapshotGen --> MITRE["evaluate_mitre_matrix()<br/>13 Techniques, AFI Scores, RAG Hints"]
        MITRE --> Seal["create_forensic_custody_seal()<br/>iris.attestation.v1 (*.seal.json)"]
        SnapshotGen --> Encrypt["export_to_json()<br/>Hybrid ML-KEM-1024 + AES-256-GCM (*.dat)"]
    end
```

---

## 3. Core Engine & The 19-Sensor Matrix

`CortexEngine::run_audit` schedules 19 concurrent asynchronous audit sensors across worker threads on a manual Tokio multi-thread runtime. Blocking WMI, native registry, and filesystem driver interactions are offloaded to `tokio::task::spawn_blocking` to prevent reactor starvation.

### The Complete 19-Sensor Catalog

| Index | Sensor Name | Subsystem Module | Primary Target & Detection Focus | Pillar Category |
| :---: | :--- | :--- | :--- | :--- |
| **01** | `WatcherSensor` | `src/sensors/watchers.rs` | Active EDR/AV security processes (`MsMpEng`, `Sense`, `Falcon`, etc.) & WMI SecurityCenter2. | `Watchers` |
| **02** | `ArmorSensor` | `src/sensors/armor.rs` | Hardware Secure Boot, VBS, TPM status, and GPO baseline posture via WMI. | `Armor` |
| **03** | `RegistrySensor` | `src/sensors/registry.rs` | 9 core registry hardening controls: RunAsPPL, WDigest, SMBv1, LLMNR, WPAD, AlwaysInstallElevated, RDP NLA, ScriptBlock, ASR. | `Registry` |
| **04** | `IntegritySensor` | `src/sensors/integrity.rs` | Kernel driver signing policies, HVCI enablement, and system driver count. | `Integrity` |
| **05** | `SurfaceSensor` | `src/sensors/surface.rs` | External attack surface: listening IPv4/IPv6 TCP ports via `GetExtendedTcpTable`, UAC `EnableLUA`. | `Surface` |
| **06** | `VitalsSensor` | `src/sensors/vitals.rs` | Host telemetry: CPU load, physical RAM usage, process memory outliers, system uptime. | `Vitals` |
| **07** | `CredentialGuardSensor`| `src/sensors/stigs/credential_guard.rs` | DISA STIG `WN11-CC-000075`: LSA PPL UEFI lock, `LsaIso.exe` Isolated User Mode trustlet, Kerberos FAST. | `Armor` |
| **08** | `ExploitMitigationSensor`| `src/sensors/stigs/exploit_mitigation.rs` | DISA STIG `WN11-CC-000080`: Hardware CET shadow stacks, system-wide DEP/ASLR, SEHOP. | `Armor` |
| **09** | `WdacSensor` | `src/sensors/stigs/wdac.rs` | DISA STIG `WN11-CC-000090`: Windows Defender Application Control, Code Integrity `.cip` policies, UMCI. | `Armor` |
| **10** | `HookScanner` | `src/sensors/countermeasures/hook_scanner.rs` | In-memory `ntdll.dll` integrity: detects inline hooks (`0xE9` JMP, `0xFF 25` RIP-indirect, `0x48B8` MOV RAX). | `Watchers` |
| **11** | `MinifilterSensor` | `src/sensors/countermeasures/minifilter.rs` | Kernel filesystem minifilter drivers stratified across Standard Allocation bands (320000-329999). | `Watchers` |
| **12** | `EtwRadar` | `src/sensors/countermeasures/etw_radar.rs` | Kernel ETW autologgers and active Threat-Intelligence trace sessions. | `Watchers` |
| **13** | `DriverRadar` | `src/sensors/kernel/driver_radar.rs` | Microsoft Recommended Vulnerable Driver Blocklist and detection of 8 tier-1 BYOVD drivers. | `Integrity` |
| **14** | `EtwTiScanner` | `src/sensors/kernel/etw_ti_scanner.rs` | Kernel ELAM provider `{F4E1897C-BB5D-5668-AC64-EAE6F32E7628}` and session blinding. | `Watchers` |
| **15** | `UefiSensor` | `src/sensors/kernel/uefi_sensor.rs` | Hardware Secure Boot NVRAM variables and UEFI DBX revocation list status (CVE-2020-10713, BlackLotus). | `Armor` |
| **16** | `MemoryAnomalyRadar`| `src/sensors/kernel/memory_anomaly.rs` | System DEP/NX, Arbitrary Code Guard (`ACG`), and kernel pool isolation (`ProtectionMode`). | `Integrity` |
| **17** | `NetRadar` | `src/sensors/kernel/net_radar.rs` | Kernel ETW network autologgers (`TCPIPNetworkTrace`, `PacketMon`) and Defender C2 protection. | `Surface` |
| **18** | `HvciRadar` | `src/sensors/kernel/hvci_radar.rs` | VBS, HVCI Enabled/Locked, Kernel DMA Protection, System Guard DRTM, Kernel CET Shadow Stacks. | `Armor` |
| **19** | `PqcRadar` | `src/sensors/kernel/pqc_radar.rs` | NIST FIPS 203/204/205, Windows 24H2+ Schannel `EccCurves` (`ML-KEM`), OpenSSL 3.5+, OpenSSH PQC KEX. | `Armor` |

---

## 4. Cryptographic Envelope & Attestation Architecture

```mermaid
classDiagram
    class Snapshot {
        +String watchers_summary
        +String armor_summary
        +String surface_summary
        +String vitals_summary
        +f32 confidence_score
        +f32 scrutiny_score
    }

    class MerkleTree {
        +Vec~String~ leaf_categories
        +Vec~[u8; 32]~ leaf_hashes
        +Vec~Vec~[u8; 32]~~ layers
        +[u8; 32] root
        +root_hex() String
        +generate_proof(category) MerkleProof
        +verify_proof(proof, content) bool
    }

    class ForensicCustodySeal {
        +String schema = "iris.attestation.v1"
        +String signer_identity = "cortex.engine"
        +String timestamp_utc
        +String merkle_root_hex
        +TpmAttestationStatus tpm_attestation
        +String custody_signature_hex
    }

    class PocketBrainEnvelopeV2 {
        +String schema = "iris.attestation.v1"
        +String snapshot_id
        +String timestamp
        +String forensic_hash
        +Map~String, f32~ afi_scores
        +Vec~MitreTechnique~ mitre_attack_matrix
        +Vec~String~ embedding_hints
        +String tactical_summary
        +String nonce_hex
        +String ciphertext_hex
    }

    Snapshot --> MerkleTree : hashed into 5 leaves
    MerkleTree --> ForensicCustodySeal : root bound with TPM PCRs
    Snapshot --> PocketBrainEnvelopeV2 : serialized with MITRE matrix
```

1. **Merkle Pillar Tree:**
   - Evaluates a deterministic binary tree over 5 leaves: `Armor`, `Watchers`, `Surface`, `Vitals`, and `Scores`.
   - Leaf computation: $\text{Leaf} = \text{SHA-256}(\text{Category} \parallel \text{":"} \parallel \text{Content})$.
   - Generates individual inclusion proofs (`MerkleProof`), enabling granular pillar-by-pillar verification without exposing adjacent quadrants.
2. **Hardware TPM 2.0 Attestation:**
   - Communicates dynamically with `tbs.dll` on Windows via `Tbsi_Context_Create` and `Tbsip_Submit_Command`.
   - Obtains cryptographic quotes over PCR[0] (CRTM / Firmware), PCR[7] (Secure Boot state & PK/KEK), and PCR[11] (BitLocker / Access Control).
   - Gracefully reports `Unsupported` on non-Windows hosts, and `Disabled` or `NotDetected` when inactive.

---

## 5. Dual-Head Presentation System

### 5.1 Aegis-Dark Graphical Cockpit (`src/ui/`)
When executed with an active display and without `--cli` or `--headless`, Cortex presents a 60 FPS hardware-accelerated dashboard designed under the **Aegis-Dark** design system:
- **Persistent HUD Header (`header.rs`):** Real-time host telemetry, kernel architecture, operational readiness, and executive triad radial gauges (System Hardening, Watcher Scrutiny, Adversary Feasibility Index).
- **6-Tab Navigation Bar (`tabs.rs`):** Instant hotkey switching `[1-6]` between:
  1. *Overview:* 4-Pillar tactical cards and vital metrics.
  2. *EDR Radar:* Kernel minifilter altitude ladder, inline NTDLL hook disassembler, and ETW autologger status.
  3. *DISA STIG:* DoD benchmark compliance matrix with CAT I, CAT II, CAT III severity categorization.
  4. *MITRE ATT&CK:* Enterprise matrix navigator with tactic AFI risk scoring and technique drill-down.
  5. *Custody Seal:* Interactive visual Merkle tree hierarchy and TPM 2.0 PCR attestation quote.
  6. *Report Preview:* Syntax-highlighted in-app inspector for custody seals, plain-text reports, and optional AI schema previews with one-click clipboard copying.

### 5.2 terminal cockpit (`src/ui/tui.rs`)
In headless environments, remote SSH sessions, or when OpenGL is unavailable, Cortex renders a zero-dependency ANSI/VT100 interactive cockpit:
- Pure standard library VT100 escape codes and Unicode box-drawing characters (`┌─┐│└─┘`).
- Dual-column executive posture summary with color-coded threshold badges (`[HEALTHY]`, `[CAUTION]`, `[EXPOSED]`).
- Interactive drill-down commands:
  - `[1-6]`: Detailed findings for Overview, EDR Radar, DISA STIG, MITRE ATT&CK, Merkle Seal, and RAG Hints.
  - `[7]`: Deep-Kernel Sensory Radar (BYOVD drivers, ETW Ti suppression, Secure Boot NVRAM, Memory ACG/DEP, NetRadar ETW flight recorders, and HvciRadar VBS/HVCI/DMA isolation).
  - `[p]` / `[w]`: Offline War Room promptbook generator (emits structured LLM RAG promptbook to `stdout`).
  - `[e]`: Manual exfiltration trigger.
  - `[q]` / `[Enter]`: Clean exit with zero residual background threads.

---

## 6. Low-Level NT Native Subsystem

To circumvent userland hooking and bypass monitored high-level APIs (`advapi32.dll`, `WmiPrvSE.exe`):
1. **Dynamic SSN Resolution (`syscall_helper.rs`):**
   - Parses `ntdll.dll`'s runtime Export Address Table (EAT) in memory.
   - Computes API hashes via DJB2 hashing to avoid string signatures.
   - Employs **Halo's Gate** neighbor traversal: if an evasion stub is hooked with a `0xE9` JMP, Cortex traverses upward and downward neighboring syscalls to reliably infer the legitimate System Service Number (SSN).
2. **Indirect Syscall Invocation:**
   - Instead of executing inline `syscall` instructions that trigger heuristic telemetry alerts, Cortex jumps through legitimate `syscall; ret` gadgets located within `ntdll.dll` memory space (`indirect_syscall_4`).
3. **Direct NT Registry Engine (`nt_registry.rs`):**
   - Directly executes `NtOpenKeyEx` and `NtQueryValueKey` on `\Registry\Machine` paths.
   - Bypasses Win32 registry APIs entirely for critical security checks.
4. **Volatile Buffer Sanitization (`zeroize`):**
   - Cryptographic buffers, derived keys, and raw memory slices are wiped from memory immediately upon use.
