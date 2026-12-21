# Cortex Project State

**Version:** `1.1.0`  
**Toolchain:** Rust 2024 Edition (`Cargo.toml` crate `cortex`)  
**License:** MIT  
**Design Invariants:** Single-File Portable · Read-Only · Offline (`0` Outbound Connections) · Hybrid ML-KEM-1024

---

## 1. Platform Reality & Honest Scope Matrix

| Subsystem | Windows 10/11 (Elevated Admin) | Windows 10/11 (Standard User) | Linux (`x86_64` GNU / musl) |
| :--- | :--- | :--- | :--- |
| **Core Engine (`CortexEngine`)** | Full 19-sensor async Tokio execution | Full 19-sensor async Tokio execution | Full 19-sensor async Tokio execution |
| **Vitals (`VitalsSensor`)** | Live CPU, RAM, uptime (`sysinfo`) | Live CPU, RAM, uptime (`sysinfo`) | Live CPU, RAM, uptime (`sysinfo`) |
| **Surface (`SurfaceSensor`)** | `GetExtendedTcpTable`, UAC registry, WMI local groups | TCP ports live; HKLM keys may return `AccessDenied` | Live TCP listeners via `/proc/net/tcp{,6}`; UAC/WMI skipped (`scored = false`) |
| **PQC Readiness (`PqcRadar`)** | Windows 11 24H2+ build, Schannel TLS 1.3, `EccCurves` registry | Read-only HKLM checks | Live `openssl version`, `openssl list -tls-groups`, `ssh -Q kex`, `/proc/crypto` |
| **Registry / Armor / Integrity / STIGs** | Full native Win32 Registry & WMI (`ComGuard` RAII) | Unreadable keys report `AccessDenied` (never false pass) | Marked `Not Applicable` (`scored = false`) |
| **EDR Countermeasures (`HookScanner`, `Minifilter`, `EtwRadar`)** | Live `ntdll.dll` stub check, registry altitudes, ETW queries | Partial/degraded visibility | Stubbed non-Windows fallback |
| **Deep-Kernel (`DriverRadar`, `EtwTiScanner`, `UefiSensor`, `MemoryAnomaly`, `NetRadar`, `HvciRadar`)** | Full native HKLM & telemetry checks | Read-only HKLM checks | Calls `read_hklm_dword` (`Unsupported`); **not a native Linux kernel audit** |
| **TPM 2.0 Attestation (`tbs.dll`)** | Live `PCR[0, 7, 11]` quote via TBS (`Present` / `Disabled` / `NotDetected`) | Live TBS query (subject to OS TPM policy) | Explicitly reports `Unsupported("Non-Windows host platform")` |
| **GUI (`egui`) & TUI (`ratatui`)** | Full 8-tab GUI + `--cli` TUI + `--headless` | Full 8-tab GUI + `--cli` TUI + `--headless` | Full 8-tab GUI (X11/Wayland) + `--cli` TUI + `--headless` |

---

## 2. Architecture & Module Map

| Module Path | Role & Key Symbols |
| :--- | :--- |
| [src/main.rs](src/main.rs) | CLI option parsing (`--cli`, `--headless`, `--ignore-stealth`, `--force-audit`), manual Tokio runtime bootstrap, `eframe` GUI launch, automatic graphics-error terminal fallback. |
| [src/engine.rs](src/engine.rs) | `CortexEngine::run_audit` (all 19 sensors concurrently) and `CortexEngine::run_single_sensor` (per-module execution from the GUI launcher), streaming `ProgressUpdate` over `mpsc`. |
| [src/models.rs](src/models.rs) | `SensorCategory` (`Watchers`, `Armor`, `Registry`, `Integrity`, `Surface`, `Vitals`), `SensorResult` (`scored` flag + `status_weight`), and `Snapshot` weighted mean aggregation (`confidence_score` vs. `scrutiny_score`). |
| [src/ui.rs](src/ui.rs) | `CortexApp` state machine (`Ready` → `Scanning` → `Dashboard` / `Failed`), immediate repaint transitions, export passphrase modal wiring, and `--cli`/`--headless` terminal runner. |
| [src/ui/scanning.rs](src/ui/scanning.rs) | 60 FPS rotating radar, `SCAN ALL (19 SENSORS)` trigger, and 19-sensor individual `RUN` dispatch matrix. |
| [src/ui/tabs.rs](src/ui/tabs.rs) | 8-tab navigation (`1–8`, `←`/`→`): Overview, EDR Radar, Kernel & PQC, DISA STIG, MITRE ATT&CK, Playbook, Report Preview, Custody & Merkle. |
| [src/ui/visualizers/](src/ui/visualizers/) | Specialized panels: `altitude_ladder.rs`, `hook_disassembly.rs`, `stig_table.rs`, `mitre_navigator.rs`, `playbook_view.rs`, `merkle_graph.rs`. |
| [src/ui/tui/](src/ui/tui/) | Full-screen `ratatui` cockpit (`cockpit.rs`), live scanning screen (`scanning.rs`), terminal raw-mode RAII (`terminal.rs`), and piped ANSI fallback (`mod.rs`). |
| [src/exporter.rs](src/exporter.rs) | `CRTXPQC1` `.dat` sealing, `.seal.json` custody export, `--output <dir>` / `--no-plaintext` enforcement, `0o600` POSIX / current-user DACL Windows permissions. |
| [src/exporter/report.rs](src/exporter/report.rs) | Unified non-redundant 8-tab report renderer (`--headless` stdout, `cortex_report_*.txt`, and in-app Report Preview). |
| [src/exporter/attestation.rs](src/exporter/attestation.rs) | 5-leaf deterministic SHA-256 Merkle tree (`Armor`, `Scores`, `Surface`, `Vitals`, `Watchers`), `MerkleProof` verification, and Windows TBS TPM 2.0 `PCR[0, 7, 11]` quoting (`iris.attestation.v1`). |
| [src/exporter/mitre.rs](src/exporter/mitre.rs) | 13 MITRE ATT&CK technique evaluators, per-tactic Adversary Feasibility Index (AFI), and `generate_embedding_hints`. |
| [src/exporter/playbook.rs](src/exporter/playbook.rs) | OS-specific (`#[cfg(target_os = "linux")]` vs. Windows) read-only CAT I / II / III remediation commands and verification queries, plus kill-chain `AttackPathVector` synthesis (`VECTOR A–D`). |
| [src/utils/crypto_helper.rs](src/utils/crypto_helper.rs) | `HKDF-SHA256`, `ML-KEM-1024` hybrid encapsulation (`seal_hybrid_mlkem1024` / `unseal_hybrid_mlkem1024`), Windows `MachineGuid` binding, `zeroize` cleanup. |
| [src/utils/anti_analysis.rs](src/utils/anti_analysis.rs) | `check_stealth_env()` (Windows `IsDebuggerPresent`/`CheckRemoteDebuggerPresent`, loop timing check, VM/sandbox hardware check) with `CORTEX_IGNORE_STEALTH` override. |
| [src/utils/wmi_helper.rs](src/utils/wmi_helper.rs) | RAII wrappers (`ComGuard`, `SafeArrayGuard`, `VariantGuard`) for leak-free Windows WMI queries. |
| [src/utils/registry_helper.rs](src/utils/registry_helper.rs) | Typed Win32 registry reads (`DwordRead`, `SzRead`, `MultiSzRead`) distinguishing `Missing`, `AccessDenied`, `WrongType`, and `Unsupported`. |
| [src/utils/prompt.rs](src/utils/prompt.rs) | Shared `crossterm` raw-mode masked TTY passphrase prompter (used by `cortex --decode` and `--headless --output`). |
| [src/decoder.rs](src/decoder.rs) | Unified offline decoder (`CRTXPQC1` + legacy pre-PQC backward compatibility), interactive masked passphrase prompt, Merkle leaf verification, `--json`, `--llm-prompt`, and GUI decrypt backend. |

---

## 3. Cryptographic & Attestation Specification

- **Sealed File Layout (`CRTXPQC1`):**
  - Bytes `0..8`: Magic `CRTXPQC1`
  - Bytes `8..1576`: **ML-KEM-1024** (`ml-kem` FIPS 203) encapsulated ciphertext (`1568` bytes)
  - Bytes `1576..1588`: Random `AES-256-GCM` 12-byte nonce
  - Bytes `1588..`: `AES-256-GCM` ciphertext + 16-byte authentication tag
- **Key Mixing:** `HKDF-SHA256(passphrase || MachineGuid fallback)` derives `classical_key`; `HKDF-SHA256(kem_shared_secret || classical_key)` derives the 32-byte AES-256-GCM content key.
- **Refusal Policy:** If neither an operator passphrase nor a Windows `MachineGuid` is available, `can_seal_report()` returns `false` and sealing fails explicitly instead of falling back to a hardcoded secret.
- **Merkle Tree (`iris.attestation.v1`):** Binary SHA-256 tree over sorted leaves (`Armor`, `Scores`, `Surface`, `Vitals`, `Watchers`), where each leaf is `SHA-256(category || ":" || content)`.

---

## 4. Verified Quality & Test Gates (`v1.1.0`)

| Check / Suite | Scope | Status |
| :--- | :--- | :--- |
| `cargo fmt --all -- --check` | Workspace formatting | Clean (`0` diffs) |
| `cargo clippy --all-targets -- -D warnings` | Static lints across lib, bins, tests | Clean (`0` warnings) |
| `cargo check --release --target x86_64-unknown-linux-musl` | Static Linux musl release build | Clean (`0` warnings) |
| `cargo check --release --target x86_64-pc-windows-msvc` | Cross-compiled Windows MSVC release build | Clean (`0` warnings) |
| `cargo test` — Library (`src/lib.rs`) | Engine, sensors, crypto, Merkle, MITRE, playbooks, reports, UI, TUI | `180` passed |
| `cargo test` — Main Binary (`src/main.rs`) | CLI flags, stealth gating, graphics fallback | `7` passed |
| `cargo test` — Decoder (`src/decoder.rs`) | `CRTXPQC1` + legacy round-trip, tamper detection, Merkle, `--llm-prompt` | Included in `192` lib tests |
| `cargo test --test adversarial_simulation` | 16 adversarial evasion scenarios across all 13 MITRE techniques | `16` passed |
| `cargo test --test linux_sensor_harness` | Multi-pillar audit routing & channel drain | `1` passed |

**Total Cargo Test Suite:** `239` passed, `0` failed.
