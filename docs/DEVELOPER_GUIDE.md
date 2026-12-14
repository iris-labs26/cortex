# Cortex 1.0.0 Developer & Engineering Guide

**Document ID:** `DEV-CRTX-20261208-v1.0.0`  
**Classification:** DEFENSE-GRADE FORENSICS // ZERO-FOOTPRINT  
**Target Architecture:** Rust 2024 Edition. Crate version `1.0.0`.

---

## 1. Repository Layout & Engineering Structure

All active engineering takes place within the root crate. The distribution kits in `dist/` are generated only via the audited cross-compilation pipeline after OPSEC sanitization checks pass with zero host path residues.

```text
Cortex/
├── src/
│   ├── main.rs                   # Runtime bootstrap, anti-analysis stealth check, dual-head launch
│   ├── engine.rs                 # 18-sensor concurrent orchestrator & progress streaming
│   ├── models.rs                 # SensorCategory routing, Snapshot assembly, weighted mean math
│   ├── lib.rs                    # Module declarations & public API export
│   ├── sensors/                  # Modular sensor implementations (18 total)
│   │   ├── armor.rs              # WMI Secure Boot, VBS, TPM, GPO baseline
│   │   ├── registry.rs           # Core 9-parameter registry hardening
│   │   ├── surface.rs            # Extended TCP table IPv4/IPv6 port listeners, UAC
│   │   ├── watchers.rs           # Active EDR/AV process catalog & SecurityCenter2
│   │   ├── vitals.rs             # sysinfo CPU, RAM, uptime, and process memory limits
│   │   ├── integrity.rs          # Kernel driver footprint & HVCI enablement
│   │   ├── stigs/                # DoD DISA STIG compliance sensors
│   │   │   ├── credential_guard.rs # WN11-CC-000075 UEFI lock, LsaIso trustlet, Kerberos FAST
│   │   │   ├── exploit_mitigation.rs # WN11-CC-000080 CET shadow stacks, DEP, ASLR, SEHOP
│   │   │   └── wdac.rs           # WN11-CC-000090 Code Integrity .cip policies, UMCI
│   │   ├── countermeasures/      # Defensive EDR telemetry & hook detectors
│   │   │   ├── hook_scanner.rs   # NTDLL in-memory inline hook detection (0xE9, 0xFF 25, 0x48B8)
│   │   │   ├── minifilter.rs     # Kernel filesystem minifilter driver altitude enumeration
│   │   │   └── etw_radar.rs      # ETW Threat-Intelligence & autologger radar
│   │   └── kernel/               # Deep-kernel sensory radar suite
│   │       ├── driver_radar.rs   # Microsoft Driver Blocklist & 8 tier-1 BYOVD drivers
│   │       ├── etw_ti_scanner.rs # Kernel ELAM {F4E1897C...} provider suppression check
│   │       ├── uefi_sensor.rs    # Hardware Secure Boot NVRAM & DBX revocation list status
│   │       ├── memory_anomaly.rs # System DEP/NX, Arbitrary Code Guard (ACG), SEHOP
│   │       ├── net_radar.rs      # Kernel ETW flight recorders & Defender C2 telemetry
│   │       └── hvci_radar.rs     # Hypervisor-Enforced Code Integrity, VBS, Kernel DMA, System Guard
│   ├── utils/                    # Low-level NT native shims & cryptographic primitives
│   │   ├── syscall_helper.rs     # Dynamic SSN resolution, Halo's Gate, indirect_syscall_4
│   │   ├── nt_registry.rs        # Direct NtOpenKeyEx/NtQueryValueKey over \Registry\Machine
│   │   ├── wmi_helper.rs         # RAII guards (ComGuard, SafeArrayGuard, VariantGuard)
│   │   ├── process_helper.rs     # ToolHelp process snapshot enumeration with NUL boundary
│   │   ├── crypto_helper.rs      # HKDF-SHA256, AES-256-GCM, OPSEC data sanitizer
│   │   └── anti_analysis.rs      # Timing loop (black_box), CPU brand, debugger checks
│   ├── exporter/                 # Serialization & hardware attestation
│   │   ├── attestation.rs        # Binary Merkle tree engine & Windows TBS TPM 2.0 PCR quotes
│   │   └── mitre.rs              # 12-technique ATT&CK matrix, AFI scoring, RAG hints
│   ├── ui/                       # Presentation layer
│   │   ├── theme.rs              # Aegis-Dark design system color tokens
│   │   ├── icons.rs              # Procedural vector icon renderers (Painter-only)
│   │   ├── widgets.rs            # Tactical cards, radial gauges, status pills
│   │   ├── header.rs             # Persistent HUD header with executive triad gauges
│   │   ├── tabs.rs               # 6-tab navigation bar with keyboard shortcuts [1-6]
│   │   ├── scanning.rs           # 60 FPS rotating radar sweep & event ticker
│   │   ├── preview.rs            # Syntax-highlighted in-app report & RAG inspector
│   │   ├── tui.rs                # Zero-dependency terminal/VT100 cockpit & War Room
│   │   └── visualizers/          # Deep-inspection visual components
│   │       ├── altitude_ladder.rs # Minifilter altitude band visualizer
│   │       ├── hook_disassembly.rs # Dual-column disassembly & hex inspector
│   │       ├── mitre_navigator.rs # 8-column enterprise matrix navigator
│   │       ├── merkle_graph.rs   # Interactive Merkle tree hierarchy & proof viewer
│   │       └── stig_table.rs     # DISA STIG compliance benchmark table
│   └── bin/
│       └── cortex-decode.rs      # Standalone offline decryption & Merkle verification CLI
└── tests/                        # Integration test harnesses & regression suites
    ├── adversarial_simulation.rs # 16-scenario red-team evasion & 100% MITRE coverage suite
    ├── linux_sensor_harness.rs   # Multi-pillar sensor routing & async drain test
    ├── e2e_pipeline_test.sh      # 10-test automated regression suite
    └── simulate_windows_verification.py # Cross-platform Windows 11 12-Gate simulator
```

---

## 2. Sensor Development Contract & Best Practices

All Cortex sensors implement the standard `Sensor` trait defined in `src/sensors/mod.rs`:

```rust
#[async_trait]
pub trait Sensor: Send + Sync {
    /// Human-readable label for logging and telemetry streaming.
    fn name(&self) -> &'static str;

    /// Primary tactical category determining dashboard routing.
    fn category(&self) -> SensorCategory;

    /// Detailed technical description of probed parameters.
    fn description(&self) -> &'static str;

    /// Executes the sensor logic asynchronously.
    async fn scan(&self) -> SensorResult;
}
```

### Engineering Invariants:
1. **Never Panic:** The `scan()` method must handle all errors gracefully (e.g., registry key absent, WMI service stopped, privilege denied) and return an informative `SensorResult`. Under no circumstances should a sensor panic or crash the runtime.
2. **Offload Blocking Work:** Any blocking operation (COM, WMI, Win32 registry, ToolHelp snapshots) must be wrapped inside `tokio::task::spawn_blocking` to preserve Tokio reactor responsiveness.
3. **Weight Scale Standards:**
   - `status_weight`: Float in the range `0.0` (critical exposure) to `1.0` (fully hardened / monitored).
   - If a sensor check is not applicable (e.g., Windows registry check running on Linux), set `scored = false` so an inapplicable probe does not artificially skew the host hardening confidence score.
4. **OPSEC Logging Standards:**
   - Log engine events through `cortex_log` or `.shadow_log.txt`.
   - Never log unredacted host IP addresses, hostnames, user credentials, or absolute target file paths.

---

## 3. Testing & Verification Suites

The codebase maintains **341 automated checks** across unit, binary, adversarial, and integration regression harnesses:

### 3.1 Cargo Test Suite (209 Tests)
From the crate root:
```bash
# Execute all unit tests, binary tests, and integration harnesses
cargo test --all-targets

# Run the 16-scenario adversarial simulation suite directly
cargo test --test adversarial_simulation

# Verify strict compiler hygiene (zero warnings allowed)
cargo clippy --all-targets -- -D warnings

# Check code formatting
cargo fmt --all -- --check
```

### 3.2 Red-Team Adversarial Simulation Suite (15 Scenarios)
Validates defense-grade detection sensitivity across all 12 MITRE techniques:
- **Scenario 1:** Userland Syscall Detour Injection (`0xE9`, `0xFF 25`, `0x48B8` hooks)
- **Scenario 2:** BYOVD Vulnerable Kernel Driver Exploitation (8 tier-1 drivers verified)
- **Scenario 3:** ETW Threat-Intelligence & Autologger Suppression (`{F4E1897C...}`)
- **Scenario 4:** Memory Execution Policy Tampering (DEP, ACG, CET shadow stacks)
- **Scenario 5:** Adversary Feasibility Index (AFI) Mathematical Elevation (>0.35)
- **Scenario 6:** DNS Tunneling & C2 Flight Recorder Suppression (`T1071` / NetRadar)
- **Scenario 7:** Minifilter Altitude Band Classification & Evasion (320000–329999)
- **Scenario 8:** TPM PCR Replay Attack & Merkle Tree Cryptographic Tamper Rejection
- **Scenario 9:** Minifilter Blinding & Kernel Unload Evasion Drill (`fltmc unload`)
- **Scenario 10:** LSASS Credential Harvesting & Guard Bypass (`T1003.001`)
- **Scenario 11:** Lateral Movement Surface Exposure (`T1210`, `T1021.001`, `T1548.002`)
- **Scenario 12:** UEFI Firmware Persistence & Secure Boot Degradation (`T1542.001`)
- **Scenario 13:** WDAC Policy Void & Living-off-the-Land Binary Execution (`T1218`, `T1056`)
- **Scenario 14:** Full-Spectrum Kill Chain Composite Red Team (100% MITRE Coverage)
- **Scenario 15:** VBS/HVCI Isolation Degradation & Hypervisor Tampering (`T1562.001`, `T1068` / `HvciRadar`)

### 3.3 End-to-End Automated Pipeline Regression Suite (10 Checks)
Executes all 10 E2E pipeline verification cases using genuine compiled release binaries:
```bash
./tests/e2e_pipeline_test.sh
```

### 3.4 Windows 11 12-Gate Automated Simulator (16 Checks)
Simulates all 12 operational validation gates, PE32+ header integrity, and USB constraints:
```bash
python3 tests/simulate_windows_verification.py
```

### 3.5 Sentinel Incident Correlation Stress Drill (32 Checks)
Validates deep-kernel correlation vectors and multi-agent incident response:
```bash
python3 tests/sentinel_correlation_drill.py
```

### 4.3 Path Sanitization Audit
Before any binary is published to GitHub Releases, verify that no local developer paths or usernames leaked into the binary:
```bash
echo "Auditing Linux cortex:" && strings target/x86_64-unknown-linux-musl/release/cortex | grep -E "/home/|/Users/" | wc -l
echo "Auditing Windows cortex.exe:" && strings target/x86_64-pc-windows-msvc/release/cortex.exe | grep -E "/home/|/Users/" | wc -l
# Must return exactly 0
```

### 4.4 Release Checksums
```bash
sha256sum target/x86_64-unknown-linux-musl/release/cortex \
  target/x86_64-unknown-linux-musl/release/cortex-decode \
  target/x86_64-pc-windows-msvc/release/cortex.exe \
  target/x86_64-pc-windows-msvc/release/cortex-decode.exe > SHA256SUMS
```
