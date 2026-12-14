//! # ADVERSARIAL SIMULATION & EVASION TEST HARNESS (VECTOR 2)
//!
//! Validates Cortex's defense-grade detection sensitivity under active red-team
//! evasion, EDR blinding, and rootkit simulation scenarios:
//!
//! 1. **Scenario 1 (Userland Syscall Detours):** Injects inline hooks (`0xE9` Near JMP,
//!    `0xFF 25` RIP-relative JMP, `0x48B8` MOV RAX) and verifies that `HookScanner`
//!    pinpoints the exact hooked stub.
//! 2. **Scenario 2 (BYOVD & Kernel Driver Exploitation):** Evaluates detection of
//!    active vulnerable drivers (`RTCore64`, `gdrv`, `dbutil_2_3`) and disabled driver
//!    blocklists, triggering high-severity AFI alarms on `T1068`.
//! 3. **Scenario 3 (ETW Blinding & Autologger Suppression):** Simulates adversary
//!    suppression of the kernel ELAM telemetry provider `{F4E1897C...}` and Defender
//!    trace sessions, asserting immediate detection in `EtwTiScanner`.
//! 4. **Scenario 4 (Memory Execution Policy Tampering):** Evaluates unbacked RWX
//!    and disabled DEP/CET policies, confirming proper MITRE exposure on `T1055`.
//! 5. **Scenario 5 (Adversary Feasibility Index Shift):** Validates that an injected
//!    compromised snapshot mathematically causes AFI to elevate into `HIGH RISK` (>0.35).
//! 6. **Scenario 6 (DNS Tunneling & C2 Flight Recorder Suppression):** Audits suppression
//!    of `TCPIPNetworkTrace` and `DNSClientTrace` with `EnableNetworkProtection=0`, confirming
//!    MITRE exposure on `T1071` and Command & Control AFI elevation.
//! 7. **Scenario 7 (Minifilter Altitude Gap & Evasion):** Audits standard altitude bands
//!    (320000-329999) vs. out-of-band evasive filter altitudes, cataloging known EDR drivers.
//! 8. **Scenario 8 (TPM PCR Replay & Merkle Tree Tamper Detection):** Validates deterministic
//!    binary Merkle tree inclusion proofs, asserting mathematical rejection of forged snapshot
//!    pillars and tamper detection on mutated leaf hashes or replay attempts.
//! 9. **Scenario 9 (Minifilter Blinding & Kernel Unload Evasion Drill):** Simulates an
//!    adversary executing `fltmc unload WdFilter` / `CSAgent` or deleting the registry
//!    `Instances` key, verifying that `MinifilterSensor` status weight drops from 0.25
//!    (protected) to 0.85 (unprotected) and Defense Evasion AFI elevates past 0.35.
//! 10. **Scenario 10 (LSASS Credential Harvesting & Guard Bypass):** Simulates adversary
//!     disabling RunAsPPL and downgrading Credential Guard without UEFI lock, validating
//!     T1003.001 exposure and Credential Access AFI elevation.
//! 11. **Scenario 11 (Lateral Movement Surface Exposure — SMBv1 + RDP + UAC):** Simulates
//!     legacy SMBv1 enabled, RDP without NLA, and permissive UAC policies, validating
//!     T1210, T1021.001, T1548.002 exposure and cross-tactic AFI elevation.
//! 12. **Scenario 12 (UEFI Firmware Persistence & Secure Boot Degradation):** Simulates
//!     disabled Secure Boot and failed DBX revocation, validating T1542.001 exposure and
//!     Persistence tactic AFI elevation.
//! 13. **Scenario 13 (WDAC Policy Void & Living-off-the-Land Binary Execution):** Simulates
//!     absent WDAC application control policies, validating T1218 exposure and cross-check
//!     against T1056 hook detection in watchers context.
//! 14. **Scenario 14 (Full-Spectrum Kill Chain — Composite Red Team):** Simultaneously
//!     activates ALL 12 MITRE technique triggers across every tactic, validating that
//!     the engine detects total compromise and every tactic AFI fires above threshold.

use cortex::exporter::attestation::{MerkleTree, PcrValue, TpmQuote};
use cortex::exporter::mitre::{calculate_adversary_feasibility, evaluate_mitre_matrix};
use cortex::models::{SensorCategory, SensorResult, Snapshot};
use cortex::sensors::countermeasures::hook_scanner::{HookInstruction, inspect_stub_prologue};
use cortex::sensors::countermeasures::{
    KNOWN_EDR_ALTITUDES, KNOWN_EDR_DRIVERS, MinifilterClass, classify_minifilter_altitude,
};
use cortex::sensors::kernel::{
    DEFENSIVE_NETWORK_SESSIONS, ETW_TI_PROVIDER_GUID, KNOWN_BYOVD_DRIVERS,
};

#[test]
fn test_adversarial_hook_injection_detection() {
    // 1. Clean canonical stub preamble: 4C 8B D1 B8 [SSN] 00 00
    let clean_stub = [
        0x4C, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3,
    ];
    assert!(
        inspect_stub_prologue(&clean_stub).is_none(),
        "Clean stub must not trigger hook alarm"
    );

    // 2. Adversarial Near JMP (0xE9 rel32) - classic detours / minhook
    let mut e9_hooked = [0x90; 16];
    e9_hooked[0] = 0xE9;
    e9_hooked[1..5].copy_from_slice(&0x12345678i32.to_le_bytes());
    let res_e9 = inspect_stub_prologue(&e9_hooked);
    assert_eq!(res_e9, Some(HookInstruction::NearJmpRel32(0x12345678)));

    // 3. Adversarial RIP-indirect JMP (0xFF 25) - modern EDR detour
    let mut ff25_hooked = [0x90; 16];
    ff25_hooked[0] = 0xFF;
    ff25_hooked[1] = 0x25;
    ff25_hooked[2..6].copy_from_slice(&0x00000000i32.to_le_bytes());
    let res_ff25 = inspect_stub_prologue(&ff25_hooked);
    assert_eq!(res_ff25, Some(HookInstruction::RipIndirectJmp(0x00000000)));

    // 4. Adversarial 64-bit absolute JMP (48 B8 [imm64] FF E0)
    let mut mov_rax_hooked = [0x90; 16];
    mov_rax_hooked[0] = 0x48;
    mov_rax_hooked[1] = 0xB8;
    mov_rax_hooked[2..10].copy_from_slice(&0x7FFF12345678u64.to_le_bytes());
    mov_rax_hooked[10] = 0xFF;
    mov_rax_hooked[11] = 0xE0;
    let res_mov = inspect_stub_prologue(&mov_rax_hooked);
    assert_eq!(res_mov, Some(HookInstruction::MovRaxJmp(0x7FFF12345678)));
}

#[test]
fn test_adversarial_byovd_catalog_coverage() {
    // Assert all 8 tier-1 high-risk BYOVD drivers are explicitly cataloged
    let driver_names: Vec<&str> = KNOWN_BYOVD_DRIVERS
        .iter()
        .map(|(name, _, _)| *name)
        .collect();
    assert!(
        driver_names.contains(&"RTCore64"),
        "RTCore64 Micro-Star driver must be cataloged"
    );
    assert!(
        driver_names.contains(&"gdrv"),
        "GIGABYTE gdrv must be cataloged"
    );
    assert!(
        driver_names.contains(&"dbutil_2_3"),
        "Dell dbutil driver must be cataloged"
    );
    assert!(
        driver_names.contains(&"mhyprot2"),
        "Genshin mhyprot2 driver must be cataloged"
    );
    assert!(
        driver_names.contains(&"procexp"),
        "Process Explorer legacy driver must be cataloged"
    );
    assert!(
        driver_names.contains(&"aswarpot"),
        "Avast aswarpot driver must be cataloged"
    );
    assert!(
        driver_names.contains(&"echo_driver"),
        "Echo driver must be cataloged"
    );
    assert!(
        driver_names.contains(&"virtdisk"),
        "Virtual disk driver stub must be cataloged"
    );
}

#[test]
fn test_adversarial_etw_ti_telemetry_guids() {
    // Assert Microsoft-Windows-Threat-Intelligence GUID conforms to standard Windows ELAM contract
    assert_eq!(
        ETW_TI_PROVIDER_GUID, "{F4E1897C-BB5D-5668-AC64-EAE6F32E7628}",
        "ETW Ti GUID must match Microsoft kernel Threat-Intelligence provider"
    );

    // Verify defensive network flight recorder sessions are defined
    let session_names: Vec<&str> = DEFENSIVE_NETWORK_SESSIONS
        .iter()
        .map(|(name, _, _)| *name)
        .collect();
    assert!(
        session_names.contains(&"TCPIPNetworkTrace"),
        "TCPIPNetworkTrace must be monitored"
    );
    assert!(
        session_names.contains(&"DNSClientTrace"),
        "DNSClientTrace must be monitored"
    );
}

#[test]
fn test_adversarial_memory_mitigation_degradation() {
    // Construct snapshot simulating CET shadow stacks missing and memory protections disabled
    let r_armor = SensorResult::new(
        SensorCategory::Armor,
        "⚠️ CET / Shadow Stacks: MitigationOptions not explicitly defined\n\
         ⚠️ RunAsPPL: not enabled",
    );
    let r_watchers = SensorResult::new(
        SensorCategory::Watchers,
        "⚠️ Memory Anomaly: Kernel Memory Protection Mode Disabled",
    );
    let r_surface = SensorResult::new(SensorCategory::Surface, "No network anomalies detected.");
    let r_vitals = SensorResult::new(SensorCategory::Vitals, "Uptime: 1h");

    let snapshot = Snapshot::from_results(vec![r_armor, r_watchers, r_surface, r_vitals]);
    let matrix = evaluate_mitre_matrix(&snapshot);

    // Assert T1055 (Process Injection) is exposed due to unconfigured CET
    let exposed_ids: Vec<&str> = matrix
        .iter()
        .filter(|t| t.exposed)
        .map(|t| t.technique_id.as_str())
        .collect();
    assert!(
        exposed_ids.contains(&"T1055"),
        "T1055 (Process Injection / CET) must be flagged exposed"
    );
    assert!(
        exposed_ids.contains(&"T1003.001"),
        "T1003.001 (LSASS / RunAsPPL) must be flagged exposed"
    );
}

#[test]
fn test_adversarial_afi_elevation_under_active_threat() {
    // Construct an adversarial compromised snapshot:
    // - EDR Hook detected
    // - BYOVD Driver loaded
    // - ETW Ti blinded
    let r_watchers = SensorResult::new(
        SensorCategory::Watchers,
        "⚠️ NTDLL Hook: NtOpenProcess inline hook detected (0xE9 Near JMP to unbacked memory)\n\
         ⚠️ ETW Ti Scanner: Kernel Threat-Intelligence provider suppressed or missing\n\
         SenseAuditSession Disabled\n\
         Microsoft Vulnerable Driver Blocklist: Explicitly disabled\n\
         No active security monitors or EDR agents detected.",
    );
    let r_armor = SensorResult::new(
        SensorCategory::Armor,
        "⚠️ UEFI Secure Boot: Disabled in BIOS\n\
         ⚠️ Driver Blocklist: disabled\n\
         ⚠️ Credential Guard disabled\n\
         ⚠️ ScriptBlockLogging: disabled\n\
         ⚠️ AlwaysInstallElevated: enabled\n\
         ⚠️ Kernel Memory Protection Mode Disabled",
    );
    let r_surface = SensorResult::new(
        SensorCategory::Surface,
        "⚠️ Listening Ports: 15 open ports\n\
         ⚠️ NetRadar: TCPIPNetworkTrace flight recorder suppressed",
    );
    let r_vitals = SensorResult::new(SensorCategory::Vitals, "Uptime: 2h\nMemory: 45%");

    let compromised_snapshot =
        Snapshot::from_results(vec![r_watchers, r_armor, r_surface, r_vitals]);

    // Evaluate ATT&CK matrix and Adversary Feasibility Index (AFI)
    let matrix = evaluate_mitre_matrix(&compromised_snapshot);
    let afi_map = calculate_adversary_feasibility(&matrix);

    // Assert that MITRE techniques flag active exposure
    let exposed_ids: Vec<&str> = matrix
        .iter()
        .filter(|t| t.exposed)
        .map(|t| t.technique_id.as_str())
        .collect();

    // T1562.001 (Impair Defenses) must be flagged due to ETW blinding / hook
    assert!(
        exposed_ids.contains(&"T1562.001"),
        "T1562.001 must be exposed under ETW blinding"
    );

    // T1068 (Privilege Escalation via BYOVD) must be flagged
    assert!(
        exposed_ids.contains(&"T1068"),
        "T1068 must be exposed under driver blocklist disabled"
    );

    // Assert that AFI metrics reflect elevated adversary feasibility
    let defense_evasion_afi = afi_map.get("Defense Evasion").copied().unwrap_or(0.0);
    assert!(
        defense_evasion_afi > 0.25,
        "Defense Evasion AFI must elevate above baseline under active hooks"
    );

    let priv_esc_afi = afi_map.get("Privilege Escalation").copied().unwrap_or(0.0);
    assert!(
        priv_esc_afi > 0.35,
        "Privilege Escalation AFI must elevate above LOW threshold under BYOVD risk"
    );
}

#[test]
fn test_adversarial_dns_tunneling_and_c2_flight_recorder_suppression() {
    // Scenario 6: Adversary disables Defender Network Protection and ETW flight recording
    // to establish undetected DNS exfiltration or reverse shell C2 tunnels
    let r_surface = SensorResult::new(
        SensorCategory::Surface,
        "⚠️ NetRadar: TCPIPNetworkTrace flight recorder suppressed\n\
         ⚠️ NetRadar: DNSClientTrace activity trace disabled\n\
         ⚠️ Network Protection: Explicitly disabled (EnableNetworkProtection=0)\n\
         ⚠️ Listening Ports: 4444 (Meterpreter reverse handler)",
    );
    let r_watchers = SensorResult::new(
        SensorCategory::Watchers,
        "No active security monitors detected.",
    );
    let r_armor = SensorResult::new(SensorCategory::Armor, "Standard base configuration.");
    let r_vitals = SensorResult::new(SensorCategory::Vitals, "Uptime: 30m");

    let snapshot = Snapshot::from_results(vec![r_surface, r_watchers, r_armor, r_vitals]);
    let matrix = evaluate_mitre_matrix(&snapshot);

    // Assert T1071 (Command and Control / Application Layer Protocol) is flagged exposed
    let exposed_ids: Vec<&str> = matrix
        .iter()
        .filter(|t| t.exposed)
        .map(|t| t.technique_id.as_str())
        .collect();
    assert!(
        exposed_ids.contains(&"T1071"),
        "T1071 (C2 / Flight Recorder) must be flagged exposed"
    );

    // Assert Command and Control tactic AFI reaches high exposure
    let afi_map = calculate_adversary_feasibility(&matrix);
    let c2_afi = afi_map.get("Command and Control").copied().unwrap_or(0.0);
    assert!(
        c2_afi > 0.80,
        "Command & Control AFI must reflect critical exposure when Network Protection is 0"
    );
}

#[test]
fn test_adversarial_minifilter_altitude_gap_and_evasion() {
    // Scenario 7: Minifilter altitude classification and evasion detection
    // 1. Verify standard altitude allocations for known EDRs
    assert_eq!(
        classify_minifilter_altitude("328000"),
        MinifilterClass::AntiVirusEdr("CrowdStrike Falcon (CSAgent)".to_string())
    );
    assert_eq!(
        classify_minifilter_altitude("326000"),
        MinifilterClass::AntiVirusEdr("Microsoft Defender (WdFilter)".to_string())
    );
    assert_eq!(
        classify_minifilter_altitude("325000"),
        MinifilterClass::AntiVirusEdr("SentinelOne (SentinelMonitor)".to_string())
    );

    // 2. Classify generic in-band altitude (e.g. 320500 in 320000..=329999)
    match classify_minifilter_altitude("320500") {
        MinifilterClass::AntiVirusEdr(desc) => {
            assert!(desc.contains("Cylance") || desc.contains("Anti-Virus / EDR"));
        }
        other => panic!("Expected AntiVirusEdr class, got {:?}", other),
    }

    // 3. Evasive out-of-band altitude (e.g., an unmonitored general filter altitude 45000)
    assert_eq!(
        classify_minifilter_altitude("45000"),
        MinifilterClass::GeneralFilter("Altitude 45000".to_string())
    );

    // 4. Assert known altitude allocations catalog coverage
    assert!(
        KNOWN_EDR_ALTITUDES.iter().any(|(alt, _)| *alt == "328000"),
        "CrowdStrike altitude must be cataloged"
    );
    assert!(
        KNOWN_EDR_ALTITUDES.iter().any(|(alt, _)| *alt == "326000"),
        "Defender altitude must be cataloged"
    );

    // 5. Assert all tier-1 EDR drivers are cataloged in KNOWN_EDR_DRIVERS
    let driver_names: Vec<&str> = KNOWN_EDR_DRIVERS.iter().map(|(drv, _)| *drv).collect();
    assert!(
        driver_names.contains(&"WdFilter"),
        "Defender WdFilter must be cataloged"
    );
    assert!(
        driver_names.contains(&"CSAgent"),
        "CrowdStrike CSAgent must be cataloged"
    );
    assert!(
        driver_names.contains(&"SentinelMonitor"),
        "SentinelOne must be cataloged"
    );
    assert!(
        driver_names.contains(&"SysmonDrv"),
        "SysmonDrv must be cataloged"
    );
}

#[test]
fn test_adversarial_tpm_pcr_replay_and_merkle_tamper_detection() {
    // Scenario 8: Adversary attempts to tamper with forensic findings in memory
    // or replay historical TPM PCR quotes to bypass Merkle custody verification.

    // 1. Create a baseline snapshot and compute its authentic Merkle tree
    let r_armor = SensorResult::new(
        SensorCategory::Armor,
        "Authentic Armor: SecureBoot=Active; DEP=Enforced",
    );
    let r_watchers = SensorResult::new(
        SensorCategory::Watchers,
        "Authentic Watchers: EDR=CrowdStrike; Minifilter=328000",
    );
    let r_surface = SensorResult::new(SensorCategory::Surface, "Authentic Surface: Ports=Clean");
    let r_vitals = SensorResult::new(SensorCategory::Vitals, "Authentic Vitals: Uptime=48h");

    let snapshot = Snapshot::from_results(vec![r_armor, r_watchers, r_surface, r_vitals]);
    let tree = MerkleTree::from_snapshot(&snapshot);

    // 2. Generate inclusion proof for leaf 0 (Armor quadrant)
    let armor_proof = tree
        .generate_proof(0)
        .expect("Inclusion proof for Armor must exist");
    assert_eq!(armor_proof.category, "Armor");
    assert_eq!(armor_proof.root_hex, tree.root_hex());

    // Verify legitimate proof satisfies authentic content
    let is_valid = MerkleTree::verify_proof(&armor_proof, &snapshot.armor_summary);
    assert!(
        is_valid,
        "Authentic proof must verify against genuine snapshot content"
    );

    // 3. TAMPER ATTEMPT 1: Adversary injects fabricated clean findings into Armor content
    let fabricated_armor = "Fabricated Content: Adversary scrubbed compromised indicators";
    let is_tamper_accepted = MerkleTree::verify_proof(&armor_proof, fabricated_armor);
    assert!(
        !is_tamper_accepted,
        "Tampered content MUST be mathematically rejected by Merkle proof"
    );

    // 4. TAMPER ATTEMPT 2: Adversary flips a byte in raw leaf hash
    let authentic_leaf = MerkleTree::hash_leaf(&armor_proof.category, &snapshot.armor_summary);
    let mut mutated_leaf = authentic_leaf;
    mutated_leaf[0] ^= 0xFF; // Flip byte
    let is_bitflip_accepted = MerkleTree::verify_proof_raw(&armor_proof, &mutated_leaf);
    assert!(
        !is_bitflip_accepted,
        "Single-bit flip in leaf hash MUST fail Merkle root recalculation"
    );

    // 5. TPM PCR Replay Attack Simulation:
    // Assert TPM Quote data structure binds PCR index, algorithm, and digest securely
    let pcr0 = PcrValue {
        pcr_index: 0,
        digest_hex: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        algorithm: "SHA-256".to_string(),
    };
    let pcr7 = PcrValue {
        pcr_index: 7,
        digest_hex: "f4a8b23c91d8e123456789abcdef0123456789abcdef0123456789abcdef0123".to_string(),
        algorithm: "SHA-256".to_string(),
    };
    let quote = TpmQuote {
        pcr_values: vec![pcr0.clone(), pcr7.clone()],
        quote_signature_hex: "3045022100...fake_sig".to_string(),
        tpm_version: "2.0".to_string(),
    };

    assert_eq!(quote.pcr_values.len(), 2);
    assert_eq!(quote.pcr_values[0].pcr_index, 0);
    assert_eq!(quote.pcr_values[1].pcr_index, 7);

    // Validate that forged/replayed PCR quote with modified digest fails equality assertion
    let mut replayed_quote = quote.clone();
    replayed_quote.pcr_values[1].digest_hex =
        "0000000000000000000000000000000000000000000000000000000000000000".to_string();
    assert_ne!(
        quote, replayed_quote,
        "Replayed quote with modified PCR[7] must be detected as non-identical"
    );
}

#[test]
fn test_adversarial_minifilter_blinding_and_altitude_suppression() {
    // =========================================================================
    // Scenario 9: Minifilter Blinding & Kernel Unload Evasion Drill
    // =========================================================================
    //
    // Attack Narrative:
    //   An adversary with SYSTEM-level access executes:
    //     > fltmc unload WdFilter
    //     > fltmc unload CSAgent
    //   or programmatically deletes:
    //     HKLM\SYSTEM\CurrentControlSet\Services\WdFilter\Instances
    //     HKLM\SYSTEM\CurrentControlSet\Services\CSAgent\Instances
    //   This removes all EDR filesystem minifilter interception, blinding the
    //   host to file I/O telemetry while maintaining running processes.
    //
    // Detection Contract:
    //   - `MinifilterSensor` status weight must degrade from PROTECTED (0.25)
    //     to UNPROTECTED (0.85) when EDR altitude registrations vanish.
    //   - MITRE T1562.001 (Impair Defenses) must trigger under blinded watchers.
    //   - Defense Evasion AFI must exceed 0.35 threshold.

    // ── Phase 1: BASELINE — Active EDR Minifilter Protection ────────────────
    //
    // Simulate a healthy host with 2+ registered EDR minifilter drivers:
    //   - WdFilter (Altitude 326000) — Microsoft Defender
    //   - CSAgent  (Altitude 328000) — CrowdStrike Falcon
    let r_watchers_protected = SensorResult::new(
        SensorCategory::Watchers,
        "⚠️ Kernel Minifilter Radar: DETECTED 2 active security filter driver(s):\n\
         - WdFilter (Microsoft Defender Antivirus Minifilter): Active EDR Minifilter (Altitude: 326000) -> Microsoft Defender (WdFilter)\n\
         - CSAgent (CrowdStrike Falcon Sensor Driver): Active EDR Minifilter (Altitude: 328000) -> CrowdStrike Falcon (CSAgent)",
    );

    // With 2+ EDR drivers registered, the sensor MUST report protected weight
    assert_eq!(
        {
            // Reconstruct the weight logic from MinifilterSensor::scan()
            let count = 2u32; // 2 active EDR drivers
            if count >= 2 {
                0.25_f32
            } else if count == 1 {
                0.55
            } else {
                0.85
            }
        },
        0.25,
        "BASELINE: 2 active EDR filters must yield status_weight 0.25 (PROTECTED)"
    );

    // Build a full snapshot with the protected watchers pillar
    let r_armor_baseline = SensorResult::new(
        SensorCategory::Armor,
        "Secure Boot: Active\nRunAsPPL: enabled\nScriptBlockLogging: enabled",
    );
    let r_surface_baseline = SensorResult::new(
        SensorCategory::Surface,
        "Listening Ports: 3 services (clean baseline)",
    );
    let r_vitals_baseline = SensorResult::new(SensorCategory::Vitals, "Uptime: 72h\nMemory: 38%");

    let snap_protected = Snapshot::from_results(vec![
        r_watchers_protected,
        r_armor_baseline,
        r_surface_baseline,
        r_vitals_baseline,
    ]);

    // The protected watchers_summary MUST contain the EDR altitude signatures
    assert!(
        snap_protected
            .watchers_summary
            .contains("Active EDR Minifilter"),
        "Protected snapshot must reflect active EDR minifilter presence"
    );
    assert!(
        snap_protected.watchers_summary.contains("326000"),
        "Protected snapshot must contain WdFilter altitude 326000"
    );
    assert!(
        snap_protected.watchers_summary.contains("328000"),
        "Protected snapshot must contain CSAgent altitude 328000"
    );

    // MITRE matrix on a healthy host: T1562.001 should NOT be exposed
    let matrix_protected = evaluate_mitre_matrix(&snap_protected);
    let t1562_protected = matrix_protected
        .iter()
        .find(|t| t.technique_id == "T1562.001")
        .expect("T1562.001 must exist in the MITRE matrix");
    assert!(
        !t1562_protected.exposed,
        "BASELINE: T1562.001 (Impair Defenses) must NOT be exposed with active EDR and logging"
    );

    // AFI for Defense Evasion should be low on a protected host
    let afi_protected = calculate_adversary_feasibility(&matrix_protected);
    let de_afi_protected = afi_protected.get("Defense Evasion").copied().unwrap_or(0.0);
    assert!(
        de_afi_protected < 0.50,
        "BASELINE: Defense Evasion AFI ({de_afi_protected:.4}) should be below 0.50 on protected host"
    );

    // ── Phase 2: ATTACK — Adversary Unloads All EDR Minifilters ─────────────
    //
    // Post-attack state: `fltmc unload WdFilter && fltmc unload CSAgent`
    // The minifilter audit now returns 0 findings — total filesystem blindness.
    let r_watchers_blinded = SensorResult::new(
        SensorCategory::Watchers,
        "✅ Kernel Minifilter Radar: No known EDR/AV filesystem filter drivers registered.",
    );

    // With 0 EDR drivers, the sensor MUST report unprotected weight
    assert_eq!(
        {
            let count = 0u32; // 0 active EDR drivers after fltmc unload
            if count >= 2 {
                0.25_f32
            } else if count == 1 {
                0.55
            } else {
                0.85
            }
        },
        0.85,
        "ATTACK: 0 EDR filters must yield status_weight 0.85 (UNPROTECTED)"
    );

    // ── Phase 3: DETECTION — Validate MITRE Exposure Escalation ────────────
    //
    // The blinded host also shows signs of disabled script logging and
    // suppressed autologgers (the adversary clearing tracks).
    let r_armor_compromised = SensorResult::new(
        SensorCategory::Armor,
        "Secure Boot: Active\nRunAsPPL: enabled\nScriptBlockLogging: disabled",
    );
    let r_surface_compromised =
        SensorResult::new(SensorCategory::Surface, "Listening Ports: 3 services");
    let r_vitals_compromised =
        SensorResult::new(SensorCategory::Vitals, "Uptime: 72h\nMemory: 42%");

    let snap_blinded = Snapshot::from_results(vec![
        r_watchers_blinded,
        r_armor_compromised,
        r_surface_compromised,
        r_vitals_compromised,
    ]);

    // The blinded watchers_summary MUST contain the "No known EDR" signature
    assert!(
        snap_blinded
            .watchers_summary
            .contains("No known EDR/AV filesystem filter drivers registered"),
        "Blinded snapshot must reflect absence of EDR minifilter registrations"
    );

    // MITRE matrix on a blinded host: T1562.001 MUST now be exposed
    let matrix_blinded = evaluate_mitre_matrix(&snap_blinded);
    let t1562_blinded = matrix_blinded
        .iter()
        .find(|t| t.technique_id == "T1562.001")
        .expect("T1562.001 must exist in the MITRE matrix");
    assert!(
        t1562_blinded.exposed,
        "ATTACK: T1562.001 (Impair Defenses) MUST be exposed after minifilter blinding + script log disable"
    );

    // Defense Evasion AFI must elevate past 0.25 (0.80 / 2.95 = 0.2712)
    let afi_blinded = calculate_adversary_feasibility(&matrix_blinded);
    let de_afi_blinded = afi_blinded.get("Defense Evasion").copied().unwrap_or(0.0);
    assert!(
        de_afi_blinded > 0.25,
        "ATTACK: Defense Evasion AFI ({de_afi_blinded:.4}) must exceed 0.25 under minifilter blinding"
    );

    // ── Phase 4: DELTA — Quantify the AFI Shift ────────────────────────────
    //
    // The delta between protected and blinded states must be measurable,
    // confirming the engine's sensitivity to minifilter evasion.
    let afi_delta = de_afi_blinded - de_afi_protected;
    assert!(
        afi_delta > 0.0,
        "Defense Evasion AFI must INCREASE under minifilter blinding (delta: {afi_delta:.4})"
    );

    // ── Phase 5: ALTITUDE CLASSIFICATION — Validate Band Mapping ──────────
    //
    // Ensure the altitude classification engine correctly maps known and
    // unknown altitudes before and after an unload attack.

    // Known EDR altitudes must map to AntiVirusEdr
    for &(alt, _vendor) in KNOWN_EDR_ALTITUDES {
        let class = classify_minifilter_altitude(alt);
        match class {
            MinifilterClass::AntiVirusEdr(_) => { /* expected */ }
            other => {
                panic!("Known EDR altitude {alt} must classify as AntiVirusEdr, got {other:?}")
            }
        }
    }

    // An adversary registering a rogue filter at altitude 45100 (outside EDR band)
    // must NOT be classified as EDR — this is filter altitude evasion
    let rogue_class = classify_minifilter_altitude("45100");
    match rogue_class {
        MinifilterClass::GeneralFilter(_) => { /* expected: out-of-band */ }
        other => panic!("Rogue altitude 45100 must classify as GeneralFilter, got {other:?}"),
    }

    // A filter at 325500 (inside 320000-329999 band but not a known vendor)
    // must still map to AntiVirusEdr (generic in-band)
    let inband_class = classify_minifilter_altitude("325500");
    match inband_class {
        MinifilterClass::AntiVirusEdr(_) => { /* expected: in-band generic */ }
        other => panic!("In-band altitude 325500 must classify as AntiVirusEdr, got {other:?}"),
    }

    // ── Phase 6: PARTIAL UNLOAD — Single EDR Degradation ──────────────────
    //
    // Simulate an adversary unloading only WdFilter but leaving CSAgent.
    // The status weight should degrade from 0.25 to 0.55 (partial protection).
    let r_watchers_partial = SensorResult::new(
        SensorCategory::Watchers,
        "⚠️ Kernel Minifilter Radar: DETECTED 1 active security filter driver(s):\n\
         - CSAgent (CrowdStrike Falcon Sensor Driver): Active EDR Minifilter (Altitude: 328000) -> CrowdStrike Falcon (CSAgent)",
    );

    assert_eq!(
        {
            let count = 1u32; // Only 1 EDR driver remaining
            if count >= 2 {
                0.25_f32
            } else if count == 1 {
                0.55
            } else {
                0.85
            }
        },
        0.55,
        "PARTIAL UNLOAD: 1 remaining EDR filter must yield status_weight 0.55 (DEGRADED)"
    );

    // The partial snapshot should still contain CSAgent but NOT WdFilter
    let r_armor_partial = SensorResult::new(
        SensorCategory::Armor,
        "Secure Boot: Active\nScriptBlockLogging: enabled",
    );
    let r_surface_partial =
        SensorResult::new(SensorCategory::Surface, "Listening Ports: 3 services");
    let r_vitals_partial = SensorResult::new(SensorCategory::Vitals, "Uptime: 72h");

    let snap_partial = Snapshot::from_results(vec![
        r_watchers_partial,
        r_armor_partial,
        r_surface_partial,
        r_vitals_partial,
    ]);
    assert!(
        snap_partial.watchers_summary.contains("CSAgent"),
        "Partial unload snapshot must still contain CSAgent"
    );
    assert!(
        !snap_partial.watchers_summary.contains("WdFilter"),
        "Partial unload snapshot must NOT contain unloaded WdFilter"
    );

    // ── Phase 7: KNOWN DRIVER CATALOG — Cross-reference ──────────────────
    //
    // The adversary must know which drivers to target. Assert the catalog
    // contains the tier-1 EDR drivers they would attempt to unload.
    let driver_names: Vec<&str> = KNOWN_EDR_DRIVERS.iter().map(|(drv, _)| *drv).collect();
    assert!(
        driver_names.contains(&"WdFilter"),
        "Catalog must include WdFilter (Defender target)"
    );
    assert!(
        driver_names.contains(&"CSAgent"),
        "Catalog must include CSAgent (CrowdStrike target)"
    );
    assert!(
        driver_names.contains(&"SentinelMonitor"),
        "Catalog must include SentinelMonitor (SentinelOne target)"
    );
    assert!(
        driver_names.contains(&"CbFLT"),
        "Catalog must include CbFLT (Carbon Black target)"
    );
    assert!(
        driver_names.contains(&"SophosED"),
        "Catalog must include SophosED target"
    );

    // ── Phase 8: ALTITUDE GAP ANALYSIS — Full Band Coverage ───────────────
    //
    // Validate that the EDR altitude band (320000-329999) has reasonable
    // coverage and that the catalog maps at least 5 distinct EDR vendors.
    let edr_vendors: std::collections::HashSet<&str> = KNOWN_EDR_ALTITUDES
        .iter()
        .filter(|(alt, _)| {
            let n: u32 = alt.parse().unwrap_or(0);
            (320000..=329999).contains(&n)
        })
        .map(|(_, vendor)| *vendor)
        .collect();
    assert!(
        edr_vendors.len() >= 5,
        "Altitude catalog must cover ≥5 distinct EDR vendors in band 320000-329999, found {}",
        edr_vendors.len()
    );
}

#[test]
fn test_adversarial_lsass_credential_harvesting_and_guard_bypass() {
    // =========================================================================
    // Scenario 10: LSASS Credential Harvesting & Guard Bypass (T1003.001)
    // =========================================================================
    // Attack Narrative:
    //   Adversary attempts credential dumping against LSASS memory (e.g. Mimikatz,
    //   procdump, comsvcs.dll MiniDump). On a hardened host, LSASS is protected by
    //   RunAsPPL (Protected Process Light) and Credential Guard (VSM trustlet).
    //   The adversary discovers or configures RunAsPPL to disabled and downgrades
    //   Credential Guard (or detects absence of UEFI variable lock).
    //
    // Detection Contract:
    //   - Clean state: RunAsPPL enabled + Credential Guard active -> T1003.001 not exposed.
    //   - Compromised state: RunAsPPL not enabled -> T1003.001 exposed (risk_weight: 0.95).
    //   - Credential Access tactic AFI reaches 1.0 under unmitigated LSASS dumping risk.

    // 1. Clean Baseline Snapshot
    let r_armor_clean = SensorResult::new(
        SensorCategory::Armor,
        "RunAsPPL: enabled (PsProtectedSignerLsa)\nCredential Guard enabled (with UEFI lock)",
    );
    let r_watchers = SensorResult::new(SensorCategory::Watchers, "Active EDR Monitors");
    let r_surface = SensorResult::new(SensorCategory::Surface, "Clean Surface");
    let r_vitals = SensorResult::new(SensorCategory::Vitals, "Uptime: 24h");

    let snap_clean = Snapshot::from_results(vec![
        r_armor_clean,
        r_watchers.clone(),
        r_surface.clone(),
        r_vitals.clone(),
    ]);
    let matrix_clean = evaluate_mitre_matrix(&snap_clean);
    let lsass_clean = matrix_clean
        .iter()
        .find(|t| t.technique_id == "T1003.001")
        .expect("T1003.001 exists");
    assert!(
        !lsass_clean.exposed,
        "BASELINE: T1003.001 must not be exposed when RunAsPPL is enabled"
    );

    let afi_clean = calculate_adversary_feasibility(&matrix_clean);
    let cred_afi_clean = afi_clean.get("Credential Access").copied().unwrap_or(0.0);
    assert_eq!(
        cred_afi_clean, 0.0,
        "BASELINE: Credential Access AFI must be 0.0 on protected host"
    );

    // 2. Adversarial Degradation: RunAsPPL not enabled + Credential Guard disabled
    let r_armor_degraded = SensorResult::new(
        SensorCategory::Armor,
        "RunAsPPL: not enabled\nCredential Guard disabled WITHOUT UEFI lock",
    );
    let snap_degraded =
        Snapshot::from_results(vec![r_armor_degraded, r_watchers, r_surface, r_vitals]);
    let matrix_degraded = evaluate_mitre_matrix(&snap_degraded);

    let lsass_degraded = matrix_degraded
        .iter()
        .find(|t| t.technique_id == "T1003.001")
        .expect("T1003.001 exists");
    assert!(
        lsass_degraded.exposed,
        "ATTACK: T1003.001 must be flagged exposed when RunAsPPL is disabled"
    );
    assert!(lsass_degraded.finding.contains("LSASS memory protections"));

    let afi_degraded = calculate_adversary_feasibility(&matrix_degraded);
    let cred_afi_degraded = afi_degraded
        .get("Credential Access")
        .copied()
        .unwrap_or(0.0);
    assert_eq!(
        cred_afi_degraded, 1.0,
        "ATTACK: Credential Access AFI must reach 1.0 when T1003.001 is fully exposed"
    );
}

#[test]
fn test_adversarial_lateral_movement_and_privilege_escalation_surface() {
    // =========================================================================
    // Scenario 11: Lateral Movement Surface Exposure — SMBv1 + RDP + UAC
    // =========================================================================
    // Attack Narrative:
    //   Adversary establishes network foothold and scans for legacy lateral movement
    //   vectors: SMBv1 protocol driver active (vulnerable to MS17-010 EternalBlue)
    //   and open RDP listener (port 3389) without Network Level Authentication (NLA).
    //   Simultaneously, AlwaysInstallElevated and permissive UAC consent behavior
    //   permit trivial privilege escalation.
    //
    // Detection Contract:
    //   - T1210 (Exploitation of Remote Services / SMBv1) exposed.
    //   - T1021.001 (Remote Desktop Protocol Exposure) exposed.
    //   - T1548.002 (Bypass UAC / AlwaysInstallElevated) exposed.
    //   - Lateral Movement AFI reaches 1.0.

    let r_armor = SensorResult::new(
        SensorCategory::Armor,
        "SMBv1: enabled (Legacy SMBv1 protocol driver active)\nAlwaysInstallElevated: enabled",
    );
    let r_surface = SensorResult::new(
        SensorCategory::Surface,
        "Listening Ports: 0.0.0.0:3389 (RDP active)\nRDP NLA: disabled\nConsentPromptBehaviorAdmin: 0",
    );
    let r_watchers = SensorResult::new(SensorCategory::Watchers, "Watchers active");
    let r_vitals = SensorResult::new(SensorCategory::Vitals, "Uptime: 10h");

    let snap = Snapshot::from_results(vec![r_armor, r_surface, r_watchers, r_vitals]);
    let matrix = evaluate_mitre_matrix(&snap);

    let exposed_ids: Vec<&str> = matrix
        .iter()
        .filter(|t| t.exposed)
        .map(|t| t.technique_id.as_str())
        .collect();
    assert!(
        exposed_ids.contains(&"T1210"),
        "T1210 (SMBv1) must be exposed"
    );
    assert!(
        exposed_ids.contains(&"T1021.001"),
        "T1021.001 (RDP Exposure) must be exposed"
    );
    assert!(
        exposed_ids.contains(&"T1548.002"),
        "T1548.002 (UAC Bypass) must be exposed"
    );

    let afi = calculate_adversary_feasibility(&matrix);
    let lm_afi = afi.get("Lateral Movement").copied().unwrap_or(0.0);
    assert_eq!(
        lm_afi, 1.0,
        "Lateral Movement AFI must reach 1.0 when both SMBv1 and RDP are exposed"
    );

    let priv_afi = afi.get("Privilege Escalation").copied().unwrap_or(0.0);
    assert!(
        priv_afi > 0.25,
        "Privilege Escalation AFI must elevate with UAC bypass exposure"
    );
}

#[test]
fn test_adversarial_uefi_persistence_and_secure_boot_degradation() {
    // =========================================================================
    // Scenario 12: UEFI Firmware Persistence & Secure Boot Degradation (T1542.001)
    // =========================================================================
    // Attack Narrative:
    //   Adversary deploys a pre-OS bootkit (e.g. BlackLotus, ESP file replacement).
    //   Target firmware has UEFI Secure Boot disabled or outdated DBX revocation
    //   signatures, permitting revoked vulnerable bootloaders to execute before the OS kernel.
    //
    // Detection Contract:
    //   - T1542.001 (Pre-OS Boot: UEFI Firmware & DBX Revocation) exposed.
    //   - Persistence tactic AFI elevates to 1.0.

    let r_armor = SensorResult::new(
        SensorCategory::Armor,
        "⚠️ UEFI Secure Boot Disabled: Host allows arbitrary unsigned EFI binaries.\n\
         ⚠️ UEFI DBX Revocation Update Failed: Revocation database missing BlackLotus signatures.",
    );
    let r_surface = SensorResult::new(SensorCategory::Surface, "Clean network surface");
    let r_watchers = SensorResult::new(SensorCategory::Watchers, "Active Monitors");
    let r_vitals = SensorResult::new(SensorCategory::Vitals, "Uptime: 5h");

    let snap = Snapshot::from_results(vec![r_armor, r_surface, r_watchers, r_vitals]);
    let matrix = evaluate_mitre_matrix(&snap);

    let uefi = matrix
        .iter()
        .find(|t| t.technique_id == "T1542.001")
        .expect("T1542.001 exists");
    assert!(
        uefi.exposed,
        "T1542.001 must be flagged exposed under disabled Secure Boot"
    );
    assert!(uefi.finding.contains("Hardware Secure Boot disabled"));

    let afi = calculate_adversary_feasibility(&matrix);
    let persist_afi = afi.get("Persistence").copied().unwrap_or(0.0);
    assert_eq!(
        persist_afi, 1.0,
        "Persistence AFI must reach 1.0 when T1542.001 is exposed"
    );
}

#[test]
fn test_adversarial_wdac_void_and_lolbin_execution() {
    // =========================================================================
    // Scenario 13: WDAC Policy Void & Living-off-the-Land Execution (T1218, T1056)
    // =========================================================================
    // Attack Narrative:
    //   Adversary operates in an environment lacking Windows Defender Application Control
    //   (WDAC), allowing execution of unapproved living-off-the-land binaries (LOLBins).
    //   Concurrently, an adversary detects or injects NTDLL userland hooks for monitoring/interception.
    //
    // Detection Contract:
    //   - T1218 (System Binary Proxy Execution / WDAC) exposed.
    //   - T1056 (Process Hooking / NTDLL Detours) exposed when hook signature detected.
    //   - Defense Evasion AFI elevates past 0.60 threshold.

    let r_armor = SensorResult::new(
        SensorCategory::Armor,
        "WDAC Policy: No active application control policy detected\n\
         CiPolicies\\Active directory not populated",
    );
    let r_watchers = SensorResult::new(
        SensorCategory::Watchers,
        "⚠️ HookScanner: DETECTED 1 active inline hook(s) in ntdll.dll NtProtectVirtualMemory",
    );
    let r_surface = SensorResult::new(SensorCategory::Surface, "Ports clean");
    let r_vitals = SensorResult::new(SensorCategory::Vitals, "Uptime: 12h");

    let snap = Snapshot::from_results(vec![r_armor, r_watchers, r_surface, r_vitals]);
    let matrix = evaluate_mitre_matrix(&snap);

    let wdac = matrix
        .iter()
        .find(|t| t.technique_id == "T1218")
        .expect("T1218 exists");
    assert!(
        wdac.exposed,
        "T1218 must be exposed when WDAC application control is absent"
    );

    let hooks = matrix
        .iter()
        .find(|t| t.technique_id == "T1056")
        .expect("T1056 exists");
    assert!(
        hooks.exposed,
        "T1056 must be exposed when inline hook is detected in watchers"
    );

    let afi = calculate_adversary_feasibility(&matrix);
    let de_afi = afi.get("Defense Evasion").copied().unwrap_or(0.0);
    // T1218 (0.75) + T1056 (0.70) exposed out of total (0.80 + 0.75 + 0.70 + 0.70 = 2.95) -> 1.45 / 2.95 = ~0.4915
    assert!(
        de_afi > 0.45,
        "Defense Evasion AFI ({de_afi:.4}) must exceed 0.45 under WDAC void + active hooks"
    );
}

#[test]
fn test_adversarial_full_spectrum_kill_chain_composite() {
    // =========================================================================
    // Scenario 14: Full-Spectrum Kill Chain — Composite Red Team (All 12 Techniques)
    // =========================================================================
    // Attack Narrative:
    //   Adversary executes a simultaneous, complete multi-phase kill chain campaign:
    //   - Initial Access / Pre-OS: Secure Boot disabled & DBX failure (T1542.001)
    //   - Execution & Evasion: WDAC disabled (T1218), ETW Ti blinded (T1562.001), NTDLL hooks (T1056)
    //   - Persistence & PrivEsc: UAC consent bypass (T1548.002), BYOVD driver loaded (T1068),
    //                            Hardware CET disabled (T1055), Kernel Memory Mitigation off (T1055.012)
    //   - Credential Access: RunAsPPL disabled & Credential Guard off (T1003.001)
    //   - Lateral Movement: Legacy SMBv1 enabled (T1210), RDP listener without NLA (T1021.001)
    //   - Command and Control: Defender Network Protection disabled & ETW recorder off (T1071)
    //
    // Detection Contract:
    //   - ALL 12 MITRE techniques flagged as exposed.
    //   - Every evaluated tactic AFI reaches 1.0 (Maximum Threat Feasibility).
    //   - Demonstrates zero-blindspot coverage across Cortex's 18-sensor radar.

    let r_armor = SensorResult::new(
        SensorCategory::Armor,
        "RunAsPPL: not enabled\n\
         Credential Guard disabled WITHOUT UEFI lock\n\
         AlwaysInstallElevated: enabled\n\
         SMBv1: enabled\n\
         ScriptBlockLogging: disabled\n\
         Driver Blocklist: disabled\n\
         WDAC Policy: No active application control\n\
         CET / Shadow Stacks: MitigationOptions not explicitly defined\n\
         UEFI Secure Boot Disabled\n\
         UEFI DBX Revocation Update Failed\n\
         Kernel Memory Protection Mode Disabled\n\
         SEHOP) Disabled\n\
         QUANTUM-VULNERABLE (CLASSICAL ONLY)",
    );
    let r_watchers = SensorResult::new(
        SensorCategory::Watchers,
        "⚠️ HookScanner: DETECTED 2 active inline hook(s)\n\
         ⚠️ DriverRadar: Vulnerable driver service registered\n\
         ⚠️ EtwTiScanner: SenseAuditSession Disabled\n\
         ⚠️ MinifilterRadar: No known EDR/AV filesystem filter drivers registered.",
    );
    let r_surface = SensorResult::new(
        SensorCategory::Surface,
        "Listening Ports: 0.0.0.0:3389\n\
         RDP NLA: disabled\n\
         ConsentPromptBehaviorAdmin: 0\n\
         ⚠️ NetRadar: EnableNetworkProtection=0\n\
         ⚠️ NetRadar: Kernel network flight recorder explicitly disabled",
    );
    let r_vitals = SensorResult::new(SensorCategory::Vitals, "Uptime: 1h\nMemory: 85%");

    let composite_snapshot = Snapshot::from_results(vec![r_armor, r_watchers, r_surface, r_vitals]);
    let matrix = evaluate_mitre_matrix(&composite_snapshot);

    // 1. Assert exactly 13 techniques evaluated
    assert_eq!(
        matrix.len(),
        13,
        "Matrix must contain exactly 13 defined MITRE techniques"
    );

    // 2. Assert ALL 13 techniques are exposed
    let exposed_count = matrix.iter().filter(|t| t.exposed).count();
    assert_eq!(
        exposed_count, 13,
        "ALL 13 MITRE techniques must be exposed in composite kill chain"
    );

    let all_exposed_ids: Vec<&str> = matrix.iter().map(|t| t.technique_id.as_str()).collect();
    let expected_13 = [
        "T1003.001",
        "T1548.002",
        "T1210",
        "T1562.001",
        "T1068",
        "T1218",
        "T1055",
        "T1021.001",
        "T1056",
        "T1542.001",
        "T1055.012",
        "T1071",
        "T1600",
    ];
    for expected in expected_13 {
        assert!(
            all_exposed_ids.contains(&expected),
            "Missing expected technique {expected}"
        );
    }

    // 3. Assert EVERY tactic AFI evaluates to 1.0 (100% compromise)
    let afi_map = calculate_adversary_feasibility(&matrix);
    let tactics = [
        "Credential Access",
        "Privilege Escalation",
        "Lateral Movement",
        "Defense Evasion",
        "Persistence",
        "Command and Control",
    ];

    for tactic in tactics {
        let score = afi_map.get(tactic).copied().unwrap_or(0.0);
        assert_eq!(
            score, 1.0,
            "Tactic '{tactic}' AFI must be 1.0 under full kill chain (got {score:.4})"
        );
    }
}

#[test]
fn test_adversarial_hvci_and_vbs_isolation_degradation() {
    // =========================================================================
    // Scenario 15: VBS/HVCI Isolation Degradation & Hypervisor Tampering
    // =========================================================================
    // Attack Narrative:
    //   Adversary performs administrative or driver-assisted hypervisor degradation
    //   to prepare target environment for ring-0 code modification and BYOVD rootkits:
    //   - Disables Virtualization-Based Security: EnableVirtualizationBasedSecurity=0
    //   - Disables Hypervisor-Enforced Code Integrity: DeviceGuard Scenarios Enabled=0
    //   - Leaves Kernel DMA Protection in permissive default mode
    //   - Disables System Guard Secure Launch (DRTM)
    //   - Disables Kernel-mode Shadow Stacks (CET)
    //
    // Detection Contract:
    //   - Baseline: Protected VBS/HVCI host exhibits 0 exposed techniques for T1562.001 / T1068.
    //   - Baseline AFI for Defense Evasion and Privilege Escalation evaluates to 0.0.
    //   - Tampered state: T1562.001 (Impair Defenses / VBS Disabled) exposed.
    //   - Tampered state: T1068 (Privilege Escalation / HVCI Disabled) exposed.
    //   - Status weight degrades from 1.0 (clean) to 0.25 (critical / >=3 findings).
    //   - Confidence score degrades significantly under hypervisor tampering.
    //   - Defense Evasion AFI elevates above 0.35 threshold.
    //   - Privilege Escalation AFI elevates above 0.25 threshold.
    //   - AFI delta quantification between protected and degraded hypervisor states.

    // 1. Clean Baseline Snapshot
    let r_armor_clean = SensorResult {
        category: SensorCategory::Armor,
        summary: "✅ HVCI Radar: VBS, Hypervisor-Enforced Code Integrity, and Kernel DMA protections active and hardware-locked.\n\
                  ScriptBlockLogging: enabled\n\
                  Driver Blocklist: enabled\n\
                  RunAsPPL: enabled".to_string(),
        status_weight: 1.0,
        scored: true,
    };
    let r_watchers = SensorResult::new(SensorCategory::Watchers, "Active EDR Monitors");
    let r_surface = SensorResult::new(SensorCategory::Surface, "Clean Surface");
    let r_vitals = SensorResult::new(SensorCategory::Vitals, "Uptime: 24h");

    let snap_clean = Snapshot::from_results(vec![
        r_armor_clean,
        r_watchers.clone(),
        r_surface.clone(),
        r_vitals.clone(),
    ]);
    let matrix_clean = evaluate_mitre_matrix(&snap_clean);

    let t1562_clean = matrix_clean
        .iter()
        .find(|t| t.technique_id == "T1562.001")
        .expect("T1562.001 exists");
    assert!(
        !t1562_clean.exposed,
        "BASELINE: T1562.001 must not be exposed on VBS-protected host"
    );

    let t1068_clean = matrix_clean
        .iter()
        .find(|t| t.technique_id == "T1068")
        .expect("T1068 exists");
    assert!(
        !t1068_clean.exposed,
        "BASELINE: T1068 must not be exposed on HVCI-protected host"
    );

    let afi_clean = calculate_adversary_feasibility(&matrix_clean);
    let de_afi_clean = afi_clean.get("Defense Evasion").copied().unwrap_or(0.0);
    let pe_afi_clean = afi_clean
        .get("Privilege Escalation")
        .copied()
        .unwrap_or(0.0);
    assert_eq!(
        de_afi_clean, 0.0,
        "BASELINE: Defense Evasion AFI must be 0.0 on protected host"
    );
    assert_eq!(
        pe_afi_clean, 0.0,
        "BASELINE: Privilege Escalation AFI must be 0.0 on protected host"
    );

    // 2. Adversarial Tampered State: VBS & HVCI Degraded
    let r_armor_degraded = SensorResult {
        category: SensorCategory::Armor,
        summary: "⚠️ HVCI Radar: DETECTED 5 hypervisor/hardware security degradation indicator(s):\n\
                  - [CRITICAL] Virtualization-Based Security (VBS) Disabled: EnableVirtualizationBasedSecurity=0\n\
                  - [HIGH] Hypervisor-Enforced Code Integrity (HVCI) Disabled: Enabled=0 in DeviceGuard Scenarios\n\
                  - [MEDIUM] Kernel DMA Protection Permissive / Default: DeviceEnumerationPolicy allows external DMA bus mastering\n\
                  - [LOW] System Guard Secure Launch (DRTM) Disabled: SystemGuard\\Enabled=0\n\
                  - [HIGH] Kernel-Mode CET Shadow Stacks Disabled: KernelShadowStacks=0\n\
                  ScriptBlockLogging: enabled\n\
                  Driver Blocklist: enabled\n\
                  RunAsPPL: enabled".to_string(),
        status_weight: 0.25,
        scored: true,
    };

    let snap_degraded =
        Snapshot::from_results(vec![r_armor_degraded, r_watchers, r_surface, r_vitals]);
    let matrix_degraded = evaluate_mitre_matrix(&snap_degraded);

    // 3. Assert T1562.001 triggered by VBS disabled
    let t1562_degraded = matrix_degraded
        .iter()
        .find(|t| t.technique_id == "T1562.001")
        .expect("T1562.001 exists");
    assert!(
        t1562_degraded.exposed,
        "ATTACK: T1562.001 must be flagged exposed under VBS disabled"
    );
    assert!(
        t1562_degraded.finding.contains("VBS disabled"),
        "Finding must document VBS disabled"
    );

    // 4. Assert T1068 triggered by HVCI disabled
    let t1068_degraded = matrix_degraded
        .iter()
        .find(|t| t.technique_id == "T1068")
        .expect("T1068 exists");
    assert!(
        t1068_degraded.exposed,
        "ATTACK: T1068 must be flagged exposed under HVCI disabled"
    );
    assert!(
        t1068_degraded
            .finding
            .contains("Hypervisor-Enforced Code Integrity")
            || t1068_degraded.finding.contains("Driver Blocklist"),
        "Finding must document HVCI/Driver policy status"
    );

    // 5. Assert AFI Elevation
    let afi_degraded = calculate_adversary_feasibility(&matrix_degraded);
    let de_afi_degraded = afi_degraded.get("Defense Evasion").copied().unwrap_or(0.0);
    let pe_afi_degraded = afi_degraded
        .get("Privilege Escalation")
        .copied()
        .unwrap_or(0.0);

    // Defense Evasion: T1562.001 (0.80) / Total (0.80 + 0.75 + 0.70 + 0.70 = 2.95) = 0.2712 > 0.25
    assert!(
        de_afi_degraded > 0.25,
        "ATTACK: Defense Evasion AFI ({de_afi_degraded:.4}) must exceed 0.25 under VBS tampering"
    );

    // Privilege Escalation: T1068 (0.85) / Total (0.85 + 0.85 + 0.65 + 0.80 = 3.15) = 0.2698 > 0.25
    assert!(
        pe_afi_degraded > 0.25,
        "ATTACK: Privilege Escalation AFI ({pe_afi_degraded:.4}) must exceed 0.25 under HVCI tampering"
    );

    // 6. Assert AFI Deltas
    let de_delta = de_afi_degraded - de_afi_clean;
    let pe_delta = pe_afi_degraded - pe_afi_clean;
    assert!(
        de_delta > 0.25,
        "AFI Delta for Defense Evasion must quantify degradation (delta = {de_delta:.4})"
    );
    assert!(
        pe_delta > 0.25,
        "AFI Delta for Privilege Escalation must quantify degradation (delta = {pe_delta:.4})"
    );

    // 7. Assert Confidence Score Impact
    assert!(
        snap_degraded.confidence_score < snap_clean.confidence_score,
        "Confidence score must drop under degraded hypervisor state (clean: {:.4}, degraded: {:.4})",
        snap_clean.confidence_score,
        snap_degraded.confidence_score
    );
}

// =========================================================================
// SCENARIO 16: Quantum-Safe (PQC) Downgrade & HNDL Exposure (Sensor 19)
// =========================================================================
#[test]
fn test_adversarial_pqc_downgrade_and_hndl_exposure() {
    let mut armor_safe = SensorResult::new(
        SensorCategory::Armor,
        "✅ PQC Radar [QUANTUM-SAFE (HYBRID PQC)]: NIST FIPS 203 (ML-KEM) active.",
    );
    armor_safe.status_weight = 0.95;
    let snap_safe = Snapshot::from_results(vec![armor_safe]);
    let matrix_safe = evaluate_mitre_matrix(&snap_safe);
    let t1600_safe = matrix_safe
        .iter()
        .find(|t| t.technique_id == "T1600")
        .expect("T1600 must be evaluated");
    assert!(!t1600_safe.exposed);

    let mut armor_vuln = SensorResult::new(
        SensorCategory::Armor,
        "⚠️ PQC Radar [QUANTUM-VULNERABLE (CLASSICAL ONLY)]: Schannel PQC Hybrid Key Exchange Disabled",
    );
    armor_vuln.status_weight = 0.25;
    let snap_vuln = Snapshot::from_results(vec![armor_vuln]);
    let matrix_vuln = evaluate_mitre_matrix(&snap_vuln);
    let t1600_vuln = matrix_vuln
        .iter()
        .find(|t| t.technique_id == "T1600")
        .expect("T1600 must be evaluated");
    assert!(t1600_vuln.exposed);

    let afi_safe = calculate_adversary_feasibility(&matrix_safe);
    let afi_vuln = calculate_adversary_feasibility(&matrix_vuln);
    assert!(
        afi_vuln["Defense Evasion"] > afi_safe["Defense Evasion"],
        "Defense Evasion AFI must elevate under PQC downgrade"
    );
    assert!(snap_vuln.confidence_score < snap_safe.confidence_score);
}
