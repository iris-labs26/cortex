//! # MITRE ATT&CK Matrix Mapping & Tactical Synthesis
//!
//! Transforms forensic audit results into adversary tactical mappings conforming
//! to the MITRE ATT&CK Enterprise Matrix (v15) and calculates the Adversary
//! Feasibility Index (AFI) for ZeroClaw / Pocket-Brain neural synthesis.

use crate::models::Snapshot;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// MITRE ATT&CK Enterprise Tactics
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MitreTactic {
    InitialAccess,
    Execution,
    Persistence,
    PrivilegeEscalation,
    DefenseEvasion,
    CredentialAccess,
    Discovery,
    LateralMovement,
    CommandAndControl,
}

impl MitreTactic {
    pub fn tactic_id(&self) -> &'static str {
        match self {
            MitreTactic::InitialAccess => "TA0001",
            MitreTactic::Execution => "TA0002",
            MitreTactic::Persistence => "TA0003",
            MitreTactic::PrivilegeEscalation => "TA0004",
            MitreTactic::DefenseEvasion => "TA0005",
            MitreTactic::CredentialAccess => "TA0006",
            MitreTactic::Discovery => "TA0007",
            MitreTactic::LateralMovement => "TA0008",
            MitreTactic::CommandAndControl => "TA0011",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            MitreTactic::InitialAccess => "Initial Access",
            MitreTactic::Execution => "Execution",
            MitreTactic::Persistence => "Persistence",
            MitreTactic::PrivilegeEscalation => "Privilege Escalation",
            MitreTactic::DefenseEvasion => "Defense Evasion",
            MitreTactic::CredentialAccess => "Credential Access",
            MitreTactic::Discovery => "Discovery",
            MitreTactic::LateralMovement => "Lateral Movement",
            MitreTactic::CommandAndControl => "Command and Control",
        }
    }
}

/// An individual MITRE ATT&CK technique evaluated against the audited host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MitreTechnique {
    pub technique_id: String,
    pub name: String,
    pub tactic: MitreTactic,
    pub exposed: bool,
    pub risk_weight: f32,
    pub finding: String,
}

impl MitreTechnique {
    pub fn new(
        technique_id: impl Into<String>,
        name: impl Into<String>,
        tactic: MitreTactic,
        exposed: bool,
        risk_weight: f32,
        finding: impl Into<String>,
    ) -> Self {
        Self {
            technique_id: technique_id.into(),
            name: name.into(),
            tactic,
            exposed,
            risk_weight,
            finding: finding.into(),
        }
    }
}

/// Computes the comprehensive MITRE ATT&CK Matrix mapping from a security `Snapshot`.
pub fn evaluate_mitre_matrix(snapshot: &Snapshot) -> Vec<MitreTechnique> {
    let mut matrix = Vec::new();
    let armor_text = &snapshot.armor_summary;
    let surface_text = &snapshot.surface_summary;
    let watchers_text = &snapshot.watchers_summary;

    // 1. T1003.001 - OS Credential Dumping: LSASS Memory (RunAsPPL & Credential Guard)
    let ppl_gap = armor_text.contains("RunAsPPL: not enabled")
        || armor_text.contains("RunAsPPL: not set")
        || armor_text.contains("Credential Guard disabled")
        || armor_text.contains("WITHOUT UEFI lock");
    matrix.push(MitreTechnique {
        technique_id: "T1003.001".to_string(),
        name: "OS Credential Dumping: LSASS Memory".to_string(),
        tactic: MitreTactic::CredentialAccess,
        exposed: ppl_gap,
        risk_weight: 0.95,
        finding: if ppl_gap {
            "LSASS memory protections (RunAsPPL / Credential Guard) absent or downgraded."
                .to_string()
        } else {
            "LSASS protected by RunAsPPL and/or Credential Guard UEFI lock.".to_string()
        },
    });

    // 2. T1548.002 - Abuse Elevation Control Mechanism: Bypass User Account Control
    let uac_gap = armor_text.contains("AlwaysInstallElevated: enabled")
        || surface_text.contains("AlwaysInstallElevated: enabled")
        || surface_text.contains("ConsentPromptBehaviorAdmin: 0");
    matrix.push(MitreTechnique {
        technique_id: "T1548.002".to_string(),
        name: "Abuse Elevation Control Mechanism: Bypass User Account Control".to_string(),
        tactic: MitreTactic::PrivilegeEscalation,
        exposed: uac_gap,
        risk_weight: 0.85,
        finding: if uac_gap {
            "AlwaysInstallElevated or permissive UAC consent policy permits trivial privilege escalation.".to_string()
        } else {
            "Standard UAC elevation prompt and installer policies enforced.".to_string()
        },
    });

    // 3. T1210 - Exploitation of Remote Services (SMBv1 / EternalBlue)
    let smb_gap = armor_text.contains("SMBv1: enabled");
    matrix.push(MitreTechnique {
        technique_id: "T1210".to_string(),
        name: "Exploitation of Remote Services (Legacy SMBv1)".to_string(),
        tactic: MitreTactic::LateralMovement,
        exposed: smb_gap,
        risk_weight: 0.90,
        finding: if smb_gap {
            "Legacy SMBv1 driver active; host vulnerable to remote code execution (EternalBlue/WannaCry).".to_string()
        } else {
            "SMBv1 deprecated/disabled.".to_string()
        },
    });

    // 4. T1562.001 - Impair Defenses: Disable Windows Event Logging / ETW Ti Blinding
    let log_gap = armor_text.contains("ScriptBlockLogging: disabled")
        || armor_text.contains("ScriptBlockLogging: not set")
        || armor_text.contains("Virtualization-Based Security (VBS) Disabled")
        || watchers_text.contains("SenseAuditSession Disabled")
        || watchers_text.contains("Circular Kernel Context Logger Disabled")
        || watchers_text.contains("DangerousScriptTracingEnabled is set to 0");
    matrix.push(MitreTechnique {
        technique_id: "T1562.001".to_string(),
        name: "Impair Defenses: Disable Event Logging or Suppress ETW Ti".to_string(),
        tactic: MitreTactic::DefenseEvasion,
        exposed: log_gap,
        risk_weight: 0.80,
        finding: if log_gap {
            "PowerShell script logging unconfigured, VBS disabled, or kernel ETW Threat-Intelligence sessions suppressed.".to_string()
        } else {
            "PowerShell Script Block Logging and kernel ETW Threat-Intelligence pipelines active.".to_string()
        },
    });

    // 5. T1068 - Exploitation for Privilege Escalation (BYOVD / Driver Blocklist)
    let byovd_gap = armor_text.contains("Driver Blocklist: disabled")
        || armor_text.contains("Driver Blocklist: not set")
        || armor_text.contains("Hypervisor-Enforced Code Integrity (HVCI) Disabled")
        || watchers_text.contains("Vulnerable driver service registered")
        || watchers_text.contains("Microsoft Vulnerable Driver Blocklist: Explicitly disabled");
    matrix.push(MitreTechnique {
        technique_id: "T1068".to_string(),
        name: "Exploitation for Privilege Escalation: Bring Your Own Vulnerable Driver (BYOVD)".to_string(),
        tactic: MitreTactic::PrivilegeEscalation,
        exposed: byovd_gap,
        risk_weight: 0.85,
        finding: if byovd_gap {
            "Microsoft Vulnerable Driver Blocklist disabled or vulnerable signed kernel drivers registered.".to_string()
        } else {
            "Microsoft Recommended Driver Blocklist active; no known BYOVD drivers detected.".to_string()
        },
    });

    // 6. T1218 - System Binary Proxy Execution (WDAC Whitelisting Bypass)
    let wdac_gap = armor_text.contains("WDAC Policy: No active application control")
        || armor_text.contains("CiPolicies\\Active directory not populated");
    matrix.push(MitreTechnique {
        technique_id: "T1218".to_string(),
        name: "System Binary Proxy Execution: Unrestricted Application Whitelisting".to_string(),
        tactic: MitreTactic::DefenseEvasion,
        exposed: wdac_gap,
        risk_weight: 0.75,
        finding: if wdac_gap {
            "Application whitelisting (WDAC) not strictly enforced; living-off-the-land binaries permitted.".to_string()
        } else {
            "Strict WDAC code integrity policy enforced.".to_string()
        },
    });

    // 7. T1055 - Process Injection: ROP / CET Shadow Stacks
    let cet_gap = armor_text
        .contains("CET / Shadow Stacks: MitigationOptions not explicitly defined")
        || armor_text.contains("CET / Shadow Stacks: System mitigation options set to 0");
    matrix.push(MitreTechnique {
        technique_id: "T1055".to_string(),
        name: "Process Injection & Memory Manipulation: Hardware CET Protection".to_string(),
        tactic: MitreTactic::PrivilegeEscalation,
        exposed: cet_gap,
        risk_weight: 0.65,
        finding: if cet_gap {
            "Hardware-enforced user shadow stacks (CET) unconfigured; ROP chains unmitigated at CPU level.".to_string()
        } else {
            "Hardware Shadow Stacks enforced.".to_string()
        },
    });

    // 8. T1021.001 - Remote Services: Remote Desktop Protocol Exposed
    let rdp_exposed = surface_text.contains(":3389") || surface_text.contains("RDP NLA: disabled");
    matrix.push(MitreTechnique {
        technique_id: "T1021.001".to_string(),
        name: "Remote Services: Remote Desktop Protocol (RDP Exposure)".to_string(),
        tactic: MitreTactic::LateralMovement,
        exposed: rdp_exposed,
        risk_weight: 0.85,
        finding: if rdp_exposed {
            "RDP listener active or Network Level Authentication (NLA) disabled.".to_string()
        } else {
            "RDP port unexposed or protected by Network Level Authentication.".to_string()
        },
    });

    // 9. T1056 - Input Capture / Process Hooking (Userland NTDLL Detours)
    let hooks_detected =
        watchers_text.contains("DETECTED") && watchers_text.contains("inline hook");
    matrix.push(MitreTechnique {
        technique_id: "T1056".to_string(),
        name: "Input Capture & Execution Interception: Userland API Inline Hooks".to_string(),
        tactic: MitreTactic::DefenseEvasion,
        exposed: hooks_detected,
        risk_weight: 0.70,
        finding: if hooks_detected {
            "Inline JMP/CALL hooks detected in system DLL stubs (monitoring/interception active)."
                .to_string()
        } else {
            "Clean NTDLL export preamble integrity verified.".to_string()
        },
    });

    // 10. T1542.001 - Pre-OS Boot: UEFI Secure Boot & DBX Integrity
    let uefi_gap = armor_text.contains("UEFI Secure Boot Disabled")
        || armor_text.contains("UEFI Secure Boot Not Enforced")
        || armor_text.contains("UEFI DBX Revocation Update Failed");
    matrix.push(MitreTechnique {
        technique_id: "T1542.001".to_string(),
        name: "Pre-OS Boot: UEFI Firmware & DBX Revocation Integrity".to_string(),
        tactic: MitreTactic::Persistence,
        exposed: uefi_gap,
        risk_weight: 0.90,
        finding: if uefi_gap {
            "Hardware Secure Boot disabled or outdated DBX revocation list permits pre-OS bootkits."
                .to_string()
        } else {
            "Hardware Secure Boot enforced and DBX revocation signatures active.".to_string()
        },
    });

    // 11. T1055.012 - Process Injection: Process Hollowing & Memory Mitigation
    let mem_gap = armor_text.contains("Kernel Memory Protection Mode Disabled")
        || armor_text.contains("Kernel Mitigation Options Disabled")
        || armor_text.contains("SEHOP) Disabled");
    matrix.push(MitreTechnique {
        technique_id: "T1055.012".to_string(),
        name: "Process Injection: Process Hollowing & Unbacked Memory Exploitation".to_string(),
        tactic: MitreTactic::PrivilegeEscalation,
        exposed: mem_gap,
        risk_weight: 0.80,
        finding: if mem_gap {
            "System memory protections (DEP/NX, ACG, SEHOP) unconfigured or disabled.".to_string()
        } else {
            "Hardware DEP and kernel memory protection policies enforced.".to_string()
        },
    });

    // 12. T1071 - Application Layer Protocol: C2 Network Protection & Flight Recorder
    let net_gap = surface_text.contains("EnableNetworkProtection=0")
        || surface_text.contains("Explicitly disabled (EnableNetworkProtection=0)")
        || surface_text.contains("Kernel network flight recorder explicitly disabled");
    matrix.push(MitreTechnique {
        technique_id: "T1071".to_string(),
        name: "Application Layer Protocol: Outbound C2 Network Telemetry & Protection".to_string(),
        tactic: MitreTactic::CommandAndControl,
        exposed: net_gap,
        risk_weight: 0.85,
        finding: if net_gap {
            "Defender Network Protection or kernel ETW flight recorder disabled; C2 beacons unfiltered.".to_string()
        } else {
            "Kernel network telemetry active and Defender Network Protection enabled.".to_string()
        },
    });

    // 13. T1600 - Weaken Encryption / Quantum-Vulnerable Classical Cryptography (PqcRadar)
    let pqc_gap = armor_text.contains("QUANTUM-VULNERABLE")
        || armor_text.contains("PQC-CAPABLE (DISABLED)")
        || armor_text.contains("Schannel PQC Hybrid Key Exchange Disabled")
        || armor_text.contains("OpenSSL Runtime Lacks Native PQC");
    matrix.push(MitreTechnique {
        technique_id: "T1600".to_string(),
        name: "Weaken Encryption: Quantum-Safe (PQC) & HNDL Exposure".to_string(),
        tactic: MitreTactic::DefenseEvasion,
        exposed: pqc_gap,
        risk_weight: 0.70,
        finding: if pqc_gap {
            "Post-quantum hybrid key exchange (ML-KEM / NIST FIPS 203) absent or disabled; host exposed to Harvest-Now-Decrypt-Later (HNDL).".to_string()
        } else {
            "NIST FIPS 203 (ML-KEM) hybrid key exchange and CNSA 2.0 crypto baselines active.".to_string()
        },
    });

    matrix
}

/// Calculates the Adversary Feasibility Index (AFI) for each MITRE ATT&CK tactic.
///
/// Returns a map of tactic name to risk index (0.0 = Impregnable / Heavily Defended, 1.0 = Highly Vulnerable).
pub fn calculate_adversary_feasibility(matrix: &[MitreTechnique]) -> HashMap<String, f32> {
    let mut tactic_totals: HashMap<MitreTactic, (f32, f32)> = HashMap::new();

    for tech in matrix {
        let entry = tactic_totals.entry(tech.tactic).or_insert((0.0, 0.0));
        entry.1 += tech.risk_weight; // Total possible
        if tech.exposed {
            entry.0 += tech.risk_weight; // Exposed weight
        }
    }

    let mut afi_map = HashMap::new();
    for (tactic, (exposed, total)) in tactic_totals {
        let score = if total > 0.0 {
            (exposed / total).clamp(0.0, 1.0)
        } else {
            0.0
        };
        afi_map.insert(tactic.display_name().to_string(), score);
    }

    afi_map
}

/// Generates semantic embedding text chunks optimized for local RAG / ZeroClaw neural ingestion.
pub fn generate_embedding_hints(snapshot: &Snapshot, matrix: &[MitreTechnique]) -> Vec<String> {
    let mut hints = Vec::new();

    hints.push(format!(
        "Host Security Posture: Overall Hardening Score is {:.1}%. Monitoring Scrutiny is {:.1}%.",
        snapshot.confidence_score * 100.0,
        snapshot.scrutiny_score * 100.0
    ));

    for tech in matrix {
        if tech.exposed {
            hints.push(format!(
                "Exposed Threat Surface [{} - {}]: {}. Tactic: {}.",
                tech.technique_id,
                tech.name,
                tech.finding,
                tech.tactic.display_name()
            ));
        }
    }

    hints.push(format!(
        "Defense Watcher Telemetry: {}",
        snapshot.watchers_summary
    ));
    hints.push(format!(
        "Platform Integrity Posture: {}",
        snapshot.armor_summary
    ));

    hints
}

/// Pocket-Brain v2 pre-vectorized RAG envelope schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PocketBrainEnvelopeV2 {
    pub schema: &'static str,
    pub engine: &'static str,
    pub version: &'static str,
    pub snapshot_id: String,
    pub timestamp: String,
    pub tactical_summary: String,
    pub afi_scores: HashMap<String, f32>,
    pub mitre_attack_matrix: Vec<MitreTechnique>,
    pub embedding_hints: Vec<String>,
    pub forensic_hash: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

/// Creates a complete `iris.pocket-brain.snapshot.v2` envelope.
pub fn create_pocket_brain_v2_envelope(
    snapshot: &Snapshot,
    nonce_hex: String,
    ciphertext_hex: String,
) -> PocketBrainEnvelopeV2 {
    let matrix = evaluate_mitre_matrix(snapshot);
    let afi = calculate_adversary_feasibility(&matrix);
    let embedding_hints = generate_embedding_hints(snapshot, &matrix);

    let mut hasher = Sha256::new();
    hasher.update(snapshot.armor_summary.as_bytes());
    hasher.update(snapshot.surface_summary.as_bytes());
    hasher.update(snapshot.watchers_summary.as_bytes());
    hasher.update(snapshot.vitals_summary.as_bytes());
    let forensic_hash = format!("{:x}", hasher.finalize());

    let snapshot_id = format!("crtx-{}", &forensic_hash[..16]);
    let timestamp = chrono::Local::now().to_rfc3339();

    let mut tactical_md = String::new();
    tactical_md.push_str("# CORTEX TACTICAL POSTURE ASSESSMENT\n\n");
    tactical_md.push_str(&format!("**Snapshot ID:** `{snapshot_id}`  \n"));
    tactical_md.push_str(&format!(
        "**Hardening Confidence:** {:.1}%  \n",
        snapshot.confidence_score * 100.0
    ));
    tactical_md.push_str(&format!(
        "**Watcher Scrutiny:** {:.1}%  \n\n",
        snapshot.scrutiny_score * 100.0
    ));
    tactical_md.push_str("### Adversary Feasibility Index (AFI)\n");
    for (tactic, score) in &afi {
        tactical_md.push_str(&format!("- **{tactic}:** {:.1}%\n", score * 100.0));
    }

    PocketBrainEnvelopeV2 {
        schema: "iris.pocket-brain.snapshot.v2",
        engine: "cortex",
        version: env!("CARGO_PKG_VERSION"),
        snapshot_id,
        timestamp,
        tactical_summary: tactical_md,
        afi_scores: afi,
        mitre_attack_matrix: matrix,
        embedding_hints,
        forensic_hash,
        nonce_hex,
        ciphertext_hex,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> Snapshot {
        Snapshot {
            watchers_summary: "No active security monitors".to_string(),
            armor_summary: "RunAsPPL: not enabled\nSMBv1: enabled\nScriptBlockLogging: disabled"
                .to_string(),
            surface_summary: "Listening: 0.0.0.0:3389".to_string(),
            vitals_summary: "CPU: 5%".to_string(),
            confidence_score: 0.35,
            scrutiny_score: 0.85,
        }
    }

    #[test]
    fn test_mitre_matrix_evaluation() {
        let snap = sample_snapshot();
        let matrix = evaluate_mitre_matrix(&snap);

        assert!(!matrix.is_empty());
        let lsass = matrix
            .iter()
            .find(|t| t.technique_id == "T1003.001")
            .unwrap();
        assert!(lsass.exposed);

        let smb = matrix.iter().find(|t| t.technique_id == "T1210").unwrap();
        assert!(smb.exposed);

        let rdp = matrix
            .iter()
            .find(|t| t.technique_id == "T1021.001")
            .unwrap();
        assert!(rdp.exposed);
    }

    #[test]
    fn test_adversary_feasibility_index() {
        let snap = sample_snapshot();
        let matrix = evaluate_mitre_matrix(&snap);
        let afi = calculate_adversary_feasibility(&matrix);

        assert!(afi.contains_key("Credential Access"));
        assert!(afi.contains_key("Lateral Movement"));
        assert!(*afi.get("Credential Access").unwrap() > 0.0);
    }

    #[test]
    fn test_pocket_brain_v2_envelope_generation() {
        let snap = sample_snapshot();
        let env = create_pocket_brain_v2_envelope(
            &snap,
            "00112233445566778899aabb".to_string(),
            "deadbeef".to_string(),
        );

        assert_eq!(env.schema, "iris.pocket-brain.snapshot.v2");
        assert_eq!(env.engine, "cortex");
        assert_eq!(env.version, env!("CARGO_PKG_VERSION"));
        assert!(
            env.tactical_summary
                .contains("CORTEX TACTICAL POSTURE ASSESSMENT")
        );
        assert!(!env.embedding_hints.is_empty());
        assert_eq!(env.nonce_hex, "00112233445566778899aabb");
        assert_eq!(env.ciphertext_hex, "deadbeef");
    }
}
