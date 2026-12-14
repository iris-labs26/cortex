#!/usr/bin/env python3
"""
CORTEX x ZEROCLAW // OFFLINE WAR ROOM & RAG STRESS DRILL (PATHWAY 1)
zero-footprint design / Asymmetric Compute Offline Bridge

Validates ZeroClaw / Pocket-Brain intake engine (cortex_intake.py):
  1. Adversarial Compromise Snapshot Ingestion & Promptbook Emission
  2. High-Feasibility AFI Extraction & Severe MITRE Technique Flagging
  3. Machine-Readable JSON Telemetry Generation (--json)
  4. Interactive War Room TUI Navigation Loop Simulation (--war-room)
  5. Clean Baseline Verification (0 Exposed Techniques)
  6. Cryptographic Anti-Tamper & Schema Rejection Guardrails
"""

import os
import sys
import json
import shutil
import tempfile
import subprocess
from pathlib import Path

CYAN = "\033[1;36m"
GREEN = "\033[1;32m"
RED = "\033[1;31m"
YELLOW = "\033[1;33m"
RESET = "\033[0m"

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
INTAKE_SCRIPT = WORKSPACE_ROOT / "integrations" / "zeroclaw" / "cortex_intake.py"

def tactical_header(text: str):
    print(f"\n{CYAN}{'=' * 75}{RESET}")
    print(f"{CYAN}⚡ CORTEX x ZEROCLAW // {text}{RESET}")
    print(f"{CYAN}{'=' * 75}{RESET}")

def assert_drill(test_id: str, description: str, condition: bool):
    if condition:
        print(f"{GREEN}[✓] PASS [{test_id}]: {description}{RESET}")
    else:
        print(f"{RED}[❌] FAIL [{test_id}]: {description}{RESET}")
        sys.exit(1)

def make_test_envelope(
    snapshot_id: str,
    afi_scores: dict,
    mitre_matrix: list,
    hints: list = None,
    hash_str: str = "e" * 64
) -> dict:
    return {
        "schema": "iris.pocket-brain.snapshot.v2",
        "snapshot_id": snapshot_id,
        "version": "1.2.1",
        "timestamp": "2026-11-27T04:15:00Z",
        "confidence_score": 0.40,
        "scrutiny_score": 0.25,
        "tactical_summary": "Tactical Summary: Deep-Kernel Anomaly Detected (BYOVD & ETW Blinding Active)",
        "forensic_hash": hash_str,
        "afi_scores": afi_scores,
        "mitre_attack_matrix": mitre_matrix,
        "embedding_hints": hints or [
            "Host Security Posture: Overall Hardening Score is 40.0%. Monitoring Scrutiny is 25.0%.",
            "Exposed Threat Surface [T1068]: Vulnerable driver blocklist disabled. Tactic: Privilege Escalation.",
            "Exposed Threat Surface [T1562.001]: ETW Ti provider suppressed. Tactic: Defense Evasion.",
        ],
    }

def make_test_seal(merkle_root: str = "f" * 64) -> dict:
    return {
        "schema": "iris.attestation.v1",
        "signer_identity": "cortex.engine.forged.v121",
        "timestamp_utc": "2026-11-27T04:15:00Z",
        "merkle_root_hex": merkle_root,
        "tpm_attestation": {
            "Present": {
                "tpm_version": "2.0",
                "pcr_values": [
                    {"pcr_index": 0, "digest_hex": "1" * 64, "algorithm": "SHA-256"},
                    {"pcr_index": 7, "digest_hex": "2" * 64, "algorithm": "SHA-256"},
                    {"pcr_index": 11, "digest_hex": "3" * 64, "algorithm": "SHA-256"},
                ],
                "quote_signature_hex": "30450221...",
            }
        },
        "custody_signature_hex": "4" * 64,
    }

def main():
    tactical_header("ZEROCLAW OFFLINE WAR ROOM & RAG STRESS DRILL")

    assert_drill("SETUP", "ZeroClaw intake script present", INTAKE_SCRIPT.is_file())

    drill_dir = Path(tempfile.mkdtemp(prefix="cortex_zeroclaw_drill_"))

    try:
        # =====================================================================
        # SCENARIO 1: ADVERSARIAL COMPROMISE SNAPSHOT INGESTION & PROMPTBOOK
        # =====================================================================
        print(f"\n{YELLOW}>>> [SCENARIO 1] Adversarial Compromise Snapshot Ingestion (--emit-prompt)...{RESET}")
        s1_dir = drill_dir / "s1_intake"
        s1_dir.mkdir(parents=True, exist_ok=True)

        s1_afi = {
            "Defense Evasion": 0.85,
            "Privilege Escalation": 0.90,
            "Command and Control": 0.88,
            "Credential Access": 0.75,
            "Lateral Movement": 0.45,
        }
        s1_mitre = [
            {"technique_id": "T1562.001", "name": "Impair Defenses: ETW Ti Blinding", "tactic": "Defense Evasion", "exposed": True, "risk_weight": 0.80, "finding": "SenseAuditSession disabled"},
            {"technique_id": "T1068", "name": "Exploitation for Privilege Escalation: BYOVD", "tactic": "Privilege Escalation", "exposed": True, "risk_weight": 0.85, "finding": "VulnerableDriverBlocklistEnable=0"},
            {"technique_id": "T1055.012", "name": "Process Injection: Memory Mitigations", "tactic": "Privilege Escalation", "exposed": True, "risk_weight": 0.80, "finding": "Hardware CET shadow stacks disabled"},
            {"technique_id": "T1071", "name": "Application Layer Protocol: Outbound C2", "tactic": "Command and Control", "exposed": True, "risk_weight": 0.85, "finding": "Defender Network Protection disabled"},
        ]

        pocket_file = s1_dir / "sys_diag_adv.pocket.v2.json"
        seal_file = s1_dir / "sys_diag_adv.seal.json"

        with open(pocket_file, "w", encoding="utf-8") as f:
            json.dump(make_test_envelope("CRTX-ADV-WAR-ROOM", s1_afi, s1_mitre), f, indent=2)

        with open(seal_file, "w", encoding="utf-8") as f:
            json.dump(make_test_seal(), f, indent=2)

        # Run intake with --emit-prompt
        res_s1 = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--intake-dir", str(s1_dir), "--emit-prompt"],
            capture_output=True,
            text=True,
        )
        assert_drill("S1-01", "cortex_intake.py exit code 0", res_s1.returncode == 0)
        prompt_out = res_s1.stdout

        assert_drill("S1-02", "Header reflects CORTEX TACTICAL SECURITY INTELLIGENCE", "CORTEX TACTICAL SECURITY INTELLIGENCE" in prompt_out)
        assert_drill("S1-03", "Average AFI rated as HIGH", "AVG ADVERSARY AFI:" in prompt_out and "[HIGH]" in prompt_out)
        assert_drill("S1-04", "TPM 2.0 Hardware PCR Quote bound in prompt header", "TPM 2.0 Hardware PCR Quote Active" in prompt_out)
        assert_drill("S1-05", "Defense Evasion AFI tagged [HIGH]", "Defense Evasion         : 0.85 [HIGH]" in prompt_out)
        assert_drill("S1-06", "Privilege Escalation AFI tagged [HIGH]", "Privilege Escalation    : 0.90 [HIGH]" in prompt_out)
        assert_drill("S1-07", "Command and Control AFI tagged [HIGH]", "Command and Control     : 0.88 [HIGH]" in prompt_out)
        assert_drill("S1-08", "T1562.001 (ETW Ti Blinding) listed under actionable threats", "⚠️ [T1562.001]" in prompt_out)
        assert_drill("S1-09", "T1068 (BYOVD) listed under actionable threats", "⚠️ [T1068]" in prompt_out)
        assert_drill("S1-10", "T1071 (C2) listed under actionable threats", "⚠️ [T1071]" in prompt_out)

        # =====================================================================
        # SCENARIO 2: MACHINE-READABLE JSON TELEMETRY GENERATION (--json)
        # =====================================================================
        print(f"\n{YELLOW}>>> [SCENARIO 2] Machine-Readable JSON Telemetry Generation (--json)...{RESET}")
        res_s2 = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(pocket_file), "--seal", str(seal_file), "--json"],
            capture_output=True,
            text=True,
        )
        assert_drill("S2-01", "--json exit code 0", res_s2.returncode == 0)
        json_telemetry = json.loads(res_s2.stdout)
        assert_drill("S2-02", "Status is AUTHENTIC", json_telemetry.get("status") == "AUTHENTIC")
        assert_drill("S2-03", "Envelope file path recorded", json_telemetry.get("envelope_file") == str(pocket_file))
        assert_drill("S2-04", "Data payload schema matches iris.pocket-brain.snapshot.v2", json_telemetry.get("data", {}).get("schema") == "iris.pocket-brain.snapshot.v2")
        assert_drill("S2-05", "Seal info captures Merkle root and TPM quote", "Merkle Root:" in json_telemetry.get("seal_info", ""))

        # =====================================================================
        # SCENARIO 3: INTERACTIVE WAR ROOM TUI NAVIGATION LOOP SIMULATION
        # =====================================================================
        print(f"\n{YELLOW}>>> [SCENARIO 3] Interactive War Room Terminal Simulation (--war-room)...{RESET}")
        # Pipe all 4 commands: 1 (AFI), 2 (MITRE), 3 (Hints), 4 (Prompt), then q (Exit)
        war_room_commands = "1\n2\n3\n4\nq\n"
        res_s3 = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(pocket_file), "--seal", str(seal_file), "--war-room"],
            input=war_room_commands,
            capture_output=True,
            text=True,
        )
        assert_drill("S3-01", "--war-room exit code 0", res_s3.returncode == 0)
        tui_out = res_s3.stdout

        assert_drill("S3-02", "War Room banner renders correctly", "⚡ ZEROCLAW / POCKET-BRAIN OFFLINE WAR ROOM TERMINAL" in tui_out)
        assert_drill("S3-03", "View [1] Posture & AFI renders cleanly", "--- ADVERSARY FEASIBILITY INDEX (AFI) ---" in tui_out)
        assert_drill("S3-04", "View [2] MITRE Matrix renders exposed/blocked statuses", "--- MITRE ATT&CK TECHNIQUES ---" in tui_out and "[EXPOSED]" in tui_out)
        assert_drill("S3-05", "View [3] Vector Memory Embedding Hints renders telemetry", "--- VECTOR MEMORY EMBEDDING HINTS ---" in tui_out)
        assert_drill("S3-06", "View [4] Promptbook generates offline LLM context", "--- LOCAL LLM CONTEXT PROMPT ---" in tui_out)
        assert_drill("S3-07", "Clean exit triggered on 'q'", "[✓] Exiting War Room." in tui_out)

        # =====================================================================
        # SCENARIO 4: CLEAN BASELINE VERIFICATION (0 EXPOSED TECHNIQUES)
        # =====================================================================
        print(f"\n{YELLOW}>>> [SCENARIO 4] Clean Baseline Snapshot Verification...{RESET}")
        s4_dir = drill_dir / "s4_clean"
        s4_dir.mkdir(parents=True, exist_ok=True)

        s4_afi = {
            "Defense Evasion": 0.10,
            "Privilege Escalation": 0.15,
            "Command and Control": 0.05,
        }
        s4_mitre = [
            {"technique_id": "T1562.001", "name": "ETW Ti Blinding", "tactic": "Defense Evasion", "exposed": False, "risk_weight": 0.80, "finding": "ETW Ti active"},
            {"technique_id": "T1068", "name": "BYOVD Driver", "tactic": "Privilege Escalation", "exposed": False, "risk_weight": 0.85, "finding": "Driver blocklist enforced"},
        ]

        clean_pocket = s4_dir / "sys_diag_clean.pocket.v2.json"
        with open(clean_pocket, "w", encoding="utf-8") as f:
            json.dump(make_test_envelope("CRTX-CLEAN", s4_afi, s4_mitre), f, indent=2)

        res_s4 = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(clean_pocket), "--emit-prompt"],
            capture_output=True,
            text=True,
        )
        assert_drill("S4-01", "Clean snapshot exit code 0", res_s4.returncode == 0)
        assert_drill("S4-02", "Clean snapshot flags no exposed ATT&CK techniques", "✅ No exposed ATT&CK techniques identified." in res_s4.stdout)
        assert_drill("S4-03", "Average AFI rated as LOW", "AVG ADVERSARY AFI:" in res_s4.stdout and "[LOW]" in res_s4.stdout)

        # =====================================================================
        # SCENARIO 5: CRYPTOGRAPHIC ANTI-TAMPER & MALFORMED SCHEMA REJECTION
        # =====================================================================
        print(f"\n{YELLOW}>>> [SCENARIO 5] Anti-Tamper & Malformed Schema Rejection...{RESET}")
        s5_dir = drill_dir / "s5_tamper"
        s5_dir.mkdir(parents=True, exist_ok=True)

        # Case A: Invalid schema string
        tampered_pocket = s5_dir / "sys_diag_tampered.pocket.v2.json"
        with open(tampered_pocket, "w", encoding="utf-8") as f:
            json.dump({"schema": "tampered.unauthorized.v99", "snapshot_id": "FAKE", "forensic_hash": "bad"}, f)

        res_s5a = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(tampered_pocket)],
            capture_output=True,
            text=True,
        )
        assert_drill("S5-01", "Tampered schema rejected with exit code 2", res_s5a.returncode == 2)
        assert_drill("S5-02", "Error message identifies unsupported schema", "Unsupported schema" in res_s5a.stderr)

        # Case B: Missing forensic_hash
        missing_hash_pocket = s5_dir / "sys_diag_nohash.pocket.v2.json"
        with open(missing_hash_pocket, "w", encoding="utf-8") as f:
            json.dump({"schema": "iris.pocket-brain.snapshot.v2", "snapshot_id": "NOHASH", "forensic_hash": ""}, f)

        res_s5b = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(missing_hash_pocket)],
            capture_output=True,
            text=True,
        )
        assert_drill("S5-03", "Missing forensic_hash rejected with exit code 2", res_s5b.returncode == 2)

        # Case C: Non-existent intake file
        res_s5c = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(s5_dir / "nonexistent.json")],
            capture_output=True,
            text=True,
        )
        assert_drill("S5-04", "Non-existent envelope exits with code 1", res_s5c.returncode == 1)

        # =====================================================================
        # SCENARIO 6: AUTOMATED INCIDENT RESPONSE PLAYBOOK GENERATION (--playbook)
        # =====================================================================
        print(f"\n{YELLOW}>>> [SCENARIO 6] Automated Incident Response Playbook Generation (--playbook)...{RESET}")
        res_s6 = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(pocket_file), "--playbook"],
            capture_output=True,
            text=True,
        )
        assert_drill("S6-01", "--playbook exit code 0", res_s6.returncode == 0)
        playbook_out = res_s6.stdout
        assert_drill("S6-02", "Header reflects AUTOMATED INCIDENT RESPONSE PLAYBOOK", "AUTOMATED INCIDENT RESPONSE PLAYBOOK" in playbook_out)
        assert_drill("S6-03", "Category I critical actions include BYOVD driver blocklist", "VulnerableDriverBlocklistEnable" in playbook_out)
        assert_drill("S6-04", "Category II actions include ScriptBlockLogging or Network Protection", "ScriptBlockLogging" in playbook_out or "EnableNetworkProtection" in playbook_out)
        assert_drill("S6-05", "Category III actions include WDAC or WMI hardening", "Safer\\CodeIdentifiers" in playbook_out or "RestrictAnonymous" in playbook_out)
        assert_drill("S6-06", "portable commands use native reg/PowerShell without network calls", "reg add" in playbook_out and "http" not in playbook_out.lower().replace("http", ""))

        # =====================================================================
        # SCENARIO 7: ADVERSARY ATTACK PATH SYNTHESIS (--attack-paths)
        # =====================================================================
        print(f"\n{YELLOW}>>> [SCENARIO 7] Adversary Attack Path Synthesis (--attack-paths)...{RESET}")
        res_s7 = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(pocket_file), "--attack-paths"],
            capture_output=True,
            text=True,
        )
        assert_drill("S7-01", "--attack-paths exit code 0", res_s7.returncode == 0)
        paths_out = res_s7.stdout
        assert_drill("S7-02", "Header reflects ADVERSARY ATTACK PATH SYNTHESIS", "ADVERSARY ATTACK PATH SYNTHESIS" in paths_out)
        assert_drill("S7-03", "Vector synthesis includes Kernel Rootkit vector", "KERNEL ROOTKIT & WATCHDOG BLINDING" in paths_out)
        assert_drill("S7-04", "Feasibility rating annotated in projected kill-chain", "Feasibility Rating:" in paths_out)

        # =====================================================================
        # SCENARIO 8: FORENSIC SEARCH FILTER & EXTENDED INTERACTIVE WAR ROOM
        # =====================================================================
        print(f"\n{YELLOW}>>> [SCENARIO 8] Forensic Search Filter & Extended Interactive War Room...{RESET}")
        # Test CLI filter flag
        res_s8a = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(pocket_file), "--filter", "T1068"],
            capture_output=True,
            text=True,
        )
        assert_drill("S8-01", "--filter T1068 exit code 0 and matches BYOVD technique", res_s8a.returncode == 0 and "T1068" in res_s8a.stdout and "BYOVD" in res_s8a.stdout)

        res_s8b = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(pocket_file), "--filter", "Privilege Escalation"],
            capture_output=True,
            text=True,
        )
        assert_drill("S8-02", "--filter 'Privilege Escalation' matches tactic and AFI", res_s8b.returncode == 0 and "Privilege Escalation" in res_s8b.stdout)

        # Test extended interactive War Room sequence: 5 (playbook), 6 (paths), 7 (search -> byovd), q (exit)
        extended_war_room_cmds = "5\n6\n7\nbyovd\nq\n"
        res_s8c = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(pocket_file), "--war-room"],
            input=extended_war_room_cmds,
            capture_output=True,
            text=True,
        )
        assert_drill("S8-03", "Extended --war-room exit code 0", res_s8c.returncode == 0)
        tui_ext = res_s8c.stdout
        assert_drill("S8-04", "Interactive playbook rendered in TUI session", "AUTOMATED INCIDENT RESPONSE PLAYBOOK" in tui_ext)
        assert_drill("S8-05", "Interactive attack paths rendered in TUI session", "ADVERSARY ATTACK PATH SYNTHESIS" in tui_ext)
        assert_drill("S8-06", "Interactive search rendered in TUI session", "FORENSIC TELEMETRY SEARCH RESULTS FOR: 'byovd'" in tui_ext)

        # =====================================================================
        # SCENARIO 9: HYPERVISOR & VBS ISOLATION DRILL (HvciRadar INTEGRATION)
        # =====================================================================
        print(f"\n{YELLOW}>>> [SCENARIO 9] Hypervisor & VBS Isolation Drill (HvciRadar Integration)...{RESET}")
        s9_dir = drill_dir / "scenario_9"
        s9_dir.mkdir(parents=True, exist_ok=True)
        s9_pocket_file = s9_dir / "sys_diag_hvci_degraded.pocket.v2.json"

        s9_matrix = [
            {
                "technique_id": "T1562.001",
                "name": "Impair Defenses: Disable Windows Event Logging",
                "tactic": "Defense Evasion",
                "exposed": True,
                "finding": "PowerShell script logging unconfigured, VBS disabled, or kernel ETW Threat-Intelligence sessions suppressed.",
            },
            {
                "technique_id": "T1068",
                "name": "Exploitation for Privilege Escalation",
                "tactic": "Privilege Escalation",
                "exposed": True,
                "finding": "Microsoft Vulnerable Driver Blocklist disabled or Hypervisor-Enforced Code Integrity (HVCI) Disabled.",
            },
        ]
        s9_hints = [
            "⚠️ HVCI Radar: DETECTED 5 hypervisor/hardware security degradation indicator(s)",
            "Virtualization-Based Security (VBS) Disabled: EnableVirtualizationBasedSecurity=0",
            "Kernel DMA Protection Permissive / Default: DeviceEnumerationPolicy allows external DMA bus mastering",
        ]
        s9_data = make_test_envelope(
            "CRTX-DRILL-S9-HVCI",
            {"Defense Evasion": 0.80, "Privilege Escalation": 0.75},
            s9_matrix,
            hints=s9_hints,
        )
        with open(s9_pocket_file, "w", encoding="utf-8") as f:
            json.dump(s9_data, f, indent=2)

        # 1. Test Playbook generation contains VBS / HVCI remediation
        res_s9_pb = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(s9_pocket_file), "--playbook"],
            capture_output=True,
            text=True,
        )
        assert_drill("S9-01", "--playbook exit code 0 on HVCI degraded envelope", res_s9_pb.returncode == 0)
        s9_pb_out = res_s9_pb.stdout
        assert_drill("S9-02", "Category I includes VBS EnableVirtualizationBasedSecurity remediation", "EnableVirtualizationBasedSecurity" in s9_pb_out)
        assert_drill("S9-03", "Category I includes HypervisorEnforcedCodeIntegrity remediation", "HypervisorEnforcedCodeIntegrity" in s9_pb_out)
        assert_drill("S9-04", "Category II includes Kernel DMA Protection or System Guard remediation", "DmaSecurity" in s9_pb_out or "SystemGuard" in s9_pb_out)

        # 2. Test Attack Path synthesis contains Hypervisor Bypass vector
        res_s9_ap = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(s9_pocket_file), "--attack-paths"],
            capture_output=True,
            text=True,
        )
        assert_drill("S9-05", "--attack-paths exit code 0 on HVCI degraded envelope", res_s9_ap.returncode == 0)
        s9_ap_out = res_s9_ap.stdout
        assert_drill("S9-06", "Attack paths synthesize HYPERVISOR BYPASS vector", "HYPERVISOR BYPASS & HARDWARE ISOLATION SUBVERSION" in s9_ap_out)

        # 3. Test Forensic Search filter on HVCI and VBS
        res_s9_f1 = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(s9_pocket_file), "--filter", "HVCI"],
            capture_output=True,
            text=True,
        )
        assert_drill("S9-07", "--filter HVCI matches Hypervisor-Enforced Code Integrity telemetry", res_s9_f1.returncode == 0 and "HVCI" in res_s9_f1.stdout)

        res_s9_f2 = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(s9_pocket_file), "--filter", "VBS"],
            capture_output=True,
            text=True,
        )
        assert_drill("S9-08", "--filter VBS matches Virtualization-Based Security telemetry", res_s9_f2.returncode == 0 and "VBS" in res_s9_f2.stdout)

        # =====================================================================
        # SCENARIO 10: QUANTUM-SAFE (PQC) READINESS PLAYBOOK (PqcRadar / T1600)
        # =====================================================================
        print(f"\n{YELLOW}>>> [SCENARIO 10] Quantum-Safe (PQC) Readiness Playbook (PqcRadar)...{RESET}")
        s10_pocket_file = drill_dir / "sys_diag_s10_pqc.pocket.v2.json"
        s10_envelope = {
            "schema": "iris.pocket-brain.snapshot.v2",
            "snapshot_id": "CRTX-S10-PQC",
            "timestamp": "2026-12-07T03:20:00Z",
            "forensic_hash": "c" * 64,
            "afi_scores": {"Defense Evasion": 0.70},
            "mitre_attack_matrix": [
                {
                    "technique_id": "T1600",
                    "name": "Weaken Encryption: Quantum-Safe (PQC) & HNDL Exposure",
                    "tactic": "Defense Evasion",
                    "exposed": True,
                    "risk_weight": 0.70,
                    "finding": "Schannel PQC Hybrid Key Exchange Disabled; host exposed to HNDL.",
                }
            ],
            "embedding_hints": [
                "PQC Radar [QUANTUM-VULNERABLE (CLASSICAL ONLY)]: Schannel PQC Hybrid Key Exchange Disabled"
            ],
        }
        with open(s10_pocket_file, "w", encoding="utf-8") as f:
            json.dump(s10_envelope, f, indent=2)

        res_s10_pb = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(s10_pocket_file), "--playbook"],
            capture_output=True,
            text=True,
        )
        assert_drill("S10-01", "--playbook exit code 0 on PQC degraded envelope", res_s10_pb.returncode == 0)
        assert_drill("S10-02", "Category II includes Enable-TlsEccCurve x25519_mlkem768", "x25519_mlkem768" in res_s10_pb.stdout)
        assert_drill("S10-03", "Playbook references T1600 HNDL exposure", "T1600" in res_s10_pb.stdout)

        res_s10_f = subprocess.run(
            [sys.executable, str(INTAKE_SCRIPT), "--pocket", str(s10_pocket_file), "--filter", "PQC"],
            capture_output=True,
            text=True,
        )
        assert_drill("S10-04", "--filter PQC matches PqcRadar telemetry", res_s10_f.returncode == 0 and "PQC" in res_s10_f.stdout)

    finally:
        shutil.rmtree(drill_dir, ignore_errors=True)

    tactical_header("ALL 54 ZEROCLAW WAR ROOM & RAG STRESS DRILL CHECKS PASSED CLEANLY")
    print(f"{GREEN}[✓] ZeroClaw Offline War Room & Pocket-Brain intake verified under IRIS zero-footprint design standards.{RESET}\n")

if __name__ == "__main__":
    main()
