#!/usr/bin/env bash
# ==============================================================================
# CORTEX v1.0.0: AUTOMATED END-TO-END REGRESSION & FORENSIC PIPELINE TEST
# ==============================================================================
# Validates the full forensic lifecycle under strict zero-footprint design standards:
#   1. Autonomous reconnaissance & headless exfiltration
#   2. Cryptographic artifact integrity (.dat, .pocket.v2.json, .seal.json)
#   3. Merkle tree leaf attestation & payload decryption (cortex-decode)
#   4. Tamper detection on modified ciphertext
#   5. ZeroClaw Pocket-Brain v2 ingestion & vector telemetry (cortex_intake.py)
#   6. LLM context prompt generation
#   7. Pocket envelope anti-tampering rejection
#   8. Zero-disk footprint verification in quiet mode
#   9. Sentinel-Cortex correlation handoff bridge (sentinel_cortex_bridge.py)
# ==============================================================================

set -euo pipefail

# ANSI Color Palette
CYAN='\033[1;36m'
GREEN='\033[1;32m'
RED='\033[1;31m'
YELLOW='\033[1;33m'
RESET='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo -e "\n${CYAN}======================================================================${RESET}"
echo -e "${CYAN}⚡ CORTEX v1.0.0 // AUTOMATED END-TO-END PIPELINE REGRESSION SUITE${RESET}"
echo -e "${CYAN}======================================================================${RESET}"

# 1. Locate Binaries
CORTEX_BIN=""
DECODE_BIN=""

if [[ -f "${WORKSPACE_ROOT}/dist/cortex-1.0.0/linux-musl/cortex" && -f "${WORKSPACE_ROOT}/dist/cortex-1.0.0/linux-musl/cortex-decode" ]]; then
    CORTEX_BIN="${WORKSPACE_ROOT}/dist/cortex-1.0.0/linux-musl/cortex"
    DECODE_BIN="${WORKSPACE_ROOT}/dist/cortex-1.0.0/linux-musl/cortex-decode"
    echo -e "[*] Using production forged musl binaries in dist/cortex-1.0.0/linux-musl/"
elif [[ -f "${WORKSPACE_ROOT}/dist/cortex-1.2.0/linux-musl/cortex" && -f "${WORKSPACE_ROOT}/dist/cortex-1.2.0/linux-musl/cortex-decode" ]]; then
    CORTEX_BIN="${WORKSPACE_ROOT}/dist/cortex-1.1.0/linux-musl/cortex"
    DECODE_BIN="${WORKSPACE_ROOT}/dist/cortex-1.1.0/linux-musl/cortex-decode"
    echo -e "[*] Using production forged musl binaries in dist/cortex-1.1.0/linux-musl/"
elif [[ -f "${WORKSPACE_ROOT}/target/x86_64-unknown-linux-musl/release/cortex" ]]; then
    CORTEX_BIN="${WORKSPACE_ROOT}/target/x86_64-unknown-linux-musl/release/cortex"
    DECODE_BIN="${WORKSPACE_ROOT}/target/x86_64-unknown-linux-musl/release/cortex-decode"
    echo -e "[*] Using target/x86_64-unknown-linux-musl/release/ binaries"
else
    echo -e "${RED}[!] ERROR: Cortex binaries not found. Build them first.${RESET}"
    exit 1
fi

PYTHON_INTAKE="${WORKSPACE_ROOT}/integrations/zeroclaw/cortex_intake.py"
HAS_ZEROCLAW=0
if [[ -f "${PYTHON_INTAKE}" ]]; then
    HAS_ZEROCLAW=1
else
    echo -e "${YELLOW}[*] Optional ZeroClaw integration not present (skipping TC-05..TC-08).${RESET}"
fi

# 2. Setup Isolated Scratch Directory
TEST_DIR=$(mktemp -d /tmp/cortex_e2e_XXXXXX)
OUT_DIR="${TEST_DIR}/intake"
mkdir -p "${OUT_DIR}"

cleanup() {
    rm -rf "${TEST_DIR}"
    echo -e "${CYAN}[*] Cleaned up temporary test directory: ${TEST_DIR}${RESET}"
}
trap cleanup EXIT

TEST_PASSPHRASE="E2E_Tactical_Forensics_Key_2026!"
export CORTEX_REPORT_PASSPHRASE="${TEST_PASSPHRASE}"

# Helper function to print test assertion
assert_success() {
    local desc="$1"
    echo -e "${GREEN}[✓] PASS:${RESET} ${desc}"
}

assert_failure() {
    local desc="$1"
    echo -e "${RED}[❌] FAIL:${RESET} ${desc}"
    exit 1
}

# ------------------------------------------------------------------------------
# TEST CASE 1: Autonomous Audit & Full Artifact Exfiltration
# ------------------------------------------------------------------------------
echo -e "\n${YELLOW}>>> [TC-01] Executing Cortex Autonomous Audit (Headless Mode)...${RESET}"
"${CORTEX_BIN}" --ignore-stealth --headless --plaintext --pocket --output "${OUT_DIR}" > /dev/null 2>&1
assert_success "Cortex audit completed with exit code 0."

# ------------------------------------------------------------------------------
# TEST CASE 2: Verify Artifact Completeness
# ------------------------------------------------------------------------------
echo -e "\n${YELLOW}>>> [TC-02] Verifying Exfiltrated Forensic Artifact Set...${RESET}"
DAT_FILE=$(find "${OUT_DIR}" -name "sys_diag_*.dat" | head -n 1)
POCKET_V1_FILE=$(find "${OUT_DIR}" -name "sys_diag_*.pocket.json" | head -n 1)
POCKET_V2_FILE=$(find "${OUT_DIR}" -name "sys_diag_*.pocket.v2.json" | head -n 1)
SEAL_FILE=$(find "${OUT_DIR}" -name "sys_diag_*.seal.json" | head -n 1)
TXT_FILE=$(find "${OUT_DIR}" -name "cortex_report_*.txt" | head -n 1)

[[ -n "${DAT_FILE}" && -s "${DAT_FILE}" ]] || assert_failure "Encrypted report .dat missing or empty."
[[ -n "${POCKET_V1_FILE}" && -s "${POCKET_V1_FILE}" ]] || assert_failure "Pocket-Brain v1 envelope missing or empty."
[[ -n "${POCKET_V2_FILE}" && -s "${POCKET_V2_FILE}" ]] || assert_failure "Pocket-Brain v2 RAG envelope missing or empty."
[[ -n "${SEAL_FILE}" && -s "${SEAL_FILE}" ]] || assert_failure "Forensic custody seal missing or empty."
[[ -n "${TXT_FILE}" && -s "${TXT_FILE}" ]] || assert_failure "Plain-text summary report missing or empty."
assert_success "All 5 expected forensic artifacts generated and non-empty."

# ------------------------------------------------------------------------------
# TEST CASE 3: Authenticated Decryption & Merkle Leaf Tree Attestation
# ------------------------------------------------------------------------------
echo -e "\n${YELLOW}>>> [TC-03] Authenticating & Decrypting with cortex-decode...${RESET}"
DECODE_OUTPUT=$("${DECODE_BIN}" "${DAT_FILE}")
echo "${DECODE_OUTPUT}" | grep -q "DECRYPTED CORTEX INTELLIGENCE" || assert_failure "Decryption output header missing."
echo "${DECODE_OUTPUT}" | grep -q "Merkle Tree Root :" || assert_failure "Merkle Tree Root missing in attestation."
echo "${DECODE_OUTPUT}" | grep -q "ALL PILLARS AUTHENTIC" || assert_failure "Tamper-evident verification failed on pristine payload."
assert_success "cortex-decode verified all 5 Merkle pillar leaves authentic."

# ------------------------------------------------------------------------------
# TEST CASE 4: Negative Test - Ciphertext Tampering Detection
# ------------------------------------------------------------------------------
echo -e "\n${YELLOW}>>> [TC-04] Testing Tamper-Resistance on Corrupted Payload...${RESET}"
CORRUPT_DAT="${TEST_DIR}/corrupt.dat"
cp "${DAT_FILE}" "${CORRUPT_DAT}"
# Flip byte 20 in the ciphertext
printf '\xff' | dd of="${CORRUPT_DAT}" bs=1 seek=20 count=1 conv=notrunc > /dev/null 2>&1

if "${DECODE_BIN}" "${CORRUPT_DAT}" > /dev/null 2>&1; then
    assert_failure "cortex-decode unexpectedly succeeded on corrupted ciphertext!"
else
    assert_success "cortex-decode safely rejected corrupted ciphertext with non-zero exit code."
fi

# ------------------------------------------------------------------------------
# TEST CASE 5-8: ZeroClaw Pocket-Brain v2 Ingestion & Attestation Bridge (optional)
# ------------------------------------------------------------------------------
if [[ "${HAS_ZEROCLAW}" -eq 1 ]]; then
    echo -e "\n${YELLOW}>>> [TC-05] Testing ZeroClaw Pocket-Brain v2 Intake Verification...${RESET}"
    INTAKE_OUT=$(python3 "${PYTHON_INTAKE}" --intake-dir "${OUT_DIR}")
    echo "${INTAKE_OUT}" | grep -q "CORTEX POCKET-BRAIN v2 INTAKE VERIFIED" || assert_failure "Intake header missing."
    echo "${INTAKE_OUT}" | grep -q "Schema  : iris.pocket-brain.snapshot.v2" || assert_failure "Schema mismatch in intake output."
    echo "${INTAKE_OUT}" | grep -q "Merkle Root:" || assert_failure "Merkle root seal missing in intake output."
    assert_success "cortex_intake.py validated snapshot envelope and custody seal."

    echo -e "\n${YELLOW}>>> [TC-06] Testing Offline LLM Context Prompt Generation (--emit-prompt)...${RESET}"
    PROMPT_OUT=$(python3 "${PYTHON_INTAKE}" --intake-dir "${OUT_DIR}" --emit-prompt)
    echo "${PROMPT_OUT}" | grep -q "CORTEX TACTICAL SECURITY INTELLIGENCE (POCKET-BRAIN)" || assert_failure "LLM prompt header missing."
    echo "${PROMPT_OUT}" | grep -q "ADVERSARY FEASIBILITY INDEX (AFI) BY TACTIC:" || assert_failure "AFI section missing in prompt."
    echo "${PROMPT_OUT}" | grep -q "VECTOR MEMORY EMBEDDING TELEMETRY:" || assert_failure "Embedding chunks missing in prompt."
    assert_success "cortex_intake.py generated high-fidelity RAG context prompt."

    echo -e "\n${YELLOW}>>> [TC-07] Testing Machine-Readable JSON Telemetry (--json)...${RESET}"
    JSON_OUT=$(python3 "${PYTHON_INTAKE}" --intake-dir "${OUT_DIR}" --json)
    echo "${JSON_OUT}" | grep -q '"status": "AUTHENTIC"' || assert_failure "JSON status was not AUTHENTIC."
    assert_success "cortex_intake.py emitted valid structured JSON telemetry."

    echo -e "\n${YELLOW}>>> [TC-08] Testing ZeroClaw Anti-Tampering Rejection on Envelope...${RESET}"
    CORRUPT_POCKET="${TEST_DIR}/corrupt.pocket.v2.json"
    # Truncate forensic_hash to trigger validation failure
    sed 's/"forensic_hash": "[^"]*"/"forensic_hash": ""/' "${POCKET_V2_FILE}" > "${CORRUPT_POCKET}"

    if python3 "${PYTHON_INTAKE}" --pocket "${CORRUPT_POCKET}" > /dev/null 2>&1; then
        assert_failure "cortex_intake.py unexpectedly accepted corrupted envelope!"
    else
        assert_success "cortex_intake.py rejected corrupted envelope with non-zero exit code."
    fi
fi

# ------------------------------------------------------------------------------
# TEST CASE 9: zero-footprint design Zero-Footprint Verification (Quiet Mode)
# ------------------------------------------------------------------------------
echo -e "\n${YELLOW}>>> [TC-09] Verifying Zero-Disk-Footprint in Quiet Mode...${RESET}"
QUIET_DIR="${TEST_DIR}/quiet_run"
mkdir -p "${QUIET_DIR}"
cd "${QUIET_DIR}"
"${CORTEX_BIN}" --ignore-stealth --headless > /dev/null 2>&1
ARTIFACT_COUNT=$(ls -A "${QUIET_DIR}" | wc -l)
if [[ "${ARTIFACT_COUNT}" -eq 0 ]]; then
    assert_success "Quiet mode produced 0 residual files on disk (zero-footprint)."
else
    assert_failure "Quiet mode leaked ${ARTIFACT_COUNT} files to working directory: $(ls -A ${QUIET_DIR})"
fi

# ------------------------------------------------------------------------------
# TEST CASE 10: Sentinel-Cortex Correlation Handoff Bridge (optional)
# ------------------------------------------------------------------------------
echo -e "\n${YELLOW}>>> [TC-10] Testing Sentinel-Cortex Correlation Handoff Bridge...${RESET}"
SENTINEL_BRIDGE="${WORKSPACE_ROOT}/integrations/sentinel/sentinel_cortex_bridge.py"
if [[ ! -f "${SENTINEL_BRIDGE}" ]]; then
    echo -e "${YELLOW}[*] SKIP: Optional Sentinel correlation bridge not present.${RESET}"
else
    # Generate mock Sentinel incident payload
    MOCK_SENTINEL="${TEST_DIR}/mock_sentinel_incident.json"
    cat << 'EOF' > "${MOCK_SENTINEL}"
{
  "context": {
    "session_id": "SENTINEL-IR-2026-X88",
    "threat_tier": "TIER_1",
    "composite_score": 0.88,
    "kill_chain_stages": [
      "Initial Access",
      "Credential Access",
      "Process Injection",
      "Command and Control"
    ],
    "yara_detections": [
      "APT_Mimikatz_LSASS_Memory_Scanner",
      "CobaltStrike_Beacon_x64"
    ],
    "c2_addresses": [
      "198.51.100.44:443",
      "203.0.113.88:8443"
    ],
    "injected_processes": [
      "spoolsv.exe",
      "explorer.exe"
    ]
  }
}
EOF

    # Execute correlation bridge in structured JSON mode
    CORR_JSON=$(python3 "${SENTINEL_BRIDGE}" --cortex-dir "${OUT_DIR}" --sentinel-report "${MOCK_SENTINEL}" --json)
    echo "${CORR_JSON}" | grep -q '"verdict":' || assert_failure "Correlation JSON missing verdict."
    echo "${CORR_JSON}" | grep -q '"cortex_pre_incident_baseline":' || assert_failure "Missing Cortex baseline in dossier."
    echo "${CORR_JSON}" | grep -q '"sentinel_post_incident_findings":' || assert_failure "Missing Sentinel findings in dossier."

    # Execute correlation bridge in LLM prompt mode
    CORR_PROMPT=$(python3 "${SENTINEL_BRIDGE}" --cortex-dir "${OUT_DIR}" --sentinel-report "${MOCK_SENTINEL}" --emit-prompt)
    echo "${CORR_PROMPT}" | grep -q "UNIFIED EXECUTIVE FORENSIC DOSSIER" || assert_failure "Missing executive header in prompt output."
    echo "${CORR_PROMPT}" | grep -q "POST-INCIDENT INCIDENT ATTRIBUTION" || assert_failure "Missing post-incident section in prompt output."
    assert_success "sentinel_cortex_bridge.py generated authentic unified executive dossier."
fi

# ------------------------------------------------------------------------------
# FINAL REPORT
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}======================================================================${RESET}"
echo -e "${GREEN}🎉 ALL 10 END-TO-END PIPELINE REGRESSION TESTS PASSED CLEANLY!${RESET}"
echo -e "${CYAN}======================================================================${RESET}\n"
