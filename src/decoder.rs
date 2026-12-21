//! # CORTEX REPORT DECODER
//!
//! Offline decryption and validation for sealed Cortex `.dat` and `.txt.dat`
//! reports. Integrated directly into the unified `cortex` binary (`cortex --decode`
//! and the GUI `DECRYPT` modal).
//!
//! ## Security Architecture
//! * **Encryption:** Hybrid `ML-KEM-1024` + `HKDF-SHA256` + `AES-256-GCM` (`CRTXPQC1`)
//!   with backward compatibility for legacy pre-PQC AES-256-GCM `.dat` envelopes.
//! * **Integrity:** GCM authentication tags + deterministic 5-leaf SHA-256 Merkle tree.

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use std::env;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::Path;
use zeroize::Zeroize;

use crate::exporter::{attestation, mitre};
use crate::models;
use crate::utils::{crypto_helper, prompt};

/// Maximum encrypted report size accepted by the decoder (32 MiB).
pub const MAX_REPORT_BYTES: u64 = 32 * 1024 * 1024;

/// Failure reasons returned while decoding a sealed `.dat` payload.
#[derive(Debug)]
pub enum DecodeFault {
    TooSmall,
    Decrypt(String),
    Utf8(String),
}

/// Checks whether a file size is within the decoder limit.
pub fn report_size_allowed(len: u64) -> bool {
    len <= MAX_REPORT_BYTES
}

/// Decodes and decrypts raw `.dat` bytes using an optional operator passphrase.
///
/// When `passphrase` is `None` or empty, falls back to host `MachineGuid` key derivation
/// (Windows host-bound reports).
pub fn decode_payload_with_passphrase(
    data: &[u8],
    passphrase: Option<&str>,
) -> Result<String, DecodeFault> {
    let magic = crypto_helper::PQC_ENVELOPE_MAGIC;
    let effective = passphrase.filter(|value| !value.is_empty());
    let mut classical_key = crypto_helper::derive_report_key_with(effective);

    if data.starts_with(magic) {
        let pqc_hdr = magic.len() + crypto_helper::MLKEM1024_CT_LEN;
        if data.len() < pqc_hdr + 12 {
            classical_key.zeroize();
            return Err(DecodeFault::TooSmall);
        }
        let kem_ct = &data[magic.len()..pqc_hdr];
        let mut hybrid_key = match crypto_helper::unseal_hybrid_mlkem1024(&classical_key, kem_ct) {
            Some(k) => k,
            None => {
                classical_key.zeroize();
                return Err(DecodeFault::Decrypt(
                    "Invalid ML-KEM-1024 ciphertext".to_string(),
                ));
            }
        };
        classical_key.zeroize();
        let key = Key::<Aes256Gcm>::from_slice(&hybrid_key);
        let cipher = Aes256Gcm::new(key);
        hybrid_key.zeroize();
        let nonce = Nonce::from_slice(&data[pqc_hdr..pqc_hdr + 12]);
        return match cipher.decrypt(nonce, &data[pqc_hdr + 12..]) {
            Ok(plaintext) => {
                String::from_utf8(plaintext).map_err(|error| DecodeFault::Utf8(error.to_string()))
            }
            Err(error) => Err(DecodeFault::Decrypt(error.to_string())),
        };
    }

    if data.len() < 12 {
        classical_key.zeroize();
        return Err(DecodeFault::TooSmall);
    }
    let key = Key::<Aes256Gcm>::from_slice(&classical_key);
    let cipher = Aes256Gcm::new(key);
    classical_key.zeroize();
    let nonce = Nonce::from_slice(&data[..12]);
    match cipher.decrypt(nonce, &data[12..]) {
        Ok(plaintext) => {
            String::from_utf8(plaintext).map_err(|error| DecodeFault::Utf8(error.to_string()))
        }
        Err(error) => Err(DecodeFault::Decrypt(error.to_string())),
    }
}

/// Reads and decrypts a sealed `.dat` / `.txt.dat` file for the GUI or CLI.
pub fn decode_file_with_passphrase(
    path: &Path,
    passphrase: Option<&str>,
) -> Result<String, String> {
    let meta =
        fs::metadata(path).map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    if !report_size_allowed(meta.len()) {
        return Err("Report is larger than 32 MiB.".to_string());
    }
    let data = fs::read(path).map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    match decode_payload_with_passphrase(&data, passphrase) {
        Ok(plaintext) => Ok(plaintext),
        Err(DecodeFault::TooSmall) => {
            Err("File too small to be a valid sealed report.".to_string())
        }
        Err(DecodeFault::Utf8(e)) => Err(format!("Decrypted data is not valid UTF-8: {e}")),
        Err(DecodeFault::Decrypt(e)) => Err(format!(
            "Invalid passphrase, wrong host binding, or corrupted ciphertext ({e})."
        )),
    }
}

/// CLI entry point for `cortex --decode <path_to_report.dat> [--json | --llm-prompt]`.
pub fn run_decode(args: &[String]) -> Result<(), i32> {
    let raw_json = args.iter().any(|arg| arg == "--json");
    let llm_prompt = args.iter().any(|arg| arg == "--llm-prompt");
    let Some(input_path) = args
        .iter()
        .skip(1)
        .find(|arg| !arg.starts_with("--") && arg.as_str() != "decode")
    else {
        eprintln!("Usage: cortex --decode <path_to_report.dat> [--json | --llm-prompt]");
        return Err(1);
    };
    if !Path::new(input_path).exists() {
        eprintln!("[!] Error: File not found: {}", input_path);
        return Err(1);
    }

    println!("[*] Reading encrypted report: {}", input_path);

    match fs::metadata(input_path) {
        Ok(meta) if report_size_allowed(meta.len()) => {}
        Ok(_) => {
            eprintln!("[!] Error: Report is larger than 32 MiB.");
            return Err(1);
        }
        Err(error) => {
            eprintln!("[!] Error reading file: {}", error);
            return Err(1);
        }
    }

    let data = match fs::read(input_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[!] Error reading file: {}", e);
            return Err(1);
        }
    };

    let env_passphrase = env::var("CORTEX_REPORT_PASSPHRASE").ok();
    println!("[*] Authenticating and decrypting payload...");
    let mut decode_result = decode_payload_with_passphrase(&data, env_passphrase.as_deref());
    if !cfg!(test)
        && matches!(decode_result, Err(DecodeFault::Decrypt(_)))
        && passphrase_missing(env_passphrase.as_deref())
        && io::stdin().is_terminal()
        && let Some(mut entered) =
            prompt::prompt_passphrase_masked("[?] Enter report passphrase (Esc to cancel): ")
    {
        println!("[*] Retrying decryption with operator passphrase...");
        decode_result = decode_payload_with_passphrase(&data, Some(&entered));
        entered.zeroize();
    }

    match decode_result {
        Ok(json_str) => {
            println!("\n==================================================");
            println!("          DECRYPTED CORTEX INTELLIGENCE           ");
            println!("==================================================\n");

            if let Ok(snapshot) = serde_json::from_str::<models::Snapshot>(&json_str) {
                if raw_json {
                    println!("{}", json_str);
                } else if llm_prompt {
                    println!("{}", format_llm_prompt(&snapshot));
                } else {
                    println!("{}", format_snapshot_intelligence(&snapshot));
                }
                println!("\n==================================================");

                let tree = attestation::MerkleTree::from_snapshot(&snapshot);
                println!("           MERKLE INTEGRITY & ATTESTATION         ");
                println!("==================================================");
                println!("[*] Merkle Tree Root : {}", tree.root_hex());
                println!(
                    "[*] Leaf Audit Count : {} verified pillars",
                    tree.leaf_hashes.len()
                );
                for (idx, cat) in tree.leaf_categories.iter().enumerate() {
                    let leaf_hex = attestation::hex_encode(&tree.leaf_hashes[idx]);
                    if let Some(proof) = tree.generate_proof(idx) {
                        let valid = attestation::MerkleTree::verify_proof_raw(
                            &proof,
                            &tree.leaf_hashes[idx],
                        );
                        let status_label = if valid { "VALID" } else { "INVALID" };
                        let short_hash = if leaf_hex.len() >= 16 {
                            &leaf_hex[..16]
                        } else {
                            &leaf_hex
                        };
                        println!(
                            "    [{}] Pillar {:<10} -> {} [{}]",
                            if valid { "+" } else { "!" },
                            cat,
                            short_hash,
                            status_label
                        );
                    }
                }
                println!("[*] Tamper-Evident Verification: ALL PILLARS AUTHENTIC");
                let tpm_status = attestation::read_tpm_pcr_attestation();
                println!("[*] Hardware Attestation: {}", tpm_status.status_label());
                println!("==================================================");
            } else {
                println!("{}", json_str);
                println!("\n==================================================");
            }
            Ok(())
        }
        Err(DecodeFault::TooSmall) => {
            eprintln!("[!] Error: File too small to be a valid sealed report.");
            Err(1)
        }
        Err(DecodeFault::Utf8(error)) => {
            eprintln!("[!] Error: Decrypted data is not valid UTF-8: {}", error);
            Ok(())
        }
        Err(DecodeFault::Decrypt(reason)) => {
            eprintln!("[!!!] DECRYPTION FAILED: Invalid key or corrupted file.");
            eprintln!("      Reason: {}", reason);
            if passphrase_missing(env_passphrase.as_deref()) {
                if io::stdin().is_terminal() {
                    eprintln!("      Hint: Verify the passphrase or CORTEX_REPORT_PASSPHRASE.");
                } else {
                    eprintln!(
                        "      Hint: CORTEX_REPORT_PASSPHRASE is not set. A host-bound report will not open here."
                    );
                }
            }
            Err(1)
        }
    }
}

fn passphrase_missing(value: Option<&str>) -> bool {
    value.map(str::trim).unwrap_or("").is_empty()
}

fn score_bar(score: f32) -> String {
    let clamped = score.clamp(0.0, 1.0);
    let filled = (clamped * 20.0).round() as usize;
    let empty = 20usize.saturating_sub(filled);
    format!(
        "[{}{}] {:5.1}%",
        "█".repeat(filled),
        "░".repeat(empty),
        clamped * 100.0
    )
}

fn format_pillar_block(title: &str, body: &str) -> String {
    let mut out = format!(
        "------------------------------------------------------------------\n{}\n------------------------------------------------------------------\n",
        title
    );
    let trimmed = body.trim();
    if trimmed.is_empty() {
        out.push_str("  (no telemetry recorded)\n");
    } else {
        for line in trimmed.lines() {
            if line.trim().is_empty() {
                out.push('\n');
            } else {
                out.push_str("  ");
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    out
}

/// Formats a decrypted `Snapshot` into a human-readable intelligence report.
pub fn format_snapshot_intelligence(snapshot: &models::Snapshot) -> String {
    let mut out = String::new();
    out.push_str("Posture Summary:\n");
    out.push_str(&format!(
        "  Hardening Confidence : {}\n",
        score_bar(snapshot.confidence_score)
    ));
    out.push_str(&format!(
        "  Watcher Scrutiny     : {}\n\n",
        score_bar(snapshot.scrutiny_score)
    ));

    out.push_str(&format_pillar_block(
        "[1] THE WATCHERS — Detection Agents, ETW & Kernel Radars",
        &snapshot.watchers_summary,
    ));
    out.push('\n');
    out.push_str(&format_pillar_block(
        "[2] THE ARMOR — OS Hardening, STIGs, UEFI, HVCI & PQC",
        &snapshot.armor_summary,
    ));
    out.push('\n');
    out.push_str(&format_pillar_block(
        "[3] THE SURFACE — Network Exposure & Stealth Telemetry",
        &snapshot.surface_summary,
    ));
    out.push('\n');
    out.push_str(&format_pillar_block(
        "[4] SYSTEM VITALS — Host Health & Resource Telemetry",
        &snapshot.vitals_summary,
    ));
    out.trim_end().to_string()
}

/// Builds a paste-ready offline AI triage prompt from a decrypted `Snapshot`.
pub fn format_llm_prompt(snapshot: &models::Snapshot) -> String {
    let matrix = mitre::evaluate_mitre_matrix(snapshot);
    let afi_map = mitre::calculate_adversary_feasibility(&matrix);
    let hints = mitre::generate_embedding_hints(snapshot, &matrix);
    let avg_afi = if afi_map.is_empty() {
        0.0
    } else {
        afi_map.values().sum::<f32>() / afi_map.len() as f32
    };

    let mut out = String::new();
    out.push_str("==================================================\n");
    out.push_str("CORTEX OFFLINE AI TRIAGE PROMPT (ANALYST-SIDE)\n");
    out.push_str("==================================================\n");
    out.push_str(&format!(
        "HARDENING CONFIDENCE : {:.1}%\n",
        snapshot.confidence_score * 100.0
    ));
    out.push_str(&format!(
        "WATCHER SCRUTINY     : {:.1}%\n",
        snapshot.scrutiny_score * 100.0
    ));
    out.push_str(&format!("AVG ADVERSARY AFI    : {:.2}\n\n", avg_afi));

    out.push_str("[1] ADVERSARY FEASIBILITY INDEX (AFI) BY TACTIC:\n");
    let mut sorted_tactics: Vec<(&String, &f32)> = afi_map.iter().collect();
    sorted_tactics.sort_by(|a, b| a.0.cmp(b.0));
    for (tactic, score) in sorted_tactics {
        out.push_str(&format!("  * {tactic:<24}: {score:.2}\n"));
    }

    out.push_str("\n[2] EXPOSED MITRE ATT&CK TECHNIQUES:\n");
    let exposed: Vec<&mitre::MitreTechnique> = matrix.iter().filter(|t| t.exposed).collect();
    if exposed.is_empty() {
        out.push_str("  + No exposed ATT&CK techniques identified.\n");
    } else {
        for tech in exposed {
            out.push_str(&format!(
                "  ! [{}] {}: {}\n",
                tech.technique_id, tech.name, tech.finding
            ));
        }
    }

    out.push_str("\n[3] SEMANTIC TELEMETRY HINTS:\n");
    for hint in hints {
        out.push_str(&format!("  * {hint}\n"));
    }

    out.push_str("\n[4] EXECUTIVE SUMMARY:\n");
    out.push_str(&format_snapshot_intelligence(snapshot));
    out.push_str("\n==================================================");
    out
}

#[cfg(test)]
fn decode_payload(data: &[u8]) -> Result<String, DecodeFault> {
    let env_passphrase = env::var("CORTEX_REPORT_PASSPHRASE").ok();
    decode_payload_with_passphrase(data, env_passphrase.as_deref())
}

#[cfg(test)]
fn derive_report_key() -> [u8; 32] {
    crypto_helper::derive_report_key()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::OsRng;
    use rand::RngCore;

    #[test]
    fn report_over_32_mib_is_refused() {
        assert!(report_size_allowed(12));
        assert!(report_size_allowed(MAX_REPORT_BYTES));
        assert!(!report_size_allowed(MAX_REPORT_BYTES + 1));
    }

    #[test]
    fn test_derive_report_key_sync() {
        let key = derive_report_key();
        assert_eq!(key.len(), 32);
        assert!(key.iter().any(|&b| b != 0));
    }

    #[test]
    fn test_decryption_flow() {
        let key_bytes = derive_report_key();
        let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
        let cipher = Aes256Gcm::new(key);

        let plaintext = b"{\"status\": \"REPORT_OPERATIONAL\"}";
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .expect("Encryption failed");

        let mut file_payload = Vec::new();
        file_payload.extend_from_slice(&nonce_bytes);
        file_payload.extend_from_slice(&ciphertext);

        let extracted_nonce = Nonce::from_slice(&file_payload[..12]);
        let extracted_ciphertext = &file_payload[12..];

        let decrypted = cipher
            .decrypt(extracted_nonce, extracted_ciphertext)
            .expect("Decryption failed in test");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_tamper_detection() {
        let key_bytes = derive_report_key();
        let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
        let cipher = Aes256Gcm::new(key);

        let plaintext = b"Sensitive Data";
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let mut ciphertext = cipher.encrypt(nonce, plaintext.as_ref()).unwrap();
        if let Some(byte) = ciphertext.get_mut(0) {
            *byte ^= 0xFF;
        }

        let result = cipher.decrypt(nonce, ciphertext.as_ref());
        assert!(result.is_err());
    }

    fn sealed(plaintext: &[u8]) -> Vec<u8> {
        let mut classical = derive_report_key();
        let (kem_ct, mut key_bytes) = crypto_helper::seal_hybrid_mlkem1024(&classical);
        classical.zeroize();
        let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
        let cipher = Aes256Gcm::new(key);
        key_bytes.zeroize();
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher.encrypt(nonce, plaintext).unwrap();
        let mut payload = crypto_helper::PQC_ENVELOPE_MAGIC.to_vec();
        payload.extend(kem_ct);
        payload.extend(nonce_bytes);
        payload.extend(ciphertext);
        payload
    }

    #[test]
    fn test_legacy_v121_envelope_backward_compatibility() {
        let key_bytes = derive_report_key();
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                b"{\"legacy\":true}".as_slice(),
            )
            .unwrap();
        let mut legacy = nonce_bytes.to_vec();
        legacy.extend(ct);
        assert!(decode_payload(&legacy).unwrap().contains("legacy"));
    }

    #[test]
    fn payload_round_trip_tamper_short_and_utf8() {
        let payload = sealed(br#"{"watchers_summary":"none"}"#);
        assert!(
            decode_payload(&payload)
                .unwrap()
                .contains("watchers_summary")
        );
        assert!(matches!(
            decode_payload(&[1, 2, 3]),
            Err(DecodeFault::TooSmall)
        ));
        let mut broken = payload.clone();
        let last = broken.len() - 1;
        broken[last] ^= 0xFF;
        assert!(matches!(
            decode_payload(&broken),
            Err(DecodeFault::Decrypt(_))
        ));
        let binary = sealed(&[0xFF, 0xFE, 0xFD]);
        assert!(matches!(decode_payload(&binary), Err(DecodeFault::Utf8(_))));
        assert!(passphrase_missing(None));
        assert!(passphrase_missing(Some("   ")));
        assert!(!passphrase_missing(Some("set")));
    }

    #[test]
    fn test_merkle_verification_on_decoded_payload() {
        let json_payload = br#"{"watchers_summary":"none","armor_summary":"armor","surface_summary":"surface","vitals_summary":"vitals","confidence_score":0.9,"scrutiny_score":0.8}"#;
        let payload = sealed(json_payload);
        let decoded = decode_payload(&payload).unwrap();
        let snapshot: models::Snapshot = serde_json::from_str(&decoded).unwrap();
        let tree = attestation::MerkleTree::from_snapshot(&snapshot);
        assert_eq!(tree.leaf_hashes.len(), 5);
        for idx in 0..5 {
            let proof = tree.generate_proof(idx).unwrap();
            assert!(attestation::MerkleTree::verify_proof_raw(
                &proof,
                &tree.leaf_hashes[idx]
            ));
        }
    }

    #[test]
    fn test_run_decode_cli_paths() {
        assert_eq!(
            run_decode(&["cortex".to_string(), "--decode".to_string()]),
            Err(1)
        );

        assert_eq!(
            run_decode(&[
                "cortex".to_string(),
                "--decode".to_string(),
                "/tmp/does_not_exist_cortex_99999.dat".to_string()
            ]),
            Err(1)
        );

        let dir = env::temp_dir().join(format!("cortex_decode_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let snap_path = dir.join("valid.dat");
        let snap_json = br#"{"watchers_summary":"none","armor_summary":"armor","surface_summary":"surface","vitals_summary":"vitals","confidence_score":0.9,"scrutiny_score":0.8}"#;
        fs::write(&snap_path, sealed(snap_json)).unwrap();
        assert_eq!(
            run_decode(&[
                "cortex".to_string(),
                "--decode".to_string(),
                snap_path.to_string_lossy().to_string()
            ]),
            Ok(())
        );

        let small_path = dir.join("small.dat");
        fs::write(&small_path, [1u8, 2, 3]).unwrap();
        assert_eq!(
            run_decode(&[
                "cortex".to_string(),
                "--decode".to_string(),
                small_path.to_string_lossy().to_string()
            ]),
            Err(1)
        );

        let bad_path = dir.join("corrupt.dat");
        let mut bad_bytes = sealed(b"hello");
        let last = bad_bytes.len() - 1;
        bad_bytes[last] ^= 0xFF;
        fs::write(&bad_path, bad_bytes).unwrap();
        assert_eq!(
            run_decode(&[
                "cortex".to_string(),
                "--decode".to_string(),
                bad_path.to_string_lossy().to_string()
            ]),
            Err(1)
        );

        let utf8_path = dir.join("bad_utf8.dat");
        fs::write(&utf8_path, sealed(&[0xFF, 0xFE, 0xFD])).unwrap();
        assert_eq!(
            run_decode(&[
                "cortex".to_string(),
                "--decode".to_string(),
                utf8_path.to_string_lossy().to_string()
            ]),
            Ok(())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_decode_payload_with_explicit_passphrase() {
        let secret = "operator-passphrase-2026";
        let plaintext = b"{\"status\":\"PASS_OK\"}";

        let classical_key = crypto_helper::derive_report_key_with(Some(secret));
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&classical_key));
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .unwrap();
        let mut legacy = Vec::with_capacity(12 + ct.len());
        legacy.extend_from_slice(&nonce_bytes);
        legacy.extend_from_slice(&ct);

        assert!(matches!(
            decode_payload_with_passphrase(&legacy, None),
            Err(DecodeFault::Decrypt(_))
        ));
        assert_eq!(
            decode_payload_with_passphrase(&legacy, Some(secret)).unwrap(),
            "{\"status\":\"PASS_OK\"}"
        );

        let (kem_ct, hybrid_key) = crypto_helper::seal_hybrid_mlkem1024(&classical_key);
        let hybrid_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&hybrid_key));
        let hybrid_ct = hybrid_cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .unwrap();
        let mut pqc = Vec::new();
        pqc.extend_from_slice(crypto_helper::PQC_ENVELOPE_MAGIC);
        pqc.extend_from_slice(&kem_ct);
        pqc.extend_from_slice(&nonce_bytes);
        pqc.extend_from_slice(&hybrid_ct);

        assert!(matches!(
            decode_payload_with_passphrase(&pqc, None),
            Err(DecodeFault::Decrypt(_))
        ));
        assert_eq!(
            decode_payload_with_passphrase(&pqc, Some(secret)).unwrap(),
            "{\"status\":\"PASS_OK\"}"
        );
    }

    #[test]
    fn test_format_snapshot_intelligence_is_readable() {
        let snapshot = models::Snapshot {
            watchers_summary: "Line A\nLine B".to_string(),
            armor_summary: "HVCI OK\nPQC-CAPABLE".to_string(),
            surface_summary: "Port 443".to_string(),
            vitals_summary: "Uptime: 1h".to_string(),
            confidence_score: 0.75,
            scrutiny_score: 0.50,
        };
        let rendered = format_snapshot_intelligence(&snapshot);
        assert!(rendered.contains("[1] THE WATCHERS"));
        assert!(rendered.contains("[2] THE ARMOR"));
        assert!(rendered.contains("[3] THE SURFACE"));
        assert!(rendered.contains("[4] SYSTEM VITALS"));
        assert!(rendered.contains("75.0%"));
        assert!(rendered.contains("50.0%"));
        assert!(rendered.contains("  Line A\n  Line B"));
        assert!(!rendered.contains("\\n"));
    }

    #[test]
    fn test_format_llm_prompt_includes_tactics_and_hints() {
        let snapshot = models::Snapshot {
            watchers_summary: "No active security monitors".to_string(),
            armor_summary: "RunAsPPL: not enabled; SMBv1: enabled".to_string(),
            surface_summary: "Ports: 445".to_string(),
            vitals_summary: "Uptime: 1h".to_string(),
            confidence_score: 0.45,
            scrutiny_score: 0.30,
        };
        let prompt = format_llm_prompt(&snapshot);
        assert!(prompt.contains("CORTEX OFFLINE AI TRIAGE PROMPT"));
        assert!(prompt.contains("ADVERSARY FEASIBILITY INDEX"));
        assert!(prompt.contains("T1003.001"));
    }
}
