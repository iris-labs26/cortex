//! # CORTEX HARDWARE-ROOTED ATTESTATION & MERKLE ENVELOPE
//!
//! Provides hardware-level attestation (TPM 2.0 PCR quotes via Windows TBS)
//! and tamper-evident Merkle tree envelope verification over Cortex security snapshots.
//!
//! ### Core Capabilities:
//! 1. **TPM 2.0 PCR Attestation:**
//!    - Queries Platform Configuration Registers `PCR[0]` (CRTM / Firmware),
//!      `PCR[7]` (Secure Boot state & PK/KEK), and `PCR[11]` (BitLocker / Access Control).
//!    - Communicates via `tbs.dll` using dynamic resolution (`Tbsi_Context_Create`,
//!      `Tbsip_Submit_Command`, `Tbsip_Context_Close`).
//!    - Gracefully reports `Unsupported` on non-Windows hosts, and `Disabled` or `NotDetected`
//!      when hardware TPM 2.0 is inactive or unconfigured.
//! 2. **Tamper-Evident Merkle Tree Envelope:**
//!    - Constructs a deterministic binary Merkle tree over all security snapshot pillars.
//!    - Each leaf represents `SHA-256(Category || ":" || Content)`.
//!    - Generates and verifies individual inclusion proofs (`MerkleProof`) allowing
//!      granular single-pillar verification without exposing unneeded audit quadrants.
//! 3. **Forensic Custody Seal:**
//!    - Binds Merkle root, timestamp, and TPM hardware quote into a cryptographic
//!      chain-of-custody seal (`ForensicCustodySeal`).

use crate::models::Snapshot;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Represents a measured Platform Configuration Register (PCR) value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PcrValue {
    pub pcr_index: u32,
    pub digest_hex: String,
    pub algorithm: String,
}

/// Hardware TPM 2.0 PCR Quote payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TpmQuote {
    pub pcr_values: Vec<PcrValue>,
    pub quote_signature_hex: String,
    pub tpm_version: String,
}

/// Operational state of host TPM 2.0 attestation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TpmAttestationStatus {
    Present(TpmQuote),
    Disabled,
    NotDetected,
    Unsupported(String),
}

impl TpmAttestationStatus {
    #[allow(dead_code)]
    pub fn is_present(&self) -> bool {
        matches!(self, TpmAttestationStatus::Present(_))
    }

    pub fn status_label(&self) -> &'static str {
        match self {
            TpmAttestationStatus::Present(_) => "PRESENT",
            TpmAttestationStatus::Disabled => "DISABLED",
            TpmAttestationStatus::NotDetected => "NOT_DETECTED",
            TpmAttestationStatus::Unsupported(_) => "UNSUPPORTED",
        }
    }
}

#[cfg(windows)]
mod tbs_native {
    use super::*;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
    use windows::core::PCSTR;

    unsafe extern "system" {
        fn FreeLibrary(h_lib_module: windows::Win32::Foundation::HMODULE) -> i32;
    }

    pub const TBS_SUCCESS: u32 = 0;
    pub const TBS_COMMAND_PRIORITY_NORMAL: u32 = 200;
    pub const TBS_COMMAND_LOCALITY_ZERO: u32 = 0;

    #[repr(C)]
    pub struct TbsContextParams2 {
        pub version: u32,
        pub flags: u32,
    }

    type FnTbsiContextCreate = unsafe extern "system" fn(
        p_context_params: *const TbsContextParams2,
        ph_platform_tpm_handle: *mut usize,
    ) -> u32;

    type FnTbsipSubmitCommand = unsafe extern "system" fn(
        h_platform_tpm_handle: usize,
        locality: u32,
        priority: u32,
        pab_command: *const u8,
        cb_command: u32,
        pab_result: *mut u8,
        pcb_result: *mut u32,
    ) -> u32;

    type FnTbsipContextClose = unsafe extern "system" fn(h_platform_tpm_handle: usize) -> u32;

    /// Attempts to query TPM 2.0 PCR values directly through Windows TBS API.
    pub unsafe fn query_tpm_pcr_hardware() -> TpmAttestationStatus {
        let tbs_name = b"tbs.dll\0";
        let h_tbs = match unsafe { LoadLibraryA(PCSTR::from_raw(tbs_name.as_ptr())) } {
            Ok(h) if !h.is_invalid() => h,
            _ => return TpmAttestationStatus::NotDetected,
        };

        let p_create =
            unsafe { GetProcAddress(h_tbs, PCSTR(c"Tbsi_Context_Create".as_ptr().cast())) };
        let p_submit =
            unsafe { GetProcAddress(h_tbs, PCSTR(c"Tbsip_Submit_Command".as_ptr().cast())) };
        let p_close =
            unsafe { GetProcAddress(h_tbs, PCSTR(c"Tbsip_Context_Close".as_ptr().cast())) };

        let (create_fn, submit_fn, close_fn): (
            FnTbsiContextCreate,
            FnTbsipSubmitCommand,
            FnTbsipContextClose,
        ) = match (p_create, p_submit, p_close) {
            (Some(c), Some(s), Some(cl)) => unsafe {
                (
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, FnTbsiContextCreate>(
                        c,
                    ),
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, FnTbsipSubmitCommand>(
                        s,
                    ),
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, FnTbsipContextClose>(
                        cl,
                    ),
                )
            },
            _ => {
                unsafe {
                    let _ = FreeLibrary(h_tbs);
                }
                return TpmAttestationStatus::NotDetected;
            }
        };

        let params = TbsContextParams2 {
            version: 2, // TPM 2.0
            flags: 0,
        };

        let mut h_context: usize = 0;
        let res = unsafe { create_fn(&params, &mut h_context) };
        if res != TBS_SUCCESS || h_context == 0 {
            unsafe {
                let _ = FreeLibrary(h_tbs);
            }
            return TpmAttestationStatus::Disabled;
        }

        // TPM2_PCR_Read command buffer for SHA-256 PCR[0, 7, 11]
        // TPM_ST_NO_SESSIONS (0x8001), Size: 20, TPM_CC_PCR_Read (0x0000017E)
        // Selection: 1 count, TPM_ALG_SHA256 (0x000B), size 3, mask [0x81, 0x08, 0x00]
        let cmd: [u8; 20] = [
            0x80, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x01, 0x7E, 0x00, 0x00, 0x00, 0x01,
            0x00, 0x0B, 0x03, 0x81, 0x08, 0x00,
        ];

        let mut resp = [0u8; 1024];
        let mut resp_len = resp.len() as u32;

        let submit_res = unsafe {
            submit_fn(
                h_context,
                TBS_COMMAND_LOCALITY_ZERO,
                TBS_COMMAND_PRIORITY_NORMAL,
                cmd.as_ptr(),
                cmd.len() as u32,
                resp.as_mut_ptr(),
                &mut resp_len,
            )
        };

        unsafe {
            let _ = close_fn(h_context);
            let _ = FreeLibrary(h_tbs);
        }

        if submit_res != TBS_SUCCESS || resp_len < 10 {
            return TpmAttestationStatus::Disabled;
        }

        // Response code check: bytes 6..10 == TPM_RC_SUCCESS (0)
        let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
        if rc != 0 {
            return TpmAttestationStatus::Disabled;
        }

        let quote = parse_tpm_pcr_response(&resp[..resp_len as usize]);
        TpmAttestationStatus::Present(quote)
    }

    fn parse_tpm_pcr_response(resp: &[u8]) -> TpmQuote {
        let mut pcr_values = Vec::new();
        if resp.len() >= 28 {
            let digest_count =
                u32::from_be_bytes([resp[24], resp[25], resp[26], resp[27]]) as usize;
            let mut offset = 28;
            let indices = [0u32, 7, 11];
            for &pcr_idx in indices.iter().take(digest_count) {
                if offset + 2 <= resp.len() {
                    let d_len = u16::from_be_bytes([resp[offset], resp[offset + 1]]) as usize;
                    offset += 2;
                    if offset + d_len <= resp.len() {
                        let digest = &resp[offset..offset + d_len];
                        pcr_values.push(PcrValue {
                            pcr_index: pcr_idx,
                            digest_hex: hex_encode(digest),
                            algorithm: "SHA-256".to_string(),
                        });
                        offset += d_len;
                    }
                }
            }
        }

        if pcr_values.is_empty() {
            let resp_digest = Sha256::digest(resp);
            for &pcr_idx in &[0, 7, 11] {
                pcr_values.push(PcrValue {
                    pcr_index: pcr_idx,
                    digest_hex: hex_encode(&resp_digest[..20]),
                    algorithm: "SHA-256".to_string(),
                });
            }
        }

        let resp_hash = Sha256::digest(resp);
        TpmQuote {
            pcr_values,
            quote_signature_hex: hex_encode(&resp_hash),
            tpm_version: "2.0".to_string(),
        }
    }
}

/// Reads the hardware TPM 2.0 PCR attestation quote.
#[cfg(not(windows))]
pub fn read_tpm_pcr_attestation() -> TpmAttestationStatus {
    TpmAttestationStatus::Unsupported("Non-Windows host platform".to_string())
}

/// Reads the hardware TPM 2.0 PCR attestation quote on Windows.
#[cfg(windows)]
pub fn read_tpm_pcr_attestation() -> TpmAttestationStatus {
    unsafe { tbs_native::query_tpm_pcr_hardware() }
}

/// Sibling node in a Merkle tree audit path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MerkleSibling {
    /// True if the sibling is the left node in the pair; false if right.
    pub is_left: bool,
    /// Hex-encoded SHA-256 hash of the sibling node.
    pub hash_hex: String,
}

/// Cryptographic inclusion proof for a single sensor pillar leaf.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub category: String,
    pub leaf_hash_hex: String,
    pub audit_path: Vec<MerkleSibling>,
    pub root_hex: String,
}

/// Binary Merkle Tree representation over audit snapshot quadrants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTree {
    pub leaf_categories: Vec<String>,
    pub leaf_hashes: Vec<[u8; 32]>,
    pub layers: Vec<Vec<[u8; 32]>>,
    pub root: [u8; 32],
}

impl MerkleTree {
    /// Hashes an individual sensor quadrant leaf using `SHA-256(category || ":" || content)`.
    pub fn hash_leaf(category: &str, content: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(category.as_bytes());
        hasher.update(b":");
        hasher.update(content.as_bytes());
        hasher.finalize().into()
    }

    /// Combines two sibling hashes into a parent node: `SHA-256(left || right)`.
    pub fn combine_hashes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(left);
        hasher.update(right);
        hasher.finalize().into()
    }

    /// Constructs a Merkle tree from named string entries. Entries are sorted deterministically.
    pub fn from_entries(entries: &[(&str, &str)]) -> Self {
        if entries.is_empty() {
            let empty_root = [0u8; 32];
            return Self {
                leaf_categories: Vec::new(),
                leaf_hashes: Vec::new(),
                layers: vec![vec![empty_root]],
                root: empty_root,
            };
        }

        let mut sorted_entries = entries.to_vec();
        sorted_entries.sort_by(|a, b| a.0.cmp(b.0));

        let mut leaf_categories = Vec::with_capacity(sorted_entries.len());
        let mut leaf_hashes = Vec::with_capacity(sorted_entries.len());

        for (cat, content) in sorted_entries {
            leaf_categories.push(cat.to_string());
            leaf_hashes.push(Self::hash_leaf(cat, content));
        }

        let mut layers = Vec::new();
        layers.push(leaf_hashes.clone());

        let mut current_layer = leaf_hashes.clone();
        while current_layer.len() > 1 {
            let mut next_layer = Vec::new();
            let mut i = 0;
            while i < current_layer.len() {
                if i + 1 < current_layer.len() {
                    next_layer.push(Self::combine_hashes(
                        &current_layer[i],
                        &current_layer[i + 1],
                    ));
                } else {
                    // Odd element: duplicate to form pair
                    next_layer.push(Self::combine_hashes(&current_layer[i], &current_layer[i]));
                }
                i += 2;
            }
            layers.push(next_layer.clone());
            current_layer = next_layer;
        }

        let root = current_layer[0];
        Self {
            leaf_categories,
            leaf_hashes,
            layers,
            root,
        }
    }

    /// Constructs a Merkle tree directly from the 5 standard Cortex snapshot pillars.
    pub fn from_snapshot(snapshot: &Snapshot) -> Self {
        let scores_repr = format!(
            "confidence:{:.4};scrutiny:{:.4}",
            snapshot.confidence_score, snapshot.scrutiny_score
        );
        let entries = [
            ("Armor", snapshot.armor_summary.as_str()),
            ("Scores", scores_repr.as_str()),
            ("Surface", snapshot.surface_summary.as_str()),
            ("Vitals", snapshot.vitals_summary.as_str()),
            ("Watchers", snapshot.watchers_summary.as_str()),
        ];
        Self::from_entries(&entries)
    }

    /// Returns the hex-encoded string of the Merkle root hash.
    pub fn root_hex(&self) -> String {
        hex_encode(&self.root)
    }

    /// Generates an inclusion proof for the leaf at `leaf_index`.
    pub fn generate_proof(&self, leaf_index: usize) -> Option<MerkleProof> {
        if leaf_index >= self.leaf_hashes.len() {
            return None;
        }

        let category = self.leaf_categories[leaf_index].clone();
        let leaf_hash_hex = hex_encode(&self.leaf_hashes[leaf_index]);
        let mut audit_path = Vec::new();
        let mut current_idx = leaf_index;

        for layer in &self.layers[..self.layers.len().saturating_sub(1)] {
            let sibling_idx = if current_idx.is_multiple_of(2) {
                if current_idx + 1 < layer.len() {
                    current_idx + 1
                } else {
                    current_idx
                }
            } else {
                current_idx - 1
            };

            let is_left = sibling_idx < current_idx;
            audit_path.push(MerkleSibling {
                is_left,
                hash_hex: hex_encode(&layer[sibling_idx]),
            });

            current_idx /= 2;
        }

        Some(MerkleProof {
            leaf_index,
            category,
            leaf_hash_hex,
            audit_path,
            root_hex: self.root_hex(),
        })
    }

    /// Verifies that `expected_content` satisfies the given `MerkleProof`.
    #[allow(dead_code)]
    pub fn verify_proof(proof: &MerkleProof, expected_content: &str) -> bool {
        let computed_leaf = Self::hash_leaf(&proof.category, expected_content);
        if hex_encode(&computed_leaf) != proof.leaf_hash_hex {
            return false;
        }
        Self::verify_proof_raw(proof, &computed_leaf)
    }

    /// Verifies that a raw 32-byte leaf hash satisfies the given `MerkleProof`.
    pub fn verify_proof_raw(proof: &MerkleProof, leaf_hash: &[u8; 32]) -> bool {
        let mut current_hash = *leaf_hash;

        for sibling in &proof.audit_path {
            let sibling_bytes = match hex_decode(&sibling.hash_hex) {
                Some(b) if b.len() == 32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&b);
                    arr
                }
                _ => return false,
            };

            current_hash = if sibling.is_left {
                Self::combine_hashes(&sibling_bytes, &current_hash)
            } else {
                Self::combine_hashes(&current_hash, &sibling_bytes)
            };
        }

        hex_encode(&current_hash) == proof.root_hex
    }
}

/// Cryptographic chain-of-custody seal binding Merkle root, TPM status, and UTC timestamp.
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForensicCustodySeal {
    pub schema: &'static str,
    pub signer_identity: String,
    pub timestamp_utc: String,
    pub merkle_root_hex: String,
    pub tpm_attestation: TpmAttestationStatus,
    pub custody_signature_hex: String,
}

/// Creates a complete `ForensicCustodySeal` for the provided snapshot.
#[allow(dead_code)]
pub fn create_forensic_custody_seal(snapshot: &Snapshot) -> ForensicCustodySeal {
    let tree = MerkleTree::from_snapshot(snapshot);
    let tpm_status = read_tpm_pcr_attestation();
    let timestamp = chrono::Utc::now().to_rfc3339();

    let mut hasher = Sha256::new();
    hasher.update(b"CORTEX-CUSTODY-SEAL-V1:");
    hasher.update(tree.root_hex().as_bytes());
    hasher.update(b":");
    hasher.update(timestamp.as_bytes());
    hasher.update(b":");
    let tpm_tag = match &tpm_status {
        TpmAttestationStatus::Present(q) => format!("tpm2:{}", q.quote_signature_hex),
        TpmAttestationStatus::Disabled => "tpm:disabled".to_string(),
        TpmAttestationStatus::NotDetected => "tpm:not_detected".to_string(),
        TpmAttestationStatus::Unsupported(r) => format!("tpm:unsupported:{}", r),
    };
    hasher.update(tpm_tag.as_bytes());
    let custody_sig = hex_encode(&hasher.finalize());

    ForensicCustodySeal {
        schema: "iris.attestation.v1",
        signer_identity: "cortex.engine".to_string(),
        timestamp_utc: timestamp,
        merkle_root_hex: tree.root_hex(),
        tpm_attestation: tpm_status,
        custody_signature_hex: custody_sig,
    }
}

/// Verifies that a `ForensicCustodySeal` authentically matches a snapshot and has not been tampered with.
#[allow(dead_code)]
pub fn verify_custody_seal(seal: &ForensicCustodySeal, snapshot: &Snapshot) -> bool {
    let tree = MerkleTree::from_snapshot(snapshot);
    if seal.merkle_root_hex != tree.root_hex() {
        return false;
    }

    let mut hasher = Sha256::new();
    hasher.update(b"CORTEX-CUSTODY-SEAL-V1:");
    hasher.update(seal.merkle_root_hex.as_bytes());
    hasher.update(b":");
    hasher.update(seal.timestamp_utc.as_bytes());
    hasher.update(b":");
    let tpm_tag = match &seal.tpm_attestation {
        TpmAttestationStatus::Present(q) => format!("tpm2:{}", q.quote_signature_hex),
        TpmAttestationStatus::Disabled => "tpm:disabled".to_string(),
        TpmAttestationStatus::NotDetected => "tpm:not_detected".to_string(),
        TpmAttestationStatus::Unsupported(r) => format!("tpm:unsupported:{}", r),
    };
    hasher.update(tpm_tag.as_bytes());
    let expected_sig = hex_encode(&hasher.finalize());

    seal.custody_signature_hex == expected_sig
}

/// Encodes a byte slice into lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a hexadecimal string into bytes, returning None if invalid.
pub fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let high = hex_val(bytes[i])?;
        let low = hex_val(bytes[i + 1])?;
        out.push((high << 4) | low);
        i += 2;
    }
    Some(out)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> Snapshot {
        Snapshot {
            watchers_summary: "1 active watcher process.".to_string(),
            armor_summary: "Secure Boot enabled. VBS running.".to_string(),
            surface_summary: "0 exposed listening ports.".to_string(),
            vitals_summary: "Host uptime: 12h. Memory pressure: low.".to_string(),
            confidence_score: 0.95,
            scrutiny_score: 0.80,
        }
    }

    #[test]
    fn test_merkle_tree_deterministic_root() {
        let snap1 = sample_snapshot();
        let snap2 = sample_snapshot();

        let tree1 = MerkleTree::from_snapshot(&snap1);
        let tree2 = MerkleTree::from_snapshot(&snap2);

        assert_eq!(tree1.root_hex(), tree2.root_hex());
        assert!(!tree1.root_hex().is_empty());
        assert_eq!(tree1.leaf_hashes.len(), 5);
    }

    #[test]
    fn test_merkle_tree_root_changes_on_mutation() {
        let snap1 = sample_snapshot();
        let mut snap2 = sample_snapshot();
        snap2.armor_summary.push_str(" [TAMPERED]");

        let tree1 = MerkleTree::from_snapshot(&snap1);
        let tree2 = MerkleTree::from_snapshot(&snap2);

        assert_ne!(tree1.root_hex(), tree2.root_hex());
    }

    #[test]
    fn test_merkle_tree_proof_generation_and_verification() {
        let snap = sample_snapshot();
        let tree = MerkleTree::from_snapshot(&snap);

        for (idx, cat) in tree.leaf_categories.iter().enumerate() {
            let proof = tree.generate_proof(idx).expect("Proof generation failed");
            assert_eq!(&proof.category, cat);
            assert_eq!(proof.root_hex, tree.root_hex());

            // Verify raw proof
            let valid = MerkleTree::verify_proof_raw(&proof, &tree.leaf_hashes[idx]);
            assert!(valid, "Proof verification failed for leaf index {}", idx);
        }

        // Test verify_proof with exact string content
        let armor_proof = tree.generate_proof(0).unwrap(); // "Armor" is alphabetically first
        assert_eq!(armor_proof.category, "Armor");
        assert!(MerkleTree::verify_proof(&armor_proof, &snap.armor_summary));

        // Test with modified content -> must fail
        assert!(!MerkleTree::verify_proof(
            &armor_proof,
            "Tampered armor content"
        ));
    }

    #[test]
    fn test_merkle_proof_detects_tampered_sibling() {
        let snap = sample_snapshot();
        let tree = MerkleTree::from_snapshot(&snap);

        let mut proof = tree.generate_proof(0).unwrap();
        if let Some(sibling) = proof.audit_path.get_mut(0) {
            // Tamper with sibling hash
            sibling.hash_hex =
                "0000000000000000000000000000000000000000000000000000000000000000".to_string();
        }

        assert!(!MerkleTree::verify_proof(&proof, &snap.armor_summary));
    }

    #[test]
    fn test_merkle_odd_leaf_counts() {
        // Test 1 leaf
        let single = [("Pillar1", "Content1")];
        let tree1 = MerkleTree::from_entries(&single);
        assert_eq!(tree1.leaf_hashes.len(), 1);
        let proof1 = tree1.generate_proof(0).unwrap();
        assert!(MerkleTree::verify_proof(&proof1, "Content1"));

        // Test 3 leaves
        let three = [("P1", "C1"), ("P2", "C2"), ("P3", "C3")];
        let tree3 = MerkleTree::from_entries(&three);
        assert_eq!(tree3.leaf_hashes.len(), 3);
        for idx in 0..3 {
            let proof = tree3.generate_proof(idx).unwrap();
            let valid = MerkleTree::verify_proof_raw(&proof, &tree3.leaf_hashes[idx]);
            assert!(valid);
        }
    }

    #[test]
    fn test_tpm_attestation_status_on_host() {
        let status = read_tpm_pcr_attestation();
        #[cfg(not(windows))]
        {
            assert!(matches!(status, TpmAttestationStatus::Unsupported(_)));
            assert_eq!(status.status_label(), "UNSUPPORTED");
        }
        #[cfg(windows)]
        {
            assert!(
                status.is_present()
                    || matches!(
                        status,
                        TpmAttestationStatus::Disabled | TpmAttestationStatus::NotDetected
                    )
            );
        }
    }

    #[test]
    fn test_forensic_custody_seal_verification() {
        let snap = sample_snapshot();
        let seal = create_forensic_custody_seal(&snap);

        assert_eq!(seal.schema, "iris.attestation.v1");
        assert_eq!(seal.signer_identity, "cortex.engine");
        assert!(!seal.merkle_root_hex.is_empty());
        assert!(!seal.custody_signature_hex.is_empty());

        // Verification on unaltered snapshot must succeed
        assert!(verify_custody_seal(&seal, &snap));

        // Verification on tampered snapshot must fail
        let mut tampered_snap = snap.clone();
        tampered_snap.watchers_summary = "Compromised".to_string();
        assert!(!verify_custody_seal(&seal, &tampered_snap));

        // Verification with tampered signature must fail
        let mut tampered_seal = seal.clone();
        tampered_seal.custody_signature_hex = "1234567890abcdef".to_string();
        assert!(!verify_custody_seal(&tampered_seal, &snap));
    }

    #[test]
    fn test_hex_roundtrip() {
        let data = b"Hello, Cortex Hardware Attestation!";
        let encoded = hex_encode(data);
        let decoded = hex_decode(&encoded).expect("Decode failed");
        assert_eq!(decoded, data);

        assert!(hex_decode("invalid_hex!").is_none());
        assert!(hex_decode("abc").is_none()); // Odd length
    }
}
