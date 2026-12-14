# Cortex Cryptography & Merkle Verification Reference

**Version:** 1.0.0 Baseline  
**Scope:** Operator Guide for `CRTXPQC1` Post-Quantum Report Encryption, Deterministic Merkle Integrity Trees, Leaf Digests, and SHA-256 Quantum Resistance.

---

## 1. Deterministic Merkle Integrity Tree & Leaf Digests

Cortex constructs a deterministic binary **SHA-256 Merkle Tree** over the 5 audit pillars (`Armor`, `Scores`, `Surface`, `Vitals`, `Watchers`) in [`src/exporter/attestation.rs`](../../src/exporter/attestation.rs):

* **Leaf Hash:** `SHA-256(category || ":" || content)` (`MerkleTree::hash_leaf`)
* **Internal Node:** `SHA-256(left || right)` (`MerkleTree::combine_hashes`; odd leaf counts duplicate the trailing node)
* **Snapshot Binding:** `MerkleTree::from_snapshot(snapshot)` sorts entries deterministically by pillar name so the same `Snapshot` always yields the identical **Merkle Root Hash**.

### 1.1 How the Operator Validates the Merkle Tree

1. **Automated Offline Verification (`cortex-decode`):**
   When decrypting and inspecting a sealed report with `cortex-decode`, Cortex reconstructs the `MerkleTree` from the decrypted `Snapshot`, prints the Merkle Root, and runs `MerkleTree::generate_proof(idx)` + `MerkleTree::verify_proof_raw(...)` for every pillar (`src/bin/cortex-decode.rs`):
   ```text
   [*] Merkle Tree Root : <64-hex-char SHA-256 root>
   [*] Leaf Audit Count : 5 verified pillars
       [+] Pillar Armor      -> <16-hex-prefix> [VALID]
       [+] Pillar Scores     -> <16-hex-prefix> [VALID]
       [+] Pillar Surface    -> <16-hex-prefix> [VALID]
       [+] Pillar Vitals     -> <16-hex-prefix> [VALID]
       [+] Pillar Watchers   -> <16-hex-prefix> [VALID]
   [*] Tamper-Evident Verification: ALL PILLARS AUTHENTIC
   ```
   If any pillar fails inclusion verification, `cortex-decode` flags `[!] ... [INVALID]`.

2. **Forensic Custody Seal Verification (`.seal.json` / `verify_custody_seal`):**
   `create_forensic_custody_seal(snapshot)` binds `merkle_root_hex`, `timestamp_utc`, and the host's TPM 2.0 PCR quote (`tpm_attestation`) into `custody_signature_hex`. `verify_custody_seal(seal, snapshot)` recomputes the `MerkleTree` from the snapshot and verifies both `seal.merkle_root_hex == tree.root_hex()` and `custody_signature_hex`.

3. **Manual Out-of-Band Comparison (Live UI vs. Offline Decode):**
   In the GUI **Merkle & TPM Attestation** view (`src/ui/visualizers/merkle_graph.rs`), the operator can copy the **MERKLE ROOT HASH** at capture time into an incident ticket or custody log, then verify that `cortex-decode` reports the exact same root after air-gapped transfer.

### 1.2 Purpose of Displaying the 5 Leaf Digests

A single Merkle Root only proves *whether* the snapshot changed. Displaying the individual **Audit Pillar Leaf Digests** (`Armor`, `Scores`, `Surface`, `Vitals`, `Watchers`) provides three operational capabilities:

* **Tamper & Drift Localization:** Comparing leaf digests between a baseline scan and a follow-up scan immediately reveals **which specific pillar** changed—for example, distinguishing normal runtime drift in `Vitals` from security posture or kernel-hook changes in `Armor` or `Watchers`.
* **Per-Pillar Inclusion Proofs:** Each leaf digest binds a single pillar (`SHA-256(category:content)`), allowing `MerkleTree::verify_proof` / `verify_proof_raw` to prove a pillar belongs to the sealed root without exposing or re-parsing the raw telemetry of the other 4 pillars.
* **Zero-Exposure Audit Trail:** The UI provides a copy button beside each leaf digest so operators can record cryptographic fingerprints in tickets or SIEM logs without leaking sensitive host telemetry.

---

## 2. Hybrid Post-Quantum Report Encryption (`CRTXPQC1`)

Cortex's `.dat` exports use a **Hybrid Post-Quantum Envelope (`CRTXPQC1`)** implemented in [`src/utils/crypto_helper.rs`](../../src/utils/crypto_helper.rs) and [`src/exporter.rs`](../../src/exporter.rs):

| Layer | Primitive | Standard / Role |
| :--- | :--- | :--- |
| **Root Secret Input** | Operator Passphrase Prompt (or host `MachineGuid` fallback) | Portable operator passphrase or machine-bound key derivation |
| **Classical KDF** | `HKDF-SHA256` (`derive_report_key_with`) | Produces 32-byte `classical_key` |
| **Post-Quantum KEM** | **ML-KEM-1024** (`ml_kem::MlKem1024`) | **NIST FIPS 203 Category 5** lattice KEM; produces a **1568-byte** ciphertext (`MLKEM1024_CT_LEN`) and shared secret `kem_ss` |
| **Hybrid Key Mixing** | `HKDF-SHA256` (`seal_hybrid_mlkem1024`) | Mixes `kem_ss \|\| classical_key` into the 32-byte content encryption key |
| **Authenticated Cipher** | **AES-256-GCM** | Encrypts payload with a random 12-byte nonce (`thread_rng()`) and authenticates ciphertext |

### 2.1 Honest Security Scope

* **No Shor-Vulnerable Asymmetric Algorithms:** Cortex does not use RSA, ECDH, or ECDSA for report sealing. Shor's algorithm does not break symmetric KDFs, AES-256-GCM, or FIPS 203 ML-KEM-1024.
* **Symmetric Margin Against Grover:** Grover's quantum search halves brute-force work on symmetric keys, leaving **AES-256-GCM** with **128-bit post-quantum security**, which remains infeasible.
* **Passphrase Entropy Still Matters:** Because the root secret derives from the operator passphrase (or `MachineGuid`), real-world resistance against guessing/dictionary attacks still depends on choosing a **strong passphrase**.

### 2.2 How the Operator Proves & Tests PQC Encryption

1. **Inspect the `.dat` Binary Header Directly:**
   Every PQC-sealed `.dat` payload starts with the 8-byte magic header `CRTXPQC1` (`43 52 54 58 50 51 43 31`), followed by the **1568-byte** ML-KEM-1024 ciphertext, 12-byte nonce, and AES-256-GCM ciphertext:
   ```bash
   # Linux / macOS
   head -c 8 report.dat
   # Expected output: CRTXPQC1
   ```
   ```powershell
   # Windows PowerShell
   Format-Hex report.dat -Count 16
   ```

2. **Inspect Custody Seal Metadata:**
   Custody seal exports (`.seal.json`) stamp `"pqc_kem": "ml-kem-1024+hkdf-sha256"`.

3. **Run the Built-In Cryptographic Verification Suite:**
   ```bash
   cargo test --lib exporter::tests::test_export_to_txt_encrypted_seals_with_crtxpqc1
   cargo test --lib exporter::tests::test_pocket_brain_envelope_roundtrip
   cargo test --bin cortex-decode
   ```
   These tests verify the `CRTXPQC1` magic header, exact `1568`-byte ML-KEM-1024 ciphertext offset, `unseal_hybrid_mlkem1024` decapsulation, AES-256-GCM decryption, and tamper rejection.

4. **Live End-to-End CLI Verification:**
   ```bash
   ./cortex --cli
   # Press [e] to seal report.dat with an interactive passphrase prompt
   head -c 8 report.dat
   ./cortex-decode report.dat
   ```

---

## 3. Is SHA-256 on the Merkle Tree Quantum-Safe?

**Yes—for Cortex's Merkle integrity tree, SHA-256 is practically quantum-safe:**

* **Shor's algorithm does not break SHA-256.** Only Grover's quantum search applies to hash functions.
* **Preimage Resistance ($2^{128}$ quantum work):** Under Grover's algorithm, finding an input that hashes to a given SHA-256 digest drops from $2^{256}$ to **$2^{128}$** quantum operations, which remains computationally infeasible.
* **Collision Resistance:** Even theoretical quantum collision algorithms (BHT) require roughly $2^{85}$–$2^{128}$ work plus an impractical $O(2^{85})$ quantum memory, and cannot arbitrarily forge telemetry matching a captured live root hash and TPM PCR quote.
* **CNSA 2.0 Note:** Strict NSA CNSA 2.0 guidelines prefer `SHA-384` / `SHA-512` for long-term unencrypted archival signatures; for Cortex's 5-pillar tamper-evidence tree (and especially inside `CRTXPQC1`-encrypted envelopes), `SHA-256` provides full practical integrity protection.
