# Cortex Quantum-Safe (PQC) Readiness Reference

**Version:** 1.3.0-draft (Research & Architecture Baseline)  
**Classification:** zero-footprint design // Zero-Footprint Cryptographic Posture & CNSA 2.0 Inspection  

---

## 1. Executive Summary

Classical public-key cryptography (**RSA**, **ECDSA**, **ECDH / X25519**) is vulnerable to **Shor's algorithm** on cryptographically relevant quantum computers (CRQCs), exposing encrypted sessions and long-lived artifacts to **"Harvest Now, Decrypt Later" (HNDL)** attacks. Conversely, symmetric primitives with 256-bit keys (**AES-256-GCM**) and 256/384/512-bit hashes (**SHA-256**, **SHA-384**, **SHA-512**) remain quantum-resistant against **Grover's algorithm**.

This reference defines how **Cortex** inspects whether a target host is **Quantum-Safe / PQC-Ready** in accordance with:
* **NIST FIPS 203 (`ML-KEM`)** — Module-Lattice-Based Key-Encapsulation Mechanism
* **NIST FIPS 204 (`ML-DSA`)** — Module-Lattice-Based Digital Signature Algorithm
* **NIST FIPS 205 (`SLH-DSA`)** — Stateless Hash-Based Digital Signature Algorithm
* **NSA CNSA 2.0** — Commercial National Security Algorithm Suite 2.0 (`ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512`)

All Cortex PQC host inspection probes operate strictly under **zero-footprint design** rules: **zero-installation, zero drivers, zero network connections, and read-only introspection**.

---

## 2. Host Quantum-Safe Inspection Matrix

### 2.1 Windows 11 (24H2+) & Windows Server 2025 Probes
Microsoft integrated native `ML-KEM` and `ML-DSA` into **CNG / SymCrypt** and **Schannel** starting in Windows 11 24H2 (`Build >= 26100`) and Windows Server 2025. Crucially, **PQC TLS 1.3 key-exchange groups are disabled by default** and must be explicitly enabled locally or via Group Policy.

| Probe Target | Registry / OS Path | Value / Condition | Quantum-Safe Interpretation |
| :--- | :--- | :--- | :--- |
| **OS PQC Baseline** | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | `CurrentBuildNumber >= 26100` | CNG / SymCrypt PQC primitives available |
| **TLS 1.3 Client/Server** | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\Client` & `Server` | `Enabled=1`, `DisabledByDefault=0` | Required transport layer for Schannel PQC |
| **GPO PQC ECC Curves** | `HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002` | `EccCurves` (`REG_MULTI_SZ`) | Overrides local curve order if populated |
| **Local PQC ECC Curves** | `HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002` | `EccCurves` (`REG_MULTI_SZ`) | Must contain `x25519_mlkem768`, `secp256r1_mlkem768`, `secp384r1_mlkem1024`, or `mlkem*` |
| **Legacy TLS Hygiene** | `SCHANNEL\Protocols\TLS 1.0` & `TLS 1.1` | `Enabled=0`, `DisabledByDefault=1` | Prevents downgrade to classical-only handshakes |
| **Disk Encryption** | `HKLM\SOFTWARE\Policies\Microsoft\FVE` | `EncryptionMethodWithXtsOs >= 4` (`XTS-AES-256`) | CNSA 2.0 256-bit symmetric data-at-rest posture |

### 2.2 Linux Host Probes (Pure Read-Only)
| Probe Target | Inspection Mechanism | Quantum-Safe Interpretation |
| :--- | :--- | :--- |
| **OpenSSL 3.5+ / `oqsprovider`** | `openssl version` (`>= 3.5.0`) & `openssl list -tls-groups` / `/etc/ssl/openssl.cnf` | Native FIPS 203/204/205 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `ML-DSA`) |
| **OpenSSH 9.9+ / 10.0+** | `/etc/ssh/sshd_config`, `/etc/ssh/ssh_config`, `ssh -Q kex` | Negotiates `mlkem768x25519-sha256` or `sntrup761x25519-sha512` |
| **Kernel Crypto & FIPS** | `/proc/crypto` & `/proc/sys/crypto/fips_enabled` | Confirms `aes` (256-bit) and `sha384` / `sha512` kernel transforms |

---

## 3. Target Posture Classification & Scoring (`PqcRadar`)

| Verdict | Condition | `status_weight` | Operational Meaning |
| :--- | :--- | :---: | :--- |
| **QUANTUM-SAFE (HYBRID PQC)** | TLS 1.3 active + PQC hybrid group (`x25519_mlkem768` / `secp384r1_mlkem1024`) or Linux OpenSSL 3.5+ / OpenSSH `mlkem768x25519` active, and no legacy TLS 1.0/1.1 | `0.95` | Protected against HNDL transport interception |
| **PQC-CAPABLE (DISABLED)** | OS supports PQC (`Build >= 26100` or OpenSSL 3.5+), TLS 1.3 active, but PQC groups not enabled/prioritized | `0.55` | Ready for immediate one-command PQC activation |
| **QUANTUM-VULNERABLE (CLASSICAL ONLY)** | Pre-24H2 / legacy OpenSSL without PQC, TLS 1.3 disabled, or legacy TLS 1.0/1.1 active | `0.25` | High HNDL exposure; immediate remediation required |

---

## 4. Cortex Integration Architecture

```mermaid
flowchart LR
    PqcRadar["Sensor 19: PqcRadar<br/>(Windows CNG/Schannel + Linux OpenSSL/SSH)"] --> Snapshot["Snapshot (Armor Pillar)<br/>status_weight: 0.25 / 0.55 / 0.95"]
    Snapshot --> Mitre["MITRE Mapper<br/>T1600 / T1040 (HNDL Risk)"]
    Snapshot --> Seal["Hybrid ML-KEM-1024 + AES-256-GCM<br/>(*.dat / *.pocket.v2.json / *.seal.json)"]
    Seal --> Decode["cortex-decode --llm-prompt<br/>Offline Remediation Prompt"]
    Seal --> Sentinel["Sentinel Bridge<br/>Vector 10: HNDL / PQC Downgrade"]
```

### Cortex Envelope Cryptography (v1.3.0 Standard)
* **Current (`v1.0.0`):** `AES-256-GCM` + `HKDF-SHA256` + `SHA-256` Merkle tree (already symmetric quantum-resistant against Shor's algorithm).
* **Standardized (`v1.0.0`):** **Hybrid ML-KEM-1024** (`ml-kem` FIPS 203 + `HKDF-SHA256` + `AES-256-GCM`) key-wrapping standard for `.dat` envelopes, with automatic backward-compatible detection in `cortex-decode`.
