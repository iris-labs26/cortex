//! Shared report key derivation for the engine and `cortex --decode`.
//!
//! HKDF-SHA256 replaces the 31-byte XOR mask (CRTX-06). A passphrase makes the
//! report portable. Without one, the key is bound to the host `MachineGuid`
//! when that value exists, so the file does not decrypt on another machine.

use hkdf::Hkdf;
use ml_kem::{
    Ciphertext, KemCore, MlKem1024,
    kem::{Decapsulate, Encapsulate},
};
use rand::rngs::OsRng;
use sha2::Sha256;
use zeroize::Zeroize;

const SALT: &[u8] = b"CORTEX_GHOST_SALT_2024";
const INFO: &[u8] = b"cortex-aes-256-gcm-v1";
const MLKEM_SEED_INFO: &[u8] = b"cortex-mlkem1024-seed-v1";
const HYBRID_INFO: &[u8] = b"cortex-hybrid-mlkem1024-aes256gcm-v1";
const DEFAULT_IKM: &[u8] = b"IRIS_STUDIO_INTERNAL_SECRET_KDF";

/// Magic header identifying Cortex v1.3.0+ Hybrid ML-KEM-1024 sealed `.dat` reports.
pub const PQC_ENVELOPE_MAGIC: &[u8; 8] = b"CRTXPQC1";
/// FIPS 203 ML-KEM-1024 ciphertext length in bytes.
pub const MLKEM1024_CT_LEN: usize = 1568;

/// Deterministically derives `(d, z)` 64-byte ML-KEM-1024 keygen seed from the classical HKDF key.
pub fn derive_mlkem1024_seed(classical_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(SALT), classical_key);
    let mut okm = [0u8; 64];
    hk.expand(MLKEM_SEED_INFO, &mut okm)
        .expect("64-byte HKDF output is within SHA-256 limit");
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    d.copy_from_slice(&okm[..32]);
    z.copy_from_slice(&okm[32..]);
    okm.zeroize();
    (d, z)
}

/// Encapsulates an ephemeral ML-KEM-1024 shared secret and combines it with `classical_key`
/// via HKDF-SHA256 to produce a quantum-safe 32-byte AES-256-GCM content encryption key.
#[allow(dead_code)]
pub fn seal_hybrid_mlkem1024(classical_key: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let (mut d, mut z) = derive_mlkem1024_seed(classical_key);
    let (_dk, ek) = MlKem1024::generate_deterministic(&d.into(), &z.into());
    d.zeroize();
    z.zeroize();

    let (kem_ct, mut kem_ss) = ek
        .encapsulate(&mut OsRng)
        .expect("ML-KEM-1024 encapsulation is infallible");

    let mut ikm = Vec::with_capacity(kem_ss.len() + classical_key.len());
    ikm.extend_from_slice(kem_ss.as_slice());
    ikm.extend_from_slice(classical_key);
    kem_ss.zeroize();

    let hk = Hkdf::<Sha256>::new(Some(SALT), &ikm);
    ikm.zeroize();
    let mut aes_key = [0u8; 32];
    hk.expand(HYBRID_INFO, &mut aes_key)
        .expect("32-byte HKDF output is within SHA-256 limit");

    (kem_ct.as_slice().to_vec(), aes_key)
}

/// Decapsulates `kem_ct_bytes` using the ML-KEM-1024 decapsulation key derived from `classical_key`
/// and reconstructs the hybrid 32-byte AES-256-GCM content encryption key.
#[allow(dead_code)]
pub fn unseal_hybrid_mlkem1024(classical_key: &[u8; 32], kem_ct_bytes: &[u8]) -> Option<[u8; 32]> {
    if kem_ct_bytes.len() != MLKEM1024_CT_LEN {
        return None;
    }
    let (mut d, mut z) = derive_mlkem1024_seed(classical_key);
    let (dk, _ek) = MlKem1024::generate_deterministic(&d.into(), &z.into());
    d.zeroize();
    z.zeroize();

    let ct: Ciphertext<MlKem1024> = kem_ct_bytes.try_into().ok()?;
    let mut kem_ss = dk.decapsulate(&ct).ok()?;

    let mut ikm = Vec::with_capacity(kem_ss.len() + classical_key.len());
    ikm.extend_from_slice(kem_ss.as_slice());
    ikm.extend_from_slice(classical_key);
    kem_ss.zeroize();

    let hk = Hkdf::<Sha256>::new(Some(SALT), &ikm);
    ikm.zeroize();
    let mut aes_key = [0u8; 32];
    hk.expand(HYBRID_INFO, &mut aes_key)
        .expect("32-byte HKDF output is within SHA-256 limit");
    Some(aes_key)
}

/// Derives the 32-byte AES-256 key.
///
/// `CORTEX_REPORT_PASSPHRASE`, when set, is the operator secret and skips host binding.
#[allow(dead_code)]
pub fn derive_report_key() -> [u8; 32] {
    let from_env = std::env::var("CORTEX_REPORT_PASSPHRASE").ok();
    let passphrase = from_env.as_deref().filter(|value| !value.is_empty());
    derive_report_key_with(passphrase)
}

/// Same derivation with an explicit passphrase. `None` uses the built-in IKM
/// plus the local machine id when Windows can read it.
pub fn derive_report_key_with(passphrase: Option<&str>) -> [u8; 32] {
    let mut ikm = Vec::new();
    if let Some(passphrase) = passphrase.filter(|value| !value.is_empty()) {
        ikm.extend_from_slice(b"passphrase:");
        ikm.extend_from_slice(passphrase.as_bytes());
    } else {
        ikm.extend_from_slice(DEFAULT_IKM);
        if let Some(machine_id) = machine_binding() {
            ikm.extend_from_slice(b"|host:");
            ikm.extend_from_slice(machine_id.as_bytes());
        }
    }

    let hk = Hkdf::<Sha256>::new(Some(SALT), &ikm);
    ikm.zeroize();
    let mut okm = [0u8; 32];
    hk.expand(INFO, &mut okm)
        .expect("32-byte HKDF output is within the SHA-256 limit");
    okm
}

/// A report may be sealed when the operator set a passphrase or this host has a machine id.
/// The built-in HKDF input alone is not a secret.
///
/// The decoder compiles this file and does not seal reports, so the function is unused there.
#[allow(dead_code)]
pub fn can_seal_report(passphrase: Option<&str>) -> bool {
    passphrase.is_some_and(|value| !value.is_empty()) || machine_binding().is_some()
}

/// Host id used as key binding. Empty on non-Windows and when the value is absent.
#[cfg(windows)]
fn machine_binding() -> Option<String> {
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
    };
    use windows::core::PCWSTR;

    unsafe {
        let mut h_key = HKEY::default();
        let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Cryptography"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut h_key,
        )
        .is_err()
        {
            return None;
        }

        let name: Vec<u16> = "MachineGuid".encode_utf16().chain(Some(0)).collect();
        let mut data_type = REG_SZ;
        let mut buf = vec![0u16; 64];
        let mut size = (buf.len() * 2) as u32;
        let status = RegQueryValueExW(
            h_key,
            PCWSTR(name.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut size),
        );
        let _ = RegCloseKey(h_key);
        if status.is_err() || data_type != REG_SZ {
            return None;
        }
        let chars = (size as usize / 2).saturating_sub(1);
        let guid = String::from_utf16_lossy(&buf[..chars.min(buf.len())]);
        let guid = guid.trim_matches(char::from(0)).trim().to_string();
        if guid.is_empty() { None } else { Some(guid) }
    }
}

#[cfg(not(windows))]
fn machine_binding() -> Option<String> {
    None
}

/// Replaces IPv4 addresses and obvious secrets before they reach a log line.
#[cfg_attr(not(test), allow(dead_code))]
pub fn sanitize_opsec(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for token in input.split_inclusive(|ch: char| ch.is_whitespace()) {
        let (word, space) = split_trailing_ws(token);
        if looks_like_ipv4(word) {
            out.push_str("REDACTED_ADDR");
        } else if let Some(rest) = strip_secret_prefix(word) {
            out.push_str(rest);
        } else {
            out.push_str(word);
        }
        out.push_str(space);
    }
    out
}

#[cfg_attr(not(test), allow(dead_code))]
fn split_trailing_ws(token: &str) -> (&str, &str) {
    let end = token.trim_end_matches(char::is_whitespace).len();
    (&token[..end], &token[end..])
}

#[cfg_attr(not(test), allow(dead_code))]
fn looks_like_ipv4(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.chars().all(|ch| ch.is_ascii_digit())
                && part.parse::<u8>().is_ok()
        })
}

#[cfg(test)]
fn legacy_xor_mask() -> [u8; 32] {
    let mut key = [0u8; 32];
    let salt = b"CORTEX_GHOST_SALT_2024";
    for (i, byte) in b"IRIS_STUDIO_INTERNAL_SECRET_KDF".iter().enumerate() {
        if i < 32 {
            key[i] = byte ^ salt[i % salt.len()];
        }
    }
    key
}

#[cfg_attr(not(test), allow(dead_code))]
fn strip_secret_prefix(token: &str) -> Option<&'static str> {
    let lower = token.to_ascii_lowercase();
    for prefix in ["password=", "passwd=", "token=", "secret=", "apikey="] {
        if lower.starts_with(prefix) {
            return Some("REDACTED_SECRET");
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_key_is_full_width_and_stable() {
        let key = derive_report_key_with(None);
        assert_eq!(key.len(), 32);
        assert_ne!(key, [0u8; 32]);
        assert_eq!(key, derive_report_key_with(None));
        assert_ne!(
            key,
            legacy_xor_mask(),
            "HKDF must not reproduce the truncated XOR key"
        );
    }

    #[test]
    fn empty_passphrase_without_a_machine_id_cannot_seal() {
        if machine_binding().is_none() {
            assert!(!can_seal_report(None));
            assert!(!can_seal_report(Some("")));
        }
        assert!(can_seal_report(Some("lab-passphrase")));
    }

    #[test]
    fn passphrase_changes_the_key() {
        let host = derive_report_key_with(None);
        let lab = derive_report_key_with(Some("lab-passphrase"));
        assert_ne!(host, lab);
        assert_eq!(lab, derive_report_key_with(Some("lab-passphrase")));
    }

    #[test]
    fn sanitize_redacts_addresses_and_secrets() {
        let cleaned = sanitize_opsec("seen 10.1.2.3 password=hunter2 ok");
        assert!(!cleaned.contains("10.1.2.3"));
        assert!(cleaned.contains("REDACTED_ADDR"));
        assert!(!cleaned.contains("hunter2"));
        assert!(cleaned.contains("REDACTED_SECRET"));
    }
}
