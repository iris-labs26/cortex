//! # CORTEX EXPORTER
//!
//! Writes the finished `Snapshot` to the operator's chosen directory. Cortex does
//! not open a socket here.
//!
//! * **Encrypted report:** `sys_diag_YYYY-MM-DD_HHMMSS.dat` is a 12-byte random
//!   nonce followed by AES-256-GCM ciphertext and tag. The key comes from
//!   `crypto_helper::derive_report_key`.
//! * **Plain-text report:** `cortex_report_YYYY-MM-DD_HHMMSS.txt` is skipped when
//!   `--no-plaintext` is set.
//! * **Pocket-Brain envelope:** `sys_diag_*.pocket.json` sits next to the `.dat`
//!   and holds the same ciphertext. Nothing in this module opens a socket.

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use chrono::Local;
use rand::{RngCore, thread_rng};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

pub mod attestation;
pub mod mitre;
pub mod playbook;
pub mod report;

use crate::models::Snapshot;

/// Exports the given security snapshot to a Hybrid ML-KEM-1024 + AES-256-GCM encrypted file.
pub fn export_to_json(snapshot: &Snapshot) -> Result<PathBuf, std::io::Error> {
    export_to_json_with_passphrase(snapshot, passphrase_from_env().as_deref())
}

/// Exports the encrypted snapshot using an explicit operator passphrase (or host binding when `None`).
pub fn export_to_json_with_passphrase(
    snapshot: &Snapshot,
    passphrase: Option<&str>,
) -> Result<PathBuf, std::io::Error> {
    let dir = resolved_output_dir()?;
    export_encrypted(snapshot, &dir, passphrase)
}

/// True when an env passphrase or Windows host machine binding is available for sealing.
pub fn has_sealing_secret() -> bool {
    crate::utils::crypto_helper::can_seal_report(passphrase_from_env().as_deref())
}

struct SealedPayload {
    kem_ct: Vec<u8>,
    nonce_bytes: [u8; 12],
    ciphertext: Vec<u8>,
}

fn seal_crtxpqc1_payload(
    plaintext: &[u8],
    passphrase: Option<&str>,
) -> Result<SealedPayload, std::io::Error> {
    if !crate::utils::crypto_helper::can_seal_report(passphrase) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to write the encrypted report without a secret. Set CORTEX_REPORT_PASSPHRASE.",
        ));
    }

    let mut classical_key = crate::utils::crypto_helper::derive_report_key_with(
        passphrase.filter(|value| !value.is_empty()),
    );
    let (kem_ct, mut key_bytes) =
        crate::utils::crypto_helper::seal_hybrid_mlkem1024(&classical_key);
    classical_key.zeroize();
    let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);
    key_bytes.zeroize();

    let mut nonce_bytes = [0u8; 12];
    thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| std::io::Error::other(format!("Encryption failed: {}", e)))?;

    Ok(SealedPayload {
        kem_ct,
        nonce_bytes,
        ciphertext,
    })
}

fn write_sealed_file(path: &Path, sealed: &SealedPayload) -> Result<(), std::io::Error> {
    let file = create_private(path)?;
    let mut writer = BufWriter::new(file);
    writer.write_all(crate::utils::crypto_helper::PQC_ENVELOPE_MAGIC)?;
    writer.write_all(&sealed.kem_ct)?;
    writer.write_all(&sealed.nonce_bytes)?;
    writer.write_all(&sealed.ciphertext)?;
    writer.flush()?;
    Ok(())
}

/// Returns true when `--pocket` was passed to emit `.pocket.json` and `.pocket.v2.json`.
pub fn pocket_exports_enabled() -> bool {
    std::env::args().any(|arg| arg == "--pocket")
}

/// Writes `sys_diag_*.dat` and `.seal.json` (plus `.pocket.*` only when `--pocket` is set).
pub(crate) fn export_encrypted(
    snapshot: &Snapshot,
    dir: &Path,
    passphrase: Option<&str>,
) -> Result<PathBuf, std::io::Error> {
    export_encrypted_with_pocket(snapshot, dir, passphrase, pocket_exports_enabled())
}

/// Writes `sys_diag_*.dat` and `.seal.json`, optionally emitting cleartext `.pocket.*` files.
pub(crate) fn export_encrypted_with_pocket(
    snapshot: &Snapshot,
    dir: &Path,
    passphrase: Option<&str>,
    emit_pocket: bool,
) -> Result<PathBuf, std::io::Error> {
    let json_payload = serde_json::to_string_pretty(snapshot)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let sealed = seal_crtxpqc1_payload(json_payload.as_bytes(), passphrase)?;

    let timestamp = Local::now().format("%Y-%m-%d_%H%M%S").to_string();
    let filename = format!("sys_diag_{}.dat", timestamp);
    std::fs::create_dir_all(dir)?;
    let path = dir.join(&filename);
    write_sealed_file(&path, &sealed)?;

    if emit_pocket {
        let pocket = pocket_path_for(&path);
        let envelope = serde_json::json!({
            "schema": "iris.pocket-brain.snapshot.v1",
            "engine": "cortex",
            "version": env!("CARGO_PKG_VERSION"),
            "encoding": "aes-256-gcm",
            "kdf": "hkdf-sha256",
            "pqc_kem": "ml-kem-1024+hkdf-sha256",
            "kem_ct_hex": hex_encode(&sealed.kem_ct),
            "nonce_hex": hex_encode(&sealed.nonce_bytes),
            "ciphertext_hex": hex_encode(&sealed.ciphertext),
        });
        let body = serde_json::to_vec_pretty(&envelope)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let pocket_write = (|| -> std::io::Result<()> {
            let mut pocket_file = create_private(&pocket)?;
            pocket_file.write_all(&body)?;
            Ok(())
        })();
        if let Err(error) = pocket_write {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(&pocket);
            return Err(error);
        }

        let pocket_v2 = pocket_v2_path_for(&path);
        let envelope_v2 = mitre::create_pocket_brain_v2_envelope(
            snapshot,
            hex_encode(&sealed.nonce_bytes),
            hex_encode(&sealed.ciphertext),
        );
        if let Ok(body_v2) = serde_json::to_vec_pretty(&envelope_v2)
            && let Ok(mut v2_file) = create_private(&pocket_v2)
        {
            let _ = v2_file.write_all(&body_v2);
        }
    }

    let seal_path = seal_path_for(&path);
    let custody_seal = attestation::create_forensic_custody_seal(snapshot);
    if let Ok(body_seal) = serde_json::to_vec_pretty(&custody_seal)
        && let Ok(mut seal_file) = create_private(&seal_path)
    {
        let _ = seal_file.write_all(&body_seal);
    }

    crate::utils::cortex_log(
        "@exporter_core",
        "REPORT_EXFIL",
        &format!("Encrypted audit report saved to {filename}"),
    );

    Ok(path)
}

/// `sys_diag_*.dat` and `sys_diag_*.pocket.json` share one directory and one ciphertext.
pub fn pocket_path_for(dat: &Path) -> PathBuf {
    let name = dat
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("sys_diag.dat");
    let pocket = match name.strip_suffix(".dat") {
        Some(stem) => format!("{stem}.pocket.json"),
        None => format!("{name}.pocket.json"),
    };
    dat.with_file_name(pocket)
}

/// `sys_diag_*.dat` and `sys_diag_*.pocket.v2.json` (Pocket-Brain v2 RAG envelope).
pub fn pocket_v2_path_for(dat: &Path) -> PathBuf {
    let name = dat
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("sys_diag.dat");
    let pocket = match name.strip_suffix(".dat") {
        Some(stem) => format!("{stem}.pocket.v2.json"),
        None => format!("{name}.pocket.v2.json"),
    };
    dat.with_file_name(pocket)
}

/// `sys_diag_*.dat` and `sys_diag_*.seal.json` (Forensic chain-of-custody seal).
pub fn seal_path_for(dat: &Path) -> PathBuf {
    let name = dat
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("sys_diag.dat");
    let seal = match name.strip_suffix(".dat") {
        Some(stem) => format!("{stem}.seal.json"),
        None => format!("{name}.seal.json"),
    };
    dat.with_file_name(seal)
}

fn format_txt_report(snapshot: &Snapshot, timestamp_report: &str) -> String {
    report::format_comprehensive_report(snapshot, timestamp_report, false)
}

/// Exports the formatted text audit report sealed with Hybrid ML-KEM-1024 + AES-256-GCM (`*.txt.dat`).
pub fn export_to_txt_encrypted(
    snapshot: &Snapshot,
    passphrase: Option<&str>,
) -> Result<PathBuf, std::io::Error> {
    let now = Local::now();
    let timestamp_file = now.format("%Y-%m-%d_%H%M%S").to_string();
    let timestamp_report = now.format("%Y-%m-%d %H:%M:%S").to_string();
    let report = format_txt_report(snapshot, &timestamp_report);
    let sealed = seal_crtxpqc1_payload(report.as_bytes(), passphrase)?;

    let dir = resolved_output_dir()?;
    std::fs::create_dir_all(&dir)?;
    let filename = format!("cortex_report_{}.txt.dat", timestamp_file);
    let path = dir.join(&filename);
    write_sealed_file(&path, &sealed)?;

    crate::utils::cortex_log(
        "@exporter_core",
        "ENCRYPTED_TXT_EXPORT",
        &format!("Encrypted text audit report sealed to {}", filename),
    );
    Ok(path)
}

/// Exports the given security snapshot to a human-readable plain-text file.
pub fn export_to_txt(snapshot: &Snapshot) -> Result<PathBuf, std::io::Error> {
    let now = Local::now();
    let timestamp_file = now.format("%Y-%m-%d_%H%M%S").to_string();
    let timestamp_report = now.format("%Y-%m-%d %H:%M:%S").to_string();

    let filename = format!("cortex_report_{}.txt", timestamp_file);
    let path = resolved_output_dir()?.join(&filename);
    let report = format_txt_report(snapshot, &timestamp_report);

    let mut file = create_private(&path)?;
    file.write_all(report.as_bytes())?;

    crate::utils::cortex_log(
        "@exporter_core",
        "REPORT_EXPORT",
        &format!("Plain-text audit report saved to {}", filename),
    );

    Ok(path)
    // Cleanup of the local shadow log is handled by the main engine lifecycle.
}

/// True when `--output` is present and its value is a real directory path.
pub fn output_explicit() -> bool {
    let args: Vec<String> = std::env::args().collect();
    parse_output_flag(&args).ok().flatten().is_some()
}

/// `--output` needs a following path. A missing value, or another flag, is rejected
/// and is not created as a directory.
pub fn parse_output_flag(args: &[String]) -> Result<Option<PathBuf>, std::io::Error> {
    let Some(index) = args.iter().position(|arg| arg == "--output") else {
        return Ok(None);
    };
    match args.get(index + 1) {
        Some(value) if !value.is_empty() && !value.starts_with("--") => {
            Ok(Some(PathBuf::from(value)))
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "--output requires a directory path",
        )),
    }
}

/// Resolves the `--output <dir>` directory (creating it if needed) or defaults to `.`.
pub fn resolved_output_dir() -> Result<PathBuf, std::io::Error> {
    let args: Vec<String> = std::env::args().collect();
    match parse_output_flag(&args)? {
        Some(dir) => {
            std::fs::create_dir_all(&dir)?;
            Ok(dir)
        }
        None => Ok(PathBuf::from(".")),
    }
}

/// True when `CORTEX_REPORT_PASSPHRASE` is set and non-empty in the environment.
pub fn has_env_passphrase() -> bool {
    passphrase_from_env().is_some()
}

fn passphrase_from_env() -> Option<String> {
    std::env::var("CORTEX_REPORT_PASSPHRASE")
        .ok()
        .filter(|value| !value.is_empty())
}

fn create_private(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    if let Err(error) = restrict_to_current_user(path) {
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(file)
}

/// Replace the DACL so only the current user can read or write the report.
#[cfg(windows)]
fn restrict_to_current_user(path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW, SetNamedSecurityInfoW,
        TRUSTEE_IS_SID, TRUSTEE_IS_USER,
    };
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetTokenInformation, NO_INHERITANCE,
        OBJECT_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::PWSTR;

    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        let mut buffer = vec![0u8; needed as usize];
        let queried = GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        queried.map_err(|error| std::io::Error::other(error.to_string()))?;

        let user = &*(buffer.as_ptr() as *const TOKEN_USER);
        let mut entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: 0x1000_0000, // GENERIC_ALL
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            ..EXPLICIT_ACCESS_W::default()
        };
        entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entry.Trustee.TrusteeType = TRUSTEE_IS_USER;
        entry.Trustee.ptstrName = PWSTR(user.User.Sid.0.cast());

        let mut acl = std::ptr::null_mut();
        let built = SetEntriesInAclW(Some(&[entry]), None, &mut acl);
        if built.is_err() {
            return Err(std::io::Error::other("Could not build a user-only DACL"));
        }

        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let info = OBJECT_SECURITY_INFORMATION(
            DACL_SECURITY_INFORMATION.0 | PROTECTED_DACL_SECURITY_INFORMATION.0,
        );
        let applied = SetNamedSecurityInfoW(
            windows::core::PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            info,
            None,
            None,
            Some(acl),
            None,
        );
        let _ = LocalFree(Some(HLOCAL(acl.cast())));
        if applied.is_err() {
            return Err(std::io::Error::other(
                "Could not restrict the report to the current user",
            ));
        }
        Ok(())
    }
}

/// True when plaintext report export is allowed for the current process arguments.
///
/// `--headless` defaults to encrypt-only unless `--plaintext` is explicitly passed.
/// `--no-plaintext` always suppresses plaintext exports.
pub fn plaintext_exports_allowed() -> bool {
    let args: Vec<String> = std::env::args().collect();
    plaintext_exports_allowed_for(&args)
}

/// Evaluates whether plaintext `.txt` export is allowed for the given CLI argument slice.
pub fn plaintext_exports_allowed_for(args: &[String]) -> bool {
    if args.iter().any(|arg| arg == "--no-plaintext") {
        return false;
    }
    if args.iter().any(|arg| arg == "--headless") {
        return args.iter().any(|arg| arg == "--plaintext");
    }
    true
}

/// Writes the ASCII report only when plaintext export is allowed.
pub fn export_to_txt_if_allowed(snapshot: &Snapshot) -> Result<Option<PathBuf>, std::io::Error> {
    if !plaintext_exports_allowed() {
        crate::utils::cortex_log(
            "@exporter_core",
            "PLAINTEXT_SUPPRESSED",
            "Plaintext report suppressed (headless encrypt-by-default or --no-plaintext).",
        );
        return Ok(None);
    }
    export_to_txt(snapshot).map(Some)
}

/// Encrypted snapshot body for a local Pocket-Brain / ZeroClaw intake.
/// This builds the document only. Cortex does not open a network connection.
pub fn pocket_brain_envelope(snapshot: &Snapshot) -> Result<serde_json::Value, std::io::Error> {
    seal_envelope(snapshot, passphrase_from_env().as_deref())
}

pub(crate) fn seal_envelope(
    snapshot: &Snapshot,
    passphrase: Option<&str>,
) -> Result<serde_json::Value, std::io::Error> {
    if !crate::utils::crypto_helper::can_seal_report(passphrase) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to seal the envelope without a secret. Set CORTEX_REPORT_PASSPHRASE.",
        ));
    }
    let json_payload = serde_json::to_string(snapshot)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut classical_key = crate::utils::crypto_helper::derive_report_key_with(
        passphrase.filter(|value| !value.is_empty()),
    );
    let (kem_ct, mut key_bytes) =
        crate::utils::crypto_helper::seal_hybrid_mlkem1024(&classical_key);
    classical_key.zeroize();
    let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);
    key_bytes.zeroize();
    let mut nonce_bytes = [0u8; 12];
    thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, json_payload.as_bytes())
        .map_err(|e| std::io::Error::other(format!("Encryption failed: {}", e)))?;

    Ok(serde_json::json!({
        "schema": "iris.pocket-brain.snapshot.v1",
        "engine": "cortex",
        "version": "1.3.0",
        "encoding": "aes-256-gcm",
        "kdf": "hkdf-sha256",
        "pqc_kem": "ml-kem-1024+hkdf-sha256",
        "kem_ct_hex": hex_encode(&kem_ct),
        "nonce_hex": hex_encode(&nonce_bytes),
        "ciphertext_hex": hex_encode(&ciphertext),
    }))
}

#[cfg(test)]
fn hex_decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index + 1 < bytes.len() {
        let high = hex_val(bytes[index]);
        let low = hex_val(bytes[index + 1]);
        out.push((high << 4) | low);
        index += 2;
    }
    out
}

#[cfg(test)]
fn hex_val(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{SensorCategory, SensorResult, Snapshot};
    use std::fs;

    fn sample_snapshot() -> Snapshot {
        Snapshot::from_results(vec![
            SensorResult::new(SensorCategory::Armor, "Armor Test"),
            SensorResult::new(SensorCategory::Vitals, "Vitals Test"),
        ])
    }

    #[test]
    fn test_derive_report_key_length() {
        let key = crate::utils::crypto_helper::derive_report_key_with(Some("unit-test-pass"));
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn output_flag_rejects_a_following_switch() {
        let missing = vec!["cortex".to_string(), "--output".to_string()];
        assert!(parse_output_flag(&missing).is_err());
        let switched = vec![
            "cortex".to_string(),
            "--output".to_string(),
            "--no-plaintext".to_string(),
        ];
        assert!(parse_output_flag(&switched).is_err());
        let accepted = vec![
            "cortex".to_string(),
            "--output".to_string(),
            "/tmp/cortex-out".to_string(),
        ];
        assert_eq!(
            parse_output_flag(&accepted).unwrap().unwrap(),
            PathBuf::from("/tmp/cortex-out")
        );
    }

    #[test]
    #[cfg(not(windows))]
    fn empty_passphrase_writes_no_report() {
        let snapshot = sample_snapshot();
        let dir = std::env::temp_dir().join(format!("cortex-refuse-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let error = export_encrypted(&snapshot, &dir, None).unwrap_err();
        assert!(error.to_string().contains("CORTEX_REPORT_PASSPHRASE"));
        assert!(!dir.exists());
        let envelope = seal_envelope(&snapshot, None).unwrap_err();
        assert!(envelope.to_string().contains("CORTEX_REPORT_PASSPHRASE"));
    }

    #[test]
    fn test_export_to_json_and_decryption() {
        let snapshot = sample_snapshot();
        let dir = std::env::temp_dir().join(format!("cortex-seal-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = export_encrypted_with_pocket(&snapshot, &dir, Some("unit-test-pass"), true)
            .expect("Export failed");
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Now attempt to decrypt and verify Hybrid ML-KEM-1024 envelope
        let encrypted_data = fs::read(&path).expect("Read failed");
        let pqc_hdr = crate::utils::crypto_helper::PQC_ENVELOPE_MAGIC.len()
            + crate::utils::crypto_helper::MLKEM1024_CT_LEN;
        assert!(encrypted_data.len() > pqc_hdr + 12);
        assert!(encrypted_data.starts_with(crate::utils::crypto_helper::PQC_ENVELOPE_MAGIC));

        let kem_ct =
            &encrypted_data[crate::utils::crypto_helper::PQC_ENVELOPE_MAGIC.len()..pqc_hdr];
        let nonce_bytes = &encrypted_data[pqc_hdr..pqc_hdr + 12];
        let ciphertext = &encrypted_data[pqc_hdr + 12..];

        let classical = crate::utils::crypto_helper::derive_report_key_with(Some("unit-test-pass"));
        let key_bytes =
            crate::utils::crypto_helper::unseal_hybrid_mlkem1024(&classical, kem_ct).unwrap();
        let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(nonce_bytes);

        // Sanity check: Decrypting with wrong nonce should fail
        let wrong_nonce = Nonce::from_slice(&[0u8; 12]);
        assert!(cipher.decrypt(wrong_nonce, ciphertext).is_err());

        let decrypted_bytes = cipher
            .decrypt(nonce, ciphertext)
            .expect("Decryption failed");
        let decrypted_snapshot: Snapshot =
            serde_json::from_slice(&decrypted_bytes).expect("JSON failed");

        assert_eq!(decrypted_snapshot.armor_summary, snapshot.armor_summary);
        assert_eq!(decrypted_snapshot.vitals_summary, snapshot.vitals_summary);
        assert!(
            (decrypted_snapshot.confidence_score - snapshot.confidence_score).abs() < f32::EPSILON
        );

        let pocket = pocket_path_for(&path);
        let pocket_text = fs::read_to_string(&pocket).expect("pocket envelope");
        assert!(pocket_text.contains("iris.pocket-brain.snapshot.v1"));
        assert!(!pocket_text.contains("Armor Test"));
        let pocket_json: serde_json::Value = serde_json::from_str(&pocket_text).unwrap();
        assert_eq!(
            hex_decode(pocket_json["nonce_hex"].as_str().unwrap()),
            nonce_bytes
        );
        assert_eq!(
            hex_decode(pocket_json["ciphertext_hex"].as_str().unwrap()),
            ciphertext
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&pocket).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let pocket_v2 = pocket_v2_path_for(&path);
        let pocket_v2_text = fs::read_to_string(&pocket_v2).expect("pocket v2 envelope");
        assert!(pocket_v2_text.contains("iris.pocket-brain.snapshot.v2"));

        let seal_file = seal_path_for(&path);
        let seal_text = fs::read_to_string(&seal_file).expect("seal envelope");
        assert!(seal_text.contains("iris.attestation.v1"));

        // Cleanup
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&pocket);
        let _ = fs::remove_file(&pocket_v2);
        let _ = fs::remove_file(&seal_file);

        // Default export without --pocket omits cleartext .pocket.* files
        let default_path =
            export_encrypted_with_pocket(&snapshot, &dir, Some("unit-test-pass"), false)
                .expect("Default export failed");
        assert!(!pocket_path_for(&default_path).exists());
        assert!(!pocket_v2_path_for(&default_path).exists());
        assert!(seal_path_for(&default_path).exists());
        let _ = fs::remove_file(&default_path);
        let _ = fs::remove_file(seal_path_for(&default_path));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pocket_brain_envelope_roundtrip() {
        let snapshot =
            Snapshot::from_results(vec![SensorResult::new(SensorCategory::Armor, "Armor Test")]);
        let envelope = seal_envelope(&snapshot, Some("unit-test-pass")).expect("envelope");
        assert_eq!(envelope["schema"], "iris.pocket-brain.snapshot.v1");
        assert_eq!(envelope["kdf"], "hkdf-sha256");
        assert_eq!(envelope["pqc_kem"], "ml-kem-1024+hkdf-sha256");
        let kem_ct = hex_decode(envelope["kem_ct_hex"].as_str().unwrap());
        let nonce = hex_decode(envelope["nonce_hex"].as_str().unwrap());
        let ciphertext = hex_decode(envelope["ciphertext_hex"].as_str().unwrap());
        let classical = crate::utils::crypto_helper::derive_report_key_with(Some("unit-test-pass"));
        let key_bytes =
            crate::utils::crypto_helper::unseal_hybrid_mlkem1024(&classical, &kem_ct).unwrap();
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
        let plain = cipher
            .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
            .expect("decrypt envelope");
        let decoded: Snapshot = serde_json::from_slice(&plain).unwrap();
        assert_eq!(decoded.armor_summary, snapshot.armor_summary);
    }

    #[test]
    fn test_export_to_txt() {
        let snapshot =
            Snapshot::from_results(vec![SensorResult::new(SensorCategory::Armor, "Armor Test")]);

        let path = export_to_txt(&snapshot).expect("TXT Export failed");
        assert!(path.exists());

        let content = fs::read_to_string(&path).expect("Read TXT failed");
        assert!(content.contains("CORTEX SECURITY AUDIT REPORT"));
        assert!(content.contains("Armor Test"));

        let _ = fs::remove_file(path);
    }

    #[test]
    fn test_parse_output_flag_variants_and_hex_decode() {
        // --output <dir>
        let ok1 = parse_output_flag(&[
            "cortex".to_string(),
            "--output".to_string(),
            "/tmp/out".to_string(),
        ])
        .unwrap();
        assert_eq!(ok1, Some(PathBuf::from("/tmp/out")));

        // --output=<dir> is not matched by `--output` exact flag check -> None
        let ok2 =
            parse_output_flag(&["cortex".to_string(), "--output=/tmp/out2".to_string()]).unwrap();
        assert_eq!(ok2, None);

        // Missing value or flag as value -> Err
        assert!(parse_output_flag(&["cortex".to_string(), "--output".to_string()]).is_err());
        assert!(
            parse_output_flag(&[
                "cortex".to_string(),
                "--output".to_string(),
                "--cli".to_string()
            ])
            .is_err()
        );
        assert!(
            parse_output_flag(&["cortex".to_string(), "--output".to_string(), "".to_string()])
                .is_err()
        );
        assert_eq!(parse_output_flag(&["cortex".to_string()]).unwrap(), None);

        // Uppercase + invalid hex nibbles
        assert_eq!(hex_decode("DEADBEEF"), vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(hex_decode("0z"), vec![0x00]);
        assert_eq!(hex_decode("A"), Vec::<u8>::new());

        // Pocket brain envelope helper (requires CORTEX_REPORT_PASSPHRASE or host ID)
        let snap = Snapshot::from_results(vec![SensorResult::new(SensorCategory::Vitals, "OK")]);
        match pocket_brain_envelope(&snap) {
            Ok(env) => assert_eq!(env["schema"], "iris.pocket-brain.snapshot.v1"),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput),
        }
        let _ = output_explicit();
    }

    #[test]
    fn test_plaintext_exports_allowed_for_headless_and_cli() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert!(!plaintext_exports_allowed_for(&s(&[
            "cortex",
            "--headless"
        ])));
        assert!(plaintext_exports_allowed_for(&s(&[
            "cortex",
            "--headless",
            "--plaintext"
        ])));
        assert!(!plaintext_exports_allowed_for(&s(&[
            "cortex",
            "--headless",
            "--plaintext",
            "--no-plaintext"
        ])));
        assert!(plaintext_exports_allowed_for(&s(&["cortex", "--cli"])));
        assert!(!plaintext_exports_allowed_for(&s(&[
            "cortex",
            "--cli",
            "--no-plaintext"
        ])));
    }

    #[test]
    fn test_export_to_txt_encrypted_seals_with_crtxpqc1() {
        let snap = Snapshot::from_results(vec![SensorResult::new(SensorCategory::Vitals, "OK")]);
        let path = export_to_txt_encrypted(&snap, Some("txt-secret-2026")).unwrap();
        assert!(path.to_string_lossy().ends_with(".txt.dat"));
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(crate::utils::crypto_helper::PQC_ENVELOPE_MAGIC));
        let _ = fs::remove_file(path);
    }
}
