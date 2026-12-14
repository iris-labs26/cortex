//! # CORTEX REGISTRY HELPER
//!
//! Direct Win32 registry reads for hardening checks. Callers must be able to
//! tell a missing value from a denied read and from a value that is not a DWORD.

#[cfg(windows)]
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, WIN32_ERROR,
};
#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ,
    REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::PCWSTR;

/// Outcome of a DWORD registry read.
///
/// `Missing` is a completed read of an absent key or value. `AccessDenied` and
/// `WrongType` are not evidence of a secure default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DwordRead {
    Value(u32),
    Missing,
    AccessDenied,
    WrongType,
    Unsupported,
}

/// Outcome of a string registry read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SzRead {
    Value(String),
    Missing,
    AccessDenied,
    WrongType,
    Unsupported,
}

/// Outcome of a `REG_MULTI_SZ` multi-string registry read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultiSzRead {
    Values(Vec<String>),
    Missing,
    AccessDenied,
    WrongType,
    Unsupported,
}

/// Parses a raw UTF-16LE `REG_MULTI_SZ` byte buffer into non-empty strings.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn parse_multi_sz_bytes(buffer: &[u8]) -> Vec<String> {
    let wide: Vec<u16> = buffer
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    wide.split(|&unit| unit == 0)
        .filter(|slice| !slice.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

#[cfg(windows)]
fn classify_win32(code: WIN32_ERROR) -> DwordRead {
    if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
        DwordRead::Missing
    } else if code == ERROR_ACCESS_DENIED {
        DwordRead::AccessDenied
    } else {
        // Any other failure is still "not read". It must not look like absence.
        DwordRead::AccessDenied
    }
}

#[cfg(windows)]
fn classify_sz(code: WIN32_ERROR) -> SzRead {
    match classify_win32(code) {
        DwordRead::Missing => SzRead::Missing,
        DwordRead::WrongType => SzRead::WrongType,
        DwordRead::Unsupported => SzRead::Unsupported,
        DwordRead::Value(_) | DwordRead::AccessDenied => SzRead::AccessDenied,
    }
}

/// Read a DWORD. The stored type must be `REG_DWORD` and the size must be 4.
#[cfg(windows)]
pub fn read_dword(hkey: HKEY, subkey: &str, value_name: &str) -> DwordRead {
    unsafe {
        let mut opened = HKEY::default();
        let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
        let value_wide: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();

        let opened_status = RegOpenKeyExW(
            hkey,
            PCWSTR(subkey_wide.as_ptr()),
            Some(0),
            KEY_READ,
            &mut opened,
        );
        if opened_status.is_err() {
            return classify_win32(opened_status);
        }

        let mut data_type = REG_VALUE_TYPE(0);
        let mut data: u32 = 0;
        let mut data_size = std::mem::size_of::<u32>() as u32;
        let queried = RegQueryValueExW(
            opened,
            PCWSTR(value_wide.as_ptr()),
            None,
            Some(&mut data_type),
            Some(&mut data as *mut _ as *mut u8),
            Some(&mut data_size),
        );
        let _ = RegCloseKey(opened);

        if queried.is_err() {
            return classify_win32(queried);
        }
        if data_type != REG_DWORD || data_size != 4 {
            return DwordRead::WrongType;
        }
        DwordRead::Value(data)
    }
}

/// Read a `REG_SZ` or `REG_EXPAND_SZ`. The text is cut at the first NUL.
#[cfg(windows)]
pub fn read_sz(hkey: HKEY, subkey: &str, value_name: &str) -> SzRead {
    unsafe {
        let mut opened = HKEY::default();
        let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
        let value_wide: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();

        let opened_status = RegOpenKeyExW(
            hkey,
            PCWSTR(subkey_wide.as_ptr()),
            Some(0),
            KEY_READ,
            &mut opened,
        );
        if opened_status.is_err() {
            return classify_sz(opened_status);
        }

        let mut data_type = REG_VALUE_TYPE(0);
        let mut data_size = 0u32;
        let sized = RegQueryValueExW(
            opened,
            PCWSTR(value_wide.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut data_size),
        );
        if sized.is_err() && sized != ERROR_MORE_DATA {
            let _ = RegCloseKey(opened);
            return classify_sz(sized);
        }
        // Cap a single value. Product names and build strings fit well under this.
        const MAX_BYTES: u32 = 4096;
        if data_size == 0 || data_size > MAX_BYTES {
            let _ = RegCloseKey(opened);
            return if data_size == 0 {
                SzRead::Value(String::new())
            } else {
                SzRead::WrongType
            };
        }
        if data_type != REG_SZ && data_type != REG_EXPAND_SZ {
            let _ = RegCloseKey(opened);
            return SzRead::WrongType;
        }

        let mut buffer = vec![0u8; data_size as usize];
        let queried = RegQueryValueExW(
            opened,
            PCWSTR(value_wide.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buffer.as_mut_ptr()),
            Some(&mut data_size),
        );
        let _ = RegCloseKey(opened);
        if queried.is_err() {
            return classify_sz(queried);
        }
        if data_type != REG_SZ && data_type != REG_EXPAND_SZ {
            return SzRead::WrongType;
        }

        let wide: Vec<u16> = buffer
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        let end = wide
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(wide.len());
        SzRead::Value(String::from_utf16_lossy(&wide[..end]))
    }
}

#[cfg(windows)]
pub fn read_hklm_dword(subkey: &str, value_name: &str) -> DwordRead {
    read_dword(HKEY_LOCAL_MACHINE, subkey, value_name)
}

#[cfg(windows)]
pub fn read_hkcu_dword(subkey: &str, value_name: &str) -> DwordRead {
    read_dword(HKEY_CURRENT_USER, subkey, value_name)
}

#[cfg(windows)]
pub fn read_hklm_sz(subkey: &str, value_name: &str) -> SzRead {
    read_sz(HKEY_LOCAL_MACHINE, subkey, value_name)
}

/// Read a `REG_MULTI_SZ` value into a list of non-empty strings.
#[cfg(windows)]
pub fn read_multi_sz(hkey: HKEY, subkey: &str, value_name: &str) -> MultiSzRead {
    unsafe {
        let mut opened = HKEY::default();
        let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
        let value_wide: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();

        let opened_status = RegOpenKeyExW(
            hkey,
            PCWSTR(subkey_wide.as_ptr()),
            Some(0),
            KEY_READ,
            &mut opened,
        );
        if opened_status.is_err() {
            return match classify_win32(opened_status) {
                DwordRead::Missing => MultiSzRead::Missing,
                DwordRead::WrongType => MultiSzRead::WrongType,
                DwordRead::Unsupported => MultiSzRead::Unsupported,
                DwordRead::Value(_) | DwordRead::AccessDenied => MultiSzRead::AccessDenied,
            };
        }

        let mut data_type = REG_VALUE_TYPE(0);
        let mut data_size = 0u32;
        let sized = RegQueryValueExW(
            opened,
            PCWSTR(value_wide.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut data_size),
        );
        if sized.is_err() && sized != ERROR_MORE_DATA {
            let _ = RegCloseKey(opened);
            return match classify_win32(sized) {
                DwordRead::Missing => MultiSzRead::Missing,
                DwordRead::WrongType => MultiSzRead::WrongType,
                DwordRead::Unsupported => MultiSzRead::Unsupported,
                DwordRead::Value(_) | DwordRead::AccessDenied => MultiSzRead::AccessDenied,
            };
        }

        const MAX_BYTES: u32 = 16384;
        if data_size == 0 || data_size > MAX_BYTES {
            let _ = RegCloseKey(opened);
            return if data_size == 0 {
                MultiSzRead::Values(Vec::new())
            } else {
                MultiSzRead::WrongType
            };
        }
        if data_type != REG_MULTI_SZ {
            let _ = RegCloseKey(opened);
            return MultiSzRead::WrongType;
        }

        let mut buffer = vec![0u8; data_size as usize];
        let queried = RegQueryValueExW(
            opened,
            PCWSTR(value_wide.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buffer.as_mut_ptr()),
            Some(&mut data_size),
        );
        let _ = RegCloseKey(opened);
        if queried.is_err() {
            return MultiSzRead::AccessDenied;
        }
        if data_type != REG_MULTI_SZ {
            return MultiSzRead::WrongType;
        }

        MultiSzRead::Values(parse_multi_sz_bytes(&buffer))
    }
}

#[cfg(windows)]
pub fn read_hklm_multi_sz(subkey: &str, value_name: &str) -> MultiSzRead {
    read_multi_sz(HKEY_LOCAL_MACHINE, subkey, value_name)
}

/// Checks if a specific registry key exists without querying its values.
#[cfg(windows)]
pub fn reg_key_exists(hkey: HKEY, subkey: &str) -> bool {
    unsafe {
        let mut opened = HKEY::default();
        let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
        if RegOpenKeyExW(
            hkey,
            PCWSTR(subkey_wide.as_ptr()),
            Some(0),
            KEY_READ,
            &mut opened,
        )
        .is_ok()
        {
            let _ = RegCloseKey(opened);
            true
        } else {
            false
        }
    }
}

#[cfg(windows)]
pub fn hklm_key_exists(subkey: &str) -> bool {
    reg_key_exists(HKEY_LOCAL_MACHINE, subkey)
}

#[cfg(not(windows))]
pub fn read_hklm_dword(_subkey: &str, _value_name: &str) -> DwordRead {
    DwordRead::Unsupported
}

#[cfg(not(windows))]
pub fn read_hkcu_dword(_subkey: &str, _value_name: &str) -> DwordRead {
    DwordRead::Unsupported
}

#[cfg(not(windows))]
pub fn read_hklm_sz(_subkey: &str, _value_name: &str) -> SzRead {
    SzRead::Unsupported
}

#[cfg(not(windows))]
pub fn read_hklm_multi_sz(_subkey: &str, _value_name: &str) -> MultiSzRead {
    MultiSzRead::Unsupported
}

#[cfg(not(windows))]
pub fn hklm_key_exists(_subkey: &str) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(windows))]
    fn test_registry_stubs() {
        assert!(!hklm_key_exists("SOFTWARE\\Microsoft"));
        assert_eq!(
            read_hklm_dword("SOFTWARE\\Microsoft", "Version"),
            DwordRead::Unsupported
        );
        assert_eq!(
            read_hkcu_dword(
                "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
                "AlwaysInstallElevated"
            ),
            DwordRead::Unsupported
        );
        assert_eq!(
            read_hklm_sz(
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                "ProductName"
            ),
            SzRead::Unsupported
        );
        assert_eq!(
            read_hklm_multi_sz(
                "SOFTWARE\\Policies\\Microsoft\\Cryptography\\Configuration\\SSL\\00010002",
                "EccCurves"
            ),
            MultiSzRead::Unsupported
        );
    }

    #[test]
    fn test_parse_multi_sz_bytes() {
        let mut raw = Vec::new();
        for s in ["x25519_mlkem768", "X25519", "NistP256"] {
            for unit in s.encode_utf16() {
                raw.extend_from_slice(&unit.to_le_bytes());
            }
            raw.extend_from_slice(&0u16.to_le_bytes());
        }
        raw.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            parse_multi_sz_bytes(&raw),
            vec!["x25519_mlkem768", "X25519", "NistP256"]
        );
        assert!(parse_multi_sz_bytes(&[]).is_empty());
    }

    /// Opens and closes the same HKLM path 100 times. The helper must drop every key.
    #[test]
    fn test_registry_hundred_cycle() {
        for _ in 0..100 {
            let _ = hklm_key_exists("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
            let _ = read_hklm_dword(
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                "CurrentMajorVersionNumber",
            );
        }
    }
}
