//! # CORTEX NT DIRECT REGISTRY PARSER
//!
//! Direct Native NT API registry queries bypassing `advapi32.dll`, `kernelbase.dll`,
//! and WMI (`WmiPrvSE.exe`). All operations communicate directly with the Windows
//! kernel executive through `ntdll.dll` using `NtOpenKeyEx` and `NtQueryValueKey`.
//!
//! ### Architectural Objectives:
//! - **Stealth & Minimal Noise:** Eliminates Win32 registry eventing and WMI provider creation.
//! - **Asymmetric Execution:** Directly queries `\Registry\Machine\...` within the NT Object namespace.
//! - **Fault Tolerance:** Classifies `STATUS_OBJECT_NAME_NOT_FOUND` as `Missing`, and permission
//!   denials as `AccessDenied`.

use crate::utils::registry_helper::{DwordRead, SzRead};

#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
#[cfg(windows)]
use windows::core::PCSTR;

/// Native NT Status Codes
pub const STATUS_SUCCESS: i32 = 0x00000000;
pub const STATUS_BUFFER_OVERFLOW: i32 = 0x80000005u32 as i32;
pub const STATUS_ACCESS_DENIED: i32 = 0xC0000022u32 as i32;
pub const STATUS_BUFFER_TOO_SMALL: i32 = 0xC0000023u32 as i32;
pub const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC0000034u32 as i32;
pub const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000003Au32 as i32;

/// NT Object Attributes constants
pub const OBJ_CASE_INSENSITIVE: u32 = 0x00000040;
pub const KEY_QUERY_VALUE: u32 = 0x0001;
pub const KEY_WOW64_64KEY: u32 = 0x0100;
pub const KEY_READ_NT: u32 = KEY_QUERY_VALUE | KEY_WOW64_64KEY;

/// KeyValueInformationClass enum value
pub const KEY_VALUE_PARTIAL_INFORMATION_CLASS: u32 = 2;

/// Standard Windows Registry Value Types
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_DWORD: u32 = 4;

/// Native NT `UNICODE_STRING` structure.
#[repr(C)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

impl UnicodeString {
    /// Constructs a `UnicodeString` from a 16-bit wide character slice.
    ///
    /// # Safety
    /// The caller must ensure `wide` outlives this structure.
    pub unsafe fn from_wide_slice(wide: &[u16]) -> Self {
        let len_bytes = (wide.len() * 2) as u16;
        Self {
            length: len_bytes,
            maximum_length: len_bytes + 2,
            buffer: wide.as_ptr() as *mut u16,
        }
    }
}

/// Native NT `OBJECT_ATTRIBUTES` structure.
#[repr(C)]
pub struct ObjectAttributes {
    pub length: u32,
    pub root_directory: usize,
    pub object_name: *mut UnicodeString,
    pub attributes: u32,
    pub security_descriptor: usize,
    pub security_quality_of_service: usize,
}

/// Native NT `KEY_VALUE_PARTIAL_INFORMATION` structure layout.
#[repr(C)]
pub struct KeyValuePartialInformation {
    pub title_index: u32,
    pub data_type: u32,
    pub data_length: u32,
    pub data: [u8; 1],
}

/// Translates a Win32 HKLM subkey to the NT Object Manager path.
/// E.g. `SOFTWARE\Microsoft` -> `\Registry\Machine\SOFTWARE\Microsoft`
pub fn format_hklm_nt_path(subkey: &str) -> String {
    let trimmed = subkey.trim_start_matches('\\');
    format!("\\Registry\\Machine\\{}", trimmed)
}

/// Translates a Win32 HKCU subkey to the NT Object Manager path.
pub fn format_hkcu_nt_path(subkey: &str) -> String {
    let trimmed = subkey.trim_start_matches('\\');
    format!("\\Registry\\User\\.DEFAULT\\{}", trimmed)
}

#[cfg(windows)]
mod native_nt {
    use super::*;

    type FnNtOpenKeyEx = unsafe extern "system" fn(
        key_handle: *mut usize,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        open_options: u32,
    ) -> i32;

    type FnNtQueryValueKey = unsafe extern "system" fn(
        key_handle: usize,
        value_name: *const UnicodeString,
        key_value_information_class: u32,
        key_value_information: *mut u8,
        length: u32,
        result_length: *mut u32,
    ) -> i32;

    type FnNtClose = unsafe extern "system" fn(handle: usize) -> i32;

    struct NtdllNtReg {
        nt_open_key_ex: FnNtOpenKeyEx,
        nt_query_value_key: FnNtQueryValueKey,
        nt_close: FnNtClose,
    }

    fn resolve_nt_reg_functions() -> Option<NtdllNtReg> {
        unsafe {
            let ntdll_name = b"ntdll.dll\0";
            let h_ntdll = GetModuleHandleA(PCSTR(ntdll_name.as_ptr())).ok()?;

            let p_open = GetProcAddress(h_ntdll, PCSTR(c"NtOpenKeyEx".as_ptr().cast()))?;
            let p_query = GetProcAddress(h_ntdll, PCSTR(c"NtQueryValueKey".as_ptr().cast()))?;
            let p_close = GetProcAddress(h_ntdll, PCSTR(c"NtClose".as_ptr().cast()))?;

            Some(NtdllNtReg {
                nt_open_key_ex: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    FnNtOpenKeyEx,
                >(p_open),
                nt_query_value_key: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    FnNtQueryValueKey,
                >(p_query),
                nt_close: std::mem::transmute::<unsafe extern "system" fn() -> isize, FnNtClose>(
                    p_close,
                ),
            })
        }
    }

    /// Queries a DWORD directly via NT Native APIs.
    pub fn read_nt_dword(nt_key_path: &str, value_name: &str) -> DwordRead {
        let fns = match resolve_nt_reg_functions() {
            Some(f) => f,
            None => return DwordRead::Unsupported,
        };

        let path_wide: Vec<u16> = nt_key_path.encode_utf16().collect();
        let value_wide: Vec<u16> = value_name.encode_utf16().collect();

        unsafe {
            let mut uni_path = UnicodeString::from_wide_slice(&path_wide);
            let obj_attr = ObjectAttributes {
                length: std::mem::size_of::<ObjectAttributes>() as u32,
                root_directory: 0,
                object_name: &mut uni_path,
                attributes: OBJ_CASE_INSENSITIVE,
                security_descriptor: 0,
                security_quality_of_service: 0,
            };

            let mut key_handle: usize = 0;
            let status = (fns.nt_open_key_ex)(&mut key_handle, KEY_READ_NT, &obj_attr, 0);

            if status != STATUS_SUCCESS {
                return if status == STATUS_OBJECT_NAME_NOT_FOUND
                    || status == STATUS_OBJECT_PATH_NOT_FOUND
                {
                    DwordRead::Missing
                } else {
                    let _ = STATUS_ACCESS_DENIED;
                    DwordRead::AccessDenied
                };
            }

            let mut uni_value = UnicodeString::from_wide_slice(&value_wide);
            let mut buffer = [0u8; 128];
            let mut result_length: u32 = 0;

            let query_status = (fns.nt_query_value_key)(
                key_handle,
                &mut uni_value,
                KEY_VALUE_PARTIAL_INFORMATION_CLASS,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut result_length,
            );

            let _ = (fns.nt_close)(key_handle);

            if query_status != STATUS_SUCCESS {
                return if query_status == STATUS_OBJECT_NAME_NOT_FOUND {
                    DwordRead::Missing
                } else {
                    DwordRead::AccessDenied
                };
            }

            let p_info = buffer.as_ptr() as *const KeyValuePartialInformation;
            let data_type = (*p_info).data_type;
            let data_length = (*p_info).data_length;

            if data_type != REG_DWORD || data_length != 4 {
                return DwordRead::WrongType;
            }

            let offset = std::mem::offset_of!(KeyValuePartialInformation, data);
            if buffer.len() < offset + 4 {
                return DwordRead::WrongType;
            }

            let val_bytes = [
                buffer[offset],
                buffer[offset + 1],
                buffer[offset + 2],
                buffer[offset + 3],
            ];
            DwordRead::Value(u32::from_le_bytes(val_bytes))
        }
    }

    /// Queries a string (REG_SZ / REG_EXPAND_SZ) directly via NT Native APIs.
    pub fn read_nt_sz(nt_key_path: &str, value_name: &str) -> SzRead {
        let fns = match resolve_nt_reg_functions() {
            Some(f) => f,
            None => return SzRead::Unsupported,
        };

        let path_wide: Vec<u16> = nt_key_path.encode_utf16().collect();
        let value_wide: Vec<u16> = value_name.encode_utf16().collect();

        unsafe {
            let mut uni_path = UnicodeString::from_wide_slice(&path_wide);
            let obj_attr = ObjectAttributes {
                length: std::mem::size_of::<ObjectAttributes>() as u32,
                root_directory: 0,
                object_name: &mut uni_path,
                attributes: OBJ_CASE_INSENSITIVE,
                security_descriptor: 0,
                security_quality_of_service: 0,
            };

            let mut key_handle: usize = 0;
            let status = (fns.nt_open_key_ex)(&mut key_handle, KEY_READ_NT, &obj_attr, 0);

            if status != STATUS_SUCCESS {
                return if status == STATUS_OBJECT_NAME_NOT_FOUND
                    || status == STATUS_OBJECT_PATH_NOT_FOUND
                {
                    SzRead::Missing
                } else {
                    SzRead::AccessDenied
                };
            }

            let mut uni_value = UnicodeString::from_wide_slice(&value_wide);
            // Sized buffer for registry strings (capped at 4096 bytes)
            let mut buffer = vec![0u8; 4096];
            let mut result_length: u32 = 0;

            let query_status = (fns.nt_query_value_key)(
                key_handle,
                &mut uni_value,
                KEY_VALUE_PARTIAL_INFORMATION_CLASS,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut result_length,
            );

            let _ = (fns.nt_close)(key_handle);

            if query_status != STATUS_SUCCESS {
                return if query_status == STATUS_OBJECT_NAME_NOT_FOUND {
                    SzRead::Missing
                } else {
                    SzRead::AccessDenied
                };
            }

            let p_info = buffer.as_ptr() as *const KeyValuePartialInformation;
            let data_type = (*p_info).data_type;
            let data_length = (*p_info).data_length as usize;

            if data_type != REG_SZ && data_type != REG_EXPAND_SZ {
                return SzRead::WrongType;
            }

            let offset = std::mem::offset_of!(KeyValuePartialInformation, data);
            if buffer.len() < offset + data_length {
                return SzRead::WrongType;
            }

            let raw_data = &buffer[offset..offset + data_length];
            let wide: Vec<u16> = raw_data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect();

            let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
            SzRead::Value(String::from_utf16_lossy(&wide[..end]))
        }
    }

    /// Checks if a key exists in the NT Object Manager namespace.
    pub fn nt_key_exists(nt_key_path: &str) -> bool {
        let fns = match resolve_nt_reg_functions() {
            Some(f) => f,
            None => return false,
        };

        let path_wide: Vec<u16> = nt_key_path.encode_utf16().collect();

        unsafe {
            let mut uni_path = UnicodeString::from_wide_slice(&path_wide);
            let obj_attr = ObjectAttributes {
                length: std::mem::size_of::<ObjectAttributes>() as u32,
                root_directory: 0,
                object_name: &mut uni_path,
                attributes: OBJ_CASE_INSENSITIVE,
                security_descriptor: 0,
                security_quality_of_service: 0,
            };

            let mut key_handle: usize = 0;
            let status = (fns.nt_open_key_ex)(&mut key_handle, KEY_READ_NT, &obj_attr, 0);

            if status == STATUS_SUCCESS {
                let _ = (fns.nt_close)(key_handle);
                true
            } else {
                false
            }
        }
    }
}

/// Reads a DWORD from HKLM using direct native NT APIs.
pub fn nt_read_hklm_dword(subkey: &str, value_name: &str) -> DwordRead {
    #[cfg(windows)]
    {
        let nt_path = format_hklm_nt_path(subkey);
        native_nt::read_nt_dword(&nt_path, value_name)
    }
    #[cfg(not(windows))]
    {
        let _ = (subkey, value_name);
        DwordRead::Unsupported
    }
}

/// Reads a string from HKLM using direct native NT APIs.
pub fn nt_read_hklm_sz(subkey: &str, value_name: &str) -> SzRead {
    #[cfg(windows)]
    {
        let nt_path = format_hklm_nt_path(subkey);
        native_nt::read_nt_sz(&nt_path, value_name)
    }
    #[cfg(not(windows))]
    {
        let _ = (subkey, value_name);
        SzRead::Unsupported
    }
}

/// Checks if an HKLM key exists using direct native NT APIs.
pub fn nt_hklm_key_exists(subkey: &str) -> bool {
    #[cfg(windows)]
    {
        let nt_path = format_hklm_nt_path(subkey);
        native_nt::nt_key_exists(&nt_path)
    }
    #[cfg(not(windows))]
    {
        let _ = subkey;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_hklm_nt_path() {
        assert_eq!(
            format_hklm_nt_path("SOFTWARE\\Microsoft\\Windows NT"),
            "\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT"
        );
        assert_eq!(
            format_hklm_nt_path("\\SOFTWARE\\Policies"),
            "\\Registry\\Machine\\SOFTWARE\\Policies"
        );
    }

    #[test]
    fn test_format_hkcu_nt_path() {
        assert_eq!(
            format_hkcu_nt_path("Software\\Policies"),
            "\\Registry\\User\\.DEFAULT\\Software\\Policies"
        );
    }

    #[test]
    fn test_unicode_string_creation() {
        let sample: Vec<u16> = "TEST_STRING".encode_utf16().collect();
        unsafe {
            let u_str = UnicodeString::from_wide_slice(&sample);
            assert_eq!(u_str.length, (sample.len() * 2) as u16);
            assert_eq!(u_str.maximum_length, (sample.len() * 2 + 2) as u16);
            assert!(!u_str.buffer.is_null());
        }
    }

    #[test]
    #[cfg(not(windows))]
    fn test_nt_reg_stubs_non_windows() {
        assert_eq!(
            nt_read_hklm_dword("SOFTWARE\\Microsoft", "Value"),
            DwordRead::Unsupported
        );
        assert_eq!(
            nt_read_hklm_sz("SOFTWARE\\Microsoft", "Value"),
            SzRead::Unsupported
        );
        assert!(!nt_hklm_key_exists("SOFTWARE\\Microsoft"));
    }
}
