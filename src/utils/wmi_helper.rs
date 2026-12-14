//! # WMI Abstraction Layer
//!
//! This module provides a high-level abstraction for interacting with Windows Management
//! Instrumentation (WMI). It handles COM initialization, security settings, and query
//! execution, allowing other Cortex modules to gather system data without managing
//! low-level Windows APIs.
//!
//! ### Implementation Details
//! WMI interaction requires a specific sequence of COM operations:
//! 1. **CoInitializeEx:** Initializes the COM library for multithreaded access.
//! 2. **CoInitializeSecurity:** Sets the security levels for the process.
//! 3. **IWbemLocator:** Obtains a pointer to the WMI locator.
//! 4. **ConnectServer:** Connects to the target WMI namespace (e.g., `ROOT\CIMV2`).

#[cfg(windows)]
use std::collections::HashMap;
#[cfg(windows)]
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoInitializeSecurity, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_DEFAULT,
    RPC_C_IMP_LEVEL_IMPERSONATE, SAFEARRAY,
};
#[cfg(windows)]
use windows::Win32::System::Ole::{
    SafeArrayDestroy, SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound,
};
#[cfg(windows)]
use windows::Win32::System::Variant::VARIANT;
#[cfg(windows)]
use windows::Win32::System::Variant::{
    VT_BOOL, VT_BSTR, VT_EMPTY, VT_I2, VT_I4, VT_NULL, VT_UI4, VariantClear,
};
#[cfg(windows)]
use windows::Win32::System::Wmi::{
    IWbemLocator, IWbemServices, WBEM_CONDITION_FLAG_TYPE, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WbemLocator,
};
#[cfg(windows)]
use windows::core::BSTR;

/// A management handle for a WMI namespace connection.
///
/// Encapsulates the `IWbemServices` pointer and provides methods for executing
/// WQL (WMI Query Language) queries.
/// Balances one successful `CoInitializeEx` with `CoUninitialize` on drop.
///
/// Declare this field after every COM interface on the owning struct. Rust drops
/// struct fields in declaration order, so those interfaces release first.
#[cfg(windows)]
pub struct ComGuard;

#[cfg(windows)]
impl ComGuard {
    /// Initializes the calling thread for the multithreaded COM apartment.
    pub fn new() -> Result<Self, windows::core::Error> {
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        }
        Ok(Self)
    }
}

#[cfg(windows)]
impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

/// Owns a `SAFEARRAY` and calls `SafeArrayDestroy` on drop (CRTX-04).
#[cfg(windows)]
pub struct SafeArrayGuard(*mut SAFEARRAY);

#[cfg(windows)]
impl SafeArrayGuard {
    /// Wraps `sa`. A null pointer is ignored on drop.
    pub fn new(sa: *mut SAFEARRAY) -> Self {
        Self(sa)
    }

    /// Raw array pointer for element reads. The guard keeps ownership.
    pub fn as_ptr(&self) -> *mut SAFEARRAY {
        self.0
    }
}

#[cfg(windows)]
impl Drop for SafeArrayGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = SafeArrayDestroy(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

/// Owns a `VARIANT` and calls `VariantClear` on drop (CRTX-04).
#[cfg(windows)]
pub struct VariantGuard(VARIANT);

#[cfg(windows)]
impl VariantGuard {
    /// An empty variant, safe to clear if a later `Get` never writes it.
    pub fn new() -> Self {
        Self(VARIANT::default())
    }
}

#[cfg(windows)]
impl Default for VariantGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
impl AsMut<VARIANT> for VariantGuard {
    /// Mutable access for `IWbemClassObject::Get`.
    fn as_mut(&mut self) -> &mut VARIANT {
        &mut self.0
    }
}

#[cfg(windows)]
impl Drop for VariantGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = VariantClear(&mut self.0);
        }
    }
}

#[cfg(windows)]
pub struct WmiConnection {
    services: IWbemServices,
    _com: ComGuard,
}

#[cfg(windows)]
impl WmiConnection {
    /// Initializes COM and connects to the specified WMI namespace.
    ///
    /// This method performs the necessary COM setup to establish a session with the
    /// WMI provider.
    pub fn new(namespace: &str) -> Result<Self, windows::core::Error> {
        // 1. Initialize COM for this thread. Drop balances CoUninitialize.
        let com = ComGuard::new()?;

        unsafe {
            // 2. Initialize COM security.
            // This is required before making any WMI calls to set the impersonation level.
            let _ = CoInitializeSecurity(
                None,
                -1,
                None,
                None,
                RPC_C_AUTHN_LEVEL_DEFAULT,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
                None,
            );

            // 3. Obtain the initial locator to WMI.
            let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)?;

            // 4. Connect to the specified namespace (e.g., ROOT\CIMV2).
            let services = locator.ConnectServer(
                &BSTR::from(namespace),
                &BSTR::new(),
                &BSTR::new(),
                &BSTR::new(),
                0,
                &BSTR::new(),
                None,
            )?;

            Ok(Self {
                services,
                _com: com,
            })
        }
    }

    /// Executes a WQL query and returns a list of results.
    ///
    /// Each item in the returned `Vec` is a `HashMap` where keys are property names
    /// and values are their string representations.
    pub fn query(&self, wql: &str) -> Result<Vec<HashMap<String, String>>, windows::core::Error> {
        let mut results = Vec::new();

        unsafe {
            // Execute the WQL query.
            // WBEM_FLAG_FORWARD_ONLY and WBEM_FLAG_RETURN_IMMEDIATELY are used for performance.
            let enumerator = self.services.ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(wql),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )?;

            loop {
                let mut p_cls_obj = [None; 1];
                let mut returned = 0;

                // Five seconds. WBEM_INFINITE used to wait forever on a stuck provider.
                let status = enumerator.Next(5_000, &mut p_cls_obj, &mut returned);
                if status.0 == 0x0004_0004 {
                    return Err(windows::core::Error::from(status));
                }
                status.ok()?;

                if returned == 0 {
                    break;
                }

                if let Some(cls_obj) = &p_cls_obj[0] {
                    let mut obj_map = HashMap::new();

                    // Get all property names. SafeArrayGuard frees the array on every exit.
                    let sa_ptr =
                        cls_obj.GetNames(None, WBEM_CONDITION_FLAG_TYPE(0), std::ptr::null())?;
                    let names = {
                        let names_array = SafeArrayGuard::new(sa_ptr);
                        safe_array_to_vec(names_array.as_ptr())?
                    };

                    for name in names {
                        let mut value = VariantGuard::new();
                        let bstr_name = BSTR::from(&name);
                        // Retrieve the value for each property and convert it to a String.
                        if cls_obj
                            .Get(&bstr_name, 0, value.as_mut(), None, None)
                            .is_ok()
                        {
                            obj_map.insert(
                                cap_wmi_string(name),
                                cap_wmi_string(variant_to_string(value.as_mut())),
                            );
                        }
                    }
                    results.push(obj_map);
                }
            }
        }

        Ok(results)
    }
}

/// Converts a SAFEARRAY of BSTRs into a Rust Vec<String>.
///
/// This is a low-level helper for handling Windows OLE automation types.
#[cfg(windows)]
unsafe fn safe_array_to_vec(
    sa: *mut windows::Win32::System::Com::SAFEARRAY,
) -> Result<Vec<String>, windows::core::Error> {
    let mut names = Vec::new();
    // SAFEARRAYs can have non-zero lower bounds.
    let lbound = unsafe { SafeArrayGetLBound(sa, 1)? };
    let ubound = unsafe { SafeArrayGetUBound(sa, 1)? };

    for i in lbound..=ubound {
        let mut bstr = BSTR::new();
        // Extract each element from the array.
        unsafe { SafeArrayGetElement(sa, &i, &mut bstr as *mut _ as *mut _)? };
        names.push(bstr.to_string());
    }

    // The caller owns the SAFEARRAY and destroys it via SafeArrayGuard.
    Ok(names)
}

/// One property value is enough for a finding line. Longer text is cut.
#[cfg(any(windows, test))]
pub(crate) const WMI_STRING_CAP: usize = 64 * 1024;

#[cfg(any(windows, test))]
pub(crate) fn cap_wmi_string(value: String) -> String {
    if value.len() <= WMI_STRING_CAP {
        return value;
    }
    let mut end = WMI_STRING_CAP;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    let mut capped = value;
    capped.truncate(end);
    capped
}

/// Converts a Windows VARIANT type into a Rust String.
///
/// Supports the variant kinds Armor and Surface actually score: strings, signed
/// and unsigned integers, and booleans. Other kinds stay visible as unverified.
#[cfg(windows)]
fn variant_to_string(var: &VARIANT) -> String {
    unsafe {
        let vt = var.Anonymous.Anonymous.vt;
        match vt {
            VT_BSTR => var.Anonymous.Anonymous.Anonymous.bstrVal.to_string(),
            VT_I4 => var.Anonymous.Anonymous.Anonymous.lVal.to_string(),
            VT_UI4 => var.Anonymous.Anonymous.Anonymous.ulVal.to_string(),
            VT_I2 => var.Anonymous.Anonymous.Anonymous.iVal.to_string(),
            VT_BOOL => {
                if var.Anonymous.Anonymous.Anonymous.boolVal.0 != 0 {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            v if v == VT_EMPTY || v == VT_NULL => "".to_string(),
            _ => format!("Unknown Type ({})", vt.0),
        }
    }
}

/// Why a WMI read did not return rows. `Unavailable` is a namespace that did not
/// open. `Query` is an open namespace whose statement failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WmiFail {
    Unavailable,
    Query,
}

/// Opens `namespace` and runs `wql`. Sensors use this so tests can supply the
/// same two failure modes without a Windows host.
pub fn host_wmi_query(
    namespace: &str,
    wql: &str,
) -> Result<Vec<std::collections::HashMap<String, String>>, WmiFail> {
    let connection = WmiConnection::new(namespace).map_err(|_| WmiFail::Unavailable)?;
    connection.query(wql).map_err(|_| WmiFail::Query)
}

/// Stub implementation for non-Windows platforms to allow compilation.
///
/// Ensures the project can be developed/tested on Linux environments even though
/// WMI is a Windows-only feature.
#[cfg(not(windows))]
pub struct WmiConnection;

#[cfg(not(windows))]
impl WmiConnection {
    /// Returns an error as WMI is unavailable on non-Windows platforms.
    pub fn new(_namespace: &str) -> Result<Self, String> {
        Err("WMI is only available on Windows".to_string())
    }

    /// Returns an empty list of results.
    pub fn query(
        &self,
        _wql: &str,
    ) -> Result<Vec<std::collections::HashMap<String, String>>, String> {
        Ok(vec![])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wmi_string_cap_is_64_kib() {
        assert_eq!(cap_wmi_string("short".to_string()), "short");
        let long = "x".repeat(WMI_STRING_CAP + 32);
        assert_eq!(cap_wmi_string(long).len(), WMI_STRING_CAP);
    }

    #[test]
    #[cfg(not(windows))]
    fn test_wmi_stubs() {
        let conn = WmiConnection::new("root\\cimv2");
        assert!(conn.is_err());
    }

    /// One hundred connect/query/drop cycles. On Windows this balances COM init
    /// and the RAII guards. On other hosts the stub must stay panic-free.
    #[test]
    fn test_wmi_connection_hundred_cycle() {
        for _ in 0..100 {
            if let Ok(conn) = WmiConnection::new("ROOT\\CIMV2") {
                let _ = conn.query("SELECT Name FROM Win32_OperatingSystem");
            }
        }
    }

    #[test]
    #[cfg(windows)]
    fn test_safearray_guard_null_drop() {
        drop(SafeArrayGuard::new(std::ptr::null_mut()));
    }

    #[test]
    #[cfg(windows)]
    fn test_variant_guard_clears_empty() {
        drop(VariantGuard::new());
    }
}
