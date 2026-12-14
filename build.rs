//! Embeds the Windows UAC manifest when the *target* is Windows.
//! The host may be Linux. `cfg(windows)` would skip that cross-compile.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let mut res = winres::WindowsResource::new();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        res.set_windres_path("x86_64-w64-mingw32-windres");
        res.set_ar_path("x86_64-w64-mingw32-ar");
    } else if target_env == "msvc" && !cfg!(windows) {
        // Cross-compiling from non-Windows: winres looks for rc.exe beside the toolkit path.
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let toolkit = std::path::Path::new(&manifest_dir)
            .join(".cargo")
            .join("rc-bin");
        if toolkit.is_dir() {
            res.set_toolkit_path(toolkit.to_string_lossy().as_ref());
        }
    }

    // requireAdministrator lets the audit read protected WMI and registry keys,
    // while PerMonitorV2, UTF-8 activeCodePage, and longPathAware modernize Windows UI/CLI behavior.
    res.set_manifest(
        r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
        <requestedPrivileges>
            <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
        </requestedPrivileges>
    </security>
</trustInfo>
<application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
        <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
        <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
        <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
</application>
</assembly>
"#,
    );

    if let Err(error) = res.compile() {
        eprintln!("Failed to compile Windows resources: {error}");
        std::process::exit(1);
    }

    // GNU ld drops the unreferenced resource archive under --gc-sections.
    // Pull libresource.a in whole so the UAC manifest stays in the PE.
    if std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default() == "gnu" {
        let out_dir = std::env::var("OUT_DIR").unwrap_or_default();
        let archive = format!("{out_dir}/libresource.a");
        println!("cargo:rustc-link-arg=-Wl,--whole-archive,{archive},--no-whole-archive");
    }
}
