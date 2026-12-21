#![cfg_attr(windows, windows_subsystem = "windows")]

use eframe::egui;
use tokio::sync::{mpsc, oneshot};

#[cfg(windows)]
fn attach_console_for_cli(allocate_if_missing: bool) {
    use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole};
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS).is_err() && allocate_if_missing {
            let _ = AllocConsole();
        }
    }
}

/// The 'Zero Hunter' patch for the Tokio runtime panic.
///
/// Refactored from `#[tokio::main]` to manual runtime management to ensure
/// the GUI event loop does not block the Tokio reactor and to handle
/// graceful shutdown of background tasks during anti-analysis exits.
fn main() -> Result<(), eframe::Error> {
    let args: Vec<String> = std::env::args().collect();
    let launch = parse_launch_options(&args);

    if launch.decode {
        #[cfg(windows)]
        attach_console_for_cli(true);
        if let Err(code) = cortex::decoder::run_decode(&args) {
            std::process::exit(code);
        }
        return Ok(());
    }

    #[cfg(windows)]
    if launch.cli || launch.headless {
        attach_console_for_cli(launch.cli);
    }

    let stealth_violation = cortex::utils::anti_analysis::check_stealth_env();
    #[cfg(windows)]
    if stealth_violation && !launch.ignore_stealth && !launch.cli && !launch.headless {
        attach_console_for_cli(true);
    }

    if !operator_allows_audit(launch.ignore_stealth, stealth_violation) {
        return Ok(());
    }

    // 1. Initialize the Tokio Runtime manually.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to initialize Tokio runtime");

    // 2. Check for Administrative Privileges.
    let is_admin = cortex::utils::is_admin();

    // 3. Configure the GUI Window.
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 780.0])
            .with_min_inner_size([900.0, 620.0])
            .with_resizable(true)
            .with_icon(cortex::ui::icons::generate_app_icon()),
        ..Default::default()
    };

    if launch.cli || launch.headless {
        let (progress_tx, progress_rx) = mpsc::channel(100);
        let (snapshot_tx, snapshot_rx) = oneshot::channel();
        let progress_rx_shared = std::sync::Arc::new(std::sync::Mutex::new(Some(progress_rx)));
        let snapshot_rx_shared = std::sync::Arc::new(std::sync::Mutex::new(Some(snapshot_rx)));
        rt.spawn(async move {
            let final_snapshot = cortex::engine::CortexEngine::run_audit(progress_tx).await;
            let _ = snapshot_tx.send(final_snapshot);
        });
        run_cli_pipeline(
            &launch,
            rt,
            is_admin,
            progress_rx_shared,
            snapshot_rx_shared,
        );
        return Ok(());
    }

    // 4. Run the Native UI Application in Ready state (no auto-scan on startup).
    let _rt_guard = rt.enter();
    let result = eframe::run_native(
        "CORTEX | Autonomous Security Cockpit",
        options,
        Box::new(move |_cc| {
            if !is_admin {
                cortex::utils::cortex_log(
                    "@main",
                    "PRIVILEGE_WARNING",
                    "Running without Administrator privileges.",
                );
            }
            Ok(Box::new(cortex::ui::CortexApp::new_ready()))
        }),
    );

    // 5. Fallback Logic for Headless or Graphics-Constrained Environments.
    if let Err(ref e) = result {
        cortex::utils::cortex_log("@main", "GUI_ERROR", &format!("eframe failed: {}", e));

        let error_str = format!("{}", e);
        // Detect graphics driver issues (like the reported OpenGL 2.0+ error).
        if gui_error_is_graphics(&error_str) {
            #[cfg(windows)]
            attach_console_for_cli(true);
            eprintln!("\n[!] GUI Initialization Failed: {}.", e);
            eprintln!("[*] Graphics acceleration unavailable. Falling back to terminal mode...");

            let (p_tx, p_rx) = mpsc::channel(100);
            let (s_tx, s_rx) = oneshot::channel();
            rt.spawn(async move {
                let snap = cortex::engine::CortexEngine::run_audit(p_tx).await;
                let _ = s_tx.send(snap);
            });
            let received =
                cortex::ui::run_cli(p_rx, s_rx, true, cortex::exporter::output_explicit());
            if received {
                rt.shutdown_timeout(std::time::Duration::from_millis(500));
                return Ok(());
            }
        } else {
            eprintln!("[!] Unexpected Error: {}", e);
        }
    }

    // 8. Graceful Shutdown.
    rt.shutdown_timeout(std::time::Duration::from_millis(500));

    result
}

fn run_cli_pipeline(
    launch: &LaunchOptions,
    rt: tokio::runtime::Runtime,
    is_admin: bool,
    progress_rx_shared: std::sync::Arc<
        std::sync::Mutex<Option<mpsc::Receiver<cortex::models::ProgressUpdate>>>,
    >,
    snapshot_rx_shared: std::sync::Arc<
        std::sync::Mutex<Option<oneshot::Receiver<cortex::models::Snapshot>>>,
    >,
) {
    if !is_admin {
        eprintln!("[!] Running without Administrator privileges.");
        cortex::utils::cortex_log(
            "@main",
            "PRIVILEGE_WARNING",
            "Running without Administrator privileges.",
        );
    }
    let progress = progress_rx_shared
        .lock()
        .unwrap()
        .take()
        .expect("Progress channel lost");
    let snapshot = snapshot_rx_shared
        .lock()
        .unwrap()
        .take()
        .expect("Snapshot channel lost");
    let persist_reports = cortex::exporter::output_explicit();
    cortex::ui::run_cli(progress, snapshot, !launch.headless, persist_reports);
    rt.shutdown_timeout(std::time::Duration::from_millis(500));
}

struct LaunchOptions {
    cli: bool,
    headless: bool,
    decode: bool,
    ignore_stealth: bool,
}

fn parse_launch_options(args: &[String]) -> LaunchOptions {
    let ignore_env = std::env::var("CORTEX_IGNORE_STEALTH")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    LaunchOptions {
        cli: args.iter().any(|arg| arg == "--cli"),
        headless: args.iter().any(|arg| arg == "--headless"),
        decode: args.iter().any(|arg| arg == "--decode")
            || args.get(1).is_some_and(|arg| arg == "decode"),
        ignore_stealth: ignore_env
            || args
                .iter()
                .any(|arg| arg == "--ignore-stealth" || arg == "--force-audit"),
    }
}

/// Continue when the host is clear, the operator passed an override, or a
/// terminal session answers yes. A violation with no answer aborts.
fn operator_allows_audit(ignore_stealth: bool, violation: bool) -> bool {
    if stealth_decision(violation, ignore_stealth, None) {
        return true;
    }
    eprintln!("[-] Security Environment Check: Stealth violation detected.");
    eprintln!("    This host looks like a VM, sandbox, or debugger.");
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        eprintln!("[*] Non-interactive session. Aborting. Pass --ignore-stealth to continue.");
        cortex::utils::cortex_log(
            "@main",
            "STEALTH_EXIT",
            "Stealth violation in a non-interactive session.",
        );
        return false;
    }
    let _ = crossterm::terminal::disable_raw_mode();
    eprint!("[?] Continue audit in this environment? [y/N]: ");
    let _ = std::io::Write::flush(&mut std::io::stderr());
    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer).is_err() {
        cortex::utils::cortex_log(
            "@main",
            "STEALTH_EXIT",
            "Operator prompt could not be read.",
        );
        return false;
    }
    let allowed = stealth_decision(true, false, Some(answer.trim()));
    if allowed {
        cortex::utils::cortex_log(
            "@main",
            "STEALTH_CONTINUE",
            "Operator accepted the stealth warning.",
        );
    } else {
        cortex::utils::cortex_log(
            "@main",
            "STEALTH_EXIT",
            "Operator aborted after the stealth warning.",
        );
    }
    allowed
}

fn gui_error_is_graphics(message: &str) -> bool {
    message.contains("OpenGL")
        || message.contains("graphics")
        || message.contains("egui_glow")
        || message.contains("XNotSupported")
        || message.contains("LibraryOpenError")
        || message.contains("Dynamic loading not supported")
        || message.contains("WinitEventLoop")
        || message.contains("EventLoopError")
}

fn stealth_decision(violation: bool, ignore_stealth: bool, answer: Option<&str>) -> bool {
    if ignore_stealth || !violation {
        return true;
    }
    match answer.map(|value| value.trim().to_ascii_lowercase()) {
        Some(value) if value == "y" || value == "yes" || value == "continue" => true,
        Some(_) => false,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_main_logic_stubs() {
        let is_admin = cortex::utils::is_admin();
        println!("Test run as admin: {}", is_admin);
        let _ = cortex::utils::anti_analysis::check_stealth_env();
    }

    #[test]
    fn test_parse_launch_options() {
        let args = vec![
            "cortex".to_string(),
            "--cli".to_string(),
            "--output".to_string(),
            "/tmp/cortex-out".to_string(),
            "--ignore-stealth".to_string(),
        ];
        let launch = parse_launch_options(&args);
        assert!(launch.cli);
        assert!(!launch.headless);
        assert!(launch.ignore_stealth);
    }

    #[test]
    fn test_stealth_decision() {
        assert!(stealth_decision(true, true, None));
        assert!(stealth_decision(false, false, None));
        assert!(!stealth_decision(true, false, None));
        assert!(stealth_decision(true, false, Some("y")));
        assert!(stealth_decision(true, false, Some("continue")));
        assert!(!stealth_decision(true, false, Some("n")));
        assert!(stealth_decision(true, false, Some(" YES ")));
        assert!(!stealth_decision(true, false, Some("")));
    }

    #[test]
    fn launch_flags_select_headless_and_the_force_audit_alias() {
        let headless = parse_launch_options(&[
            "cortex".to_string(),
            "--headless".to_string(),
            "--force-audit".to_string(),
        ]);
        assert!(headless.headless);
        assert!(!headless.cli);
        assert!(!headless.decode);
        assert!(headless.ignore_stealth);
        let decode_flag = parse_launch_options(&[
            "cortex".to_string(),
            "--decode".to_string(),
            "report.dat".to_string(),
        ]);
        assert!(decode_flag.decode);
        let decode_sub = parse_launch_options(&[
            "cortex".to_string(),
            "decode".to_string(),
            "report.dat".to_string(),
        ]);
        assert!(decode_sub.decode);
        let plain = parse_launch_options(&["cortex".to_string()]);
        assert!(!plain.cli && !plain.headless && !plain.decode);
    }

    #[test]
    fn graphics_errors_are_the_only_ones_that_fall_back() {
        assert!(gui_error_is_graphics("winit: OpenGL 2.0 required"));
        assert!(gui_error_is_graphics("egui_glow init failed"));
        assert!(gui_error_is_graphics("graphics device lost"));
        assert!(gui_error_is_graphics(
            "WinitEventLoop(Os(OsError { error: XNotSupported(LibraryOpenError(\"Dynamic loading not supported\")) }))"
        ));
        assert!(!gui_error_is_graphics("tokio runtime failed"));
    }

    #[test]
    fn a_violation_without_a_terminal_aborts() {
        assert!(operator_allows_audit(true, true));
        assert!(operator_allows_audit(false, false));
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            assert!(!operator_allows_audit(false, true));
        }
    }

    #[test]
    fn test_run_cli_pipeline_headless_mode() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (progress_tx, progress_rx) = mpsc::channel(128);
        let (snapshot_tx, snapshot_rx) = oneshot::channel();
        let p_shared = std::sync::Arc::new(std::sync::Mutex::new(Some(progress_rx)));
        let s_shared = std::sync::Arc::new(std::sync::Mutex::new(Some(snapshot_rx)));

        rt.spawn(async move {
            let snap = cortex::engine::CortexEngine::run_audit(progress_tx).await;
            let _ = snapshot_tx.send(snap);
        });

        let launch = parse_launch_options(&[
            "cortex".to_string(),
            "--headless".to_string(),
            "--ignore-stealth".to_string(),
        ]);
        run_cli_pipeline(&launch, rt, false, p_shared, s_shared);
    }
}
