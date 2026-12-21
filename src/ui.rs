//! # CORTEX USER INTERFACE
//!
//! This module implements the graphical user interface for the Cortex engine.
//! Adhering to the portable, zero-install design, the UI is designed to be lightweight,
//! zero-installation, and provides a polished "Security Professional" aesthetic.
//!
//! ## Dashboard State Management
//! Cortex utilizes a state-driven UI model to handle the transition from live auditing
//! to data visualization:
//! * **Scanning State:** A non-blocking state that listens for progress updates (mpsc)
//!   and the final audit snapshot (oneshot) from the background engine.
//! * **Dashboard State:** The final visualization layer where the audit results are
//!   organized into a 2x2 grid (Watchers, Armor, Surface, Vitals) with export controls.

use eframe::egui;
use std::io::Write;
use tokio::sync::mpsc::Receiver as MpscReceiver;
use tokio::sync::oneshot::Receiver as OneshotReceiver;

pub mod header;
pub mod icons;
pub mod insights;
pub mod preview;
pub mod scanning;
pub mod tabs;
pub mod theme;
pub mod tui;
pub mod visualizers;
pub mod widgets;

use crate::models::{ProgressUpdate, Snapshot};
use std::io::IsTerminal;

/// Executes a CLI-based audit, providing real-time feedback to the terminal.
///
/// This serves as the primary fallback when the GUI cannot be initialized due to
/// graphics driver constraints (e.g., lack of OpenGL 2.0+).
pub fn run_cli(
    progress_rx: MpscReceiver<ProgressUpdate>,
    snapshot_rx: OneshotReceiver<Snapshot>,
    wait_for_exit: bool,
    persist_reports: bool,
) -> bool {
    run_cli_inner(progress_rx, snapshot_rx, wait_for_exit, persist_reports)
}

fn run_cli_inner(
    mut progress_rx: MpscReceiver<ProgressUpdate>,
    mut snapshot_rx: OneshotReceiver<Snapshot>,
    wait_for_exit: bool,
    persist_reports: bool,
) -> bool {
    if wait_for_exit
        && std::io::stdout().is_terminal()
        && std::io::stdin().is_terminal()
        && let Ok(mut guard) = tui::TerminalGuard::new()
    {
        let mut owned_rt: Option<tokio::runtime::Runtime> = None;
        let mut auto_exported = false;
        loop {
            let Some(snapshot) =
                tui::run_live_scanning_tui(&mut guard, &mut progress_rx, snapshot_rx)
            else {
                return false;
            };
            if persist_reports && !auto_exported {
                auto_exported = true;
                let _ = crate::exporter::export_to_txt_if_allowed(&snapshot);
                if crate::exporter::has_sealing_secret() {
                    let _ = crate::exporter::export_to_json(&snapshot);
                }
            }
            if !tui::run_interactive_cockpit(&mut guard, &snapshot) {
                break;
            }
            let (p_tx, p_rx) = tokio::sync::mpsc::channel(100);
            let (s_tx, s_rx) = tokio::sync::oneshot::channel();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let snap = crate::engine::CortexEngine::run_audit(p_tx).await;
                    let _ = s_tx.send(snap);
                });
            } else {
                let rt = match owned_rt.as_ref() {
                    Some(existing) => existing,
                    None => {
                        let Ok(created) = tokio::runtime::Builder::new_multi_thread()
                            .enable_all()
                            .build()
                        else {
                            break;
                        };
                        owned_rt.insert(created)
                    }
                };
                rt.spawn(async move {
                    let snap = crate::engine::CortexEngine::run_audit(p_tx).await;
                    let _ = s_tx.send(snap);
                });
            }
            progress_rx = p_rx;
            snapshot_rx = s_rx;
        }
        drop(guard);
        println!("\n[✓] Cortex terminal cockpit session terminated cleanly.");
        return true;
    }

    println!("\n[CORTEX v1.1.0] Initiating Autonomous Security Audit...");
    println!("--------------------------------------------------");

    // 1. Progress Tracking Loop
    // We use blocking_recv here as the CLI thread has no other responsibilities.
    while let Some(update) = progress_rx.blocking_recv() {
        let bar_len: usize = 25;
        let filled = ((update.percentage.clamp(0.0, 1.0)) * bar_len as f32) as usize;
        let empty = bar_len.saturating_sub(filled);

        let first_line = update.message.lines().next().unwrap_or("").trim();
        let clean = scanning::sanitize_ticker_text(first_line).to_uppercase();
        let short: String = clean.chars().take(48).collect();

        // Clear current line before redrawing to prevent wrapped/overlapping output.
        print!(
            "\r\x1b[2K[{}{}] {:>3.0}% | {}",
            "█".repeat(filled),
            "░".repeat(empty),
            update.percentage.clamp(0.0, 1.0) * 100.0,
            short
        );
        let _ = std::io::stdout().flush();

        if update.percentage >= 1.0 {
            break;
        }
    }
    println!("\r\x1b[2K[█████████████████████████] 100% | AUDIT COMPLETE.");
    println!("--------------------------------------------------");

    // 2. Await Final Snapshot
    match snapshot_rx.blocking_recv() {
        Ok(snapshot) => {
            tui::render_cockpit(&snapshot);

            if persist_reports {
                persist_cli_reports(&snapshot);
            } else {
                println!(
                    "\n[💾] PERSISTENCE: suppressed. Pass --output <dir> to write the encrypted report."
                );
            }
            if wait_for_exit {
                tui::interactive_cockpit_loop(&snapshot);
            }
            finish_cli(wait_for_exit);
            return true;
        }
        Err(_) => {
            eprintln!("\n[!] FATAL: Engine task ended without a snapshot.");
        }
    }

    finish_cli(wait_for_exit);
    false
}

fn persist_cli_reports(snapshot: &Snapshot) {
    println!("\n[💾] PERSISTENCE: Automatic report exfiltration triggered.");
    match crate::exporter::export_to_txt_if_allowed(snapshot) {
        Ok(Some(p)) => println!("  ✅ PLAIN-TEXT: {}", p.display()),
        Ok(None) => {
            if std::env::args().any(|arg| arg == "--no-plaintext") {
                println!("  ⛔ PLAIN-TEXT: suppressed (--no-plaintext)");
            } else {
                println!(
                    "  ⛔ PLAIN-TEXT: skipped (encrypt-by-default; pass --plaintext to emit .txt)"
                );
            }
        }
        Err(e) => println!("  ❌ PLAIN-TEXT: {e}"),
    }

    let encrypted_result = if !cfg!(test)
        && !crate::exporter::has_env_passphrase()
        && std::io::stdin().is_terminal()
    {
        use crate::utils::prompt::{PromptOutcome, prompt_passphrase_with_confirm};
        use zeroize::Zeroize;
        match prompt_passphrase_with_confirm(cfg!(windows)) {
            PromptOutcome::Entered(mut pass) => {
                let res = crate::exporter::export_to_json_with_passphrase(snapshot, Some(&pass));
                pass.zeroize();
                Some(res)
            }
            PromptOutcome::Empty => Some(crate::exporter::export_to_json(snapshot)),
            PromptOutcome::Cancelled => {
                println!("  ⛔ ENCRYPTED:  skipped (passphrase prompt cancelled)");
                None
            }
        }
    } else {
        Some(crate::exporter::export_to_json(snapshot))
    };

    if let Some(result) = encrypted_result {
        match result {
            Ok(p) => {
                println!("  ✅ ENCRYPTED:  {}", p.display());
                let pocket = crate::exporter::pocket_path_for(&p);
                if pocket.is_file() {
                    println!("  ✅ POCKET:     {}", pocket.display());
                    println!(
                        "     Carry that file to the local ZeroClaw endpoint. This process does not dial out."
                    );
                }
            }
            Err(e) => println!("  ❌ ENCRYPTED:  {e}"),
        }
    }
}

fn finish_cli(wait_for_exit: bool) {
    if wait_for_exit && (!std::io::stdout().is_terminal() || !std::io::stdin().is_terminal()) {
        let _ = crossterm::terminal::disable_raw_mode();
        println!("\n[!] Audit Complete. Press Enter to exit.");
        let mut _input = String::new();
        let _ = std::io::stdin().read_line(&mut _input);
    } else {
        println!("\n[!] Audit Complete.");
    }
}

/// Renders a formatted ASCII dashboard to the terminal (delegates to `tui::render_cockpit`).
pub fn render_cli_dashboard(snapshot: &Snapshot) {
    tui::render_cockpit(snapshot);
}

/// Represents the primary visual states of the Cortex application.
pub enum AppState {
    /// Idle launcher state waiting for operator `SCAN ALL` or individual `RUN`.
    Ready,
    /// Live audit execution phase.
    Scanning {
        /// Receiver for granular progress updates.
        progress_rx: MpscReceiver<ProgressUpdate>,
        /// Receiver for the final compiled Snapshot struct.
        snapshot_rx: OneshotReceiver<Snapshot>,
        /// Cached progress value for the UI progress bar.
        current_progress: f32,
        /// Last received status message from the engine.
        last_message: String,
        /// Rolling history of sensor milestone messages for live ticker.
        recent_messages: Vec<String>,
        /// Sweep angle for rotating radar reticle.
        sweep_angle: f32,
        /// Timestamp when scanning began.
        start_time: std::time::Instant,
    },
    /// Audit completion and result visualization phase.
    Dashboard {
        /// The completed security audit report.
        snapshot: Snapshot,
        /// Feedback message for the operator regarding export actions.
        export_status: Option<String>,
        /// The active operational tab view.
        selected_tab: tabs::DashboardTab,
        /// Active sub-view in the In-App Report Inspector.
        inspector_view: preview::InspectorView,
    },
    /// The engine channel closed before a snapshot arrived.
    Failed { message: String },
}

/// Export artifact format selected when opening the passphrase modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PendingExportTarget {
    #[default]
    Dat,
    EncryptedTxt,
}

/// Ephemeral UI state for the interactive desktop cockpit (filter bar, passphrase modal, help).
pub struct DashboardUiState {
    pub filter_active: bool,
    pub filter_query: String,
    pub filter_focus_requested: bool,
    pub show_help: bool,
    pub passphrase_modal_open: bool,
    pub passphrase_input: String,
    pub passphrase_focus_requested: bool,
    pub export_target: PendingExportTarget,
    pub decrypt_modal_open: bool,
    pub decrypt_vault_path: String,
    pub decrypt_passphrase_input: String,
    pub decrypt_status: Option<(bool, String)>,
    pub decrypt_preview_text: Option<String>,
    pub decrypt_focus_requested: bool,
    pub scroll_offset_y: f32,
    pub scroll_max_y: f32,
    pub last_export_dir: Option<std::path::PathBuf>,
    pub rescan_requested: bool,
    pub pending_sensor_run: Option<&'static str>,
    pub return_to_scanner: bool,
    pub guided_mode: bool,
    pub light_theme: bool,
}

impl Default for DashboardUiState {
    fn default() -> Self {
        Self {
            filter_active: false,
            filter_query: String::new(),
            filter_focus_requested: false,
            show_help: false,
            passphrase_modal_open: false,
            passphrase_input: String::new(),
            passphrase_focus_requested: false,
            export_target: PendingExportTarget::Dat,
            decrypt_modal_open: false,
            decrypt_vault_path: String::new(),
            decrypt_passphrase_input: String::new(),
            decrypt_status: None,
            decrypt_preview_text: None,
            decrypt_focus_requested: false,
            scroll_offset_y: 0.0,
            scroll_max_y: 0.0,
            last_export_dir: None,
            rescan_requested: false,
            pending_sensor_run: None,
            return_to_scanner: false,
            guided_mode: true,
            light_theme: false,
        }
    }
}

impl Drop for DashboardUiState {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.passphrase_input.zeroize();
        self.decrypt_passphrase_input.zeroize();
    }
}

/// The main application container for the egui framework.
pub struct CortexApp {
    /// Internal application state.
    state: AppState,
    /// Interactive dashboard overlays and controls.
    ui_state: DashboardUiState,
}

impl CortexApp {
    /// Initializes the application in the idle 'Ready' state (no auto-scan on startup).
    pub fn new_ready() -> Self {
        Self {
            state: AppState::Ready,
            ui_state: DashboardUiState::default(),
        }
    }

    /// Initializes the application in the initial 'Scanning' state.
    pub fn new(
        progress_rx: MpscReceiver<ProgressUpdate>,
        snapshot_rx: OneshotReceiver<Snapshot>,
    ) -> Self {
        Self {
            state: AppState::Scanning {
                progress_rx,
                snapshot_rx,
                current_progress: 0.0,
                last_message: "Initializing engine...".to_string(),
                recent_messages: Vec::new(),
                sweep_angle: 0.0,
                start_time: std::time::Instant::now(),
            },
            ui_state: DashboardUiState::default(),
        }
    }
}

impl eframe::App for CortexApp {
    /// The primary UI update loop called by the egui framework.
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mode = if self.ui_state.light_theme {
            theme::ThemeMode::Light
        } else {
            theme::ThemeMode::Dark
        };
        theme::apply_theme(ctx, mode);
        pump_with_ui(&mut self.state, &mut self.ui_state, ctx);
        if self.ui_state.return_to_scanner {
            self.ui_state.return_to_scanner = false;
            self.state = AppState::Ready;
            ctx.request_repaint();
        } else if self.ui_state.rescan_requested {
            self.ui_state.rescan_requested = false;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let (p_tx, p_rx) = tokio::sync::mpsc::channel(100);
                let (s_tx, s_rx) = tokio::sync::oneshot::channel();
                handle.spawn(async move {
                    let final_snapshot = crate::engine::CortexEngine::run_audit(p_tx).await;
                    let _ = s_tx.send(final_snapshot);
                });
                self.state = AppState::Scanning {
                    progress_rx: p_rx,
                    snapshot_rx: s_rx,
                    current_progress: 0.0,
                    last_message: "Initializing 19-sensor autonomous audit...".to_string(),
                    recent_messages: Vec::new(),
                    sweep_angle: 0.0,
                    start_time: std::time::Instant::now(),
                };
                ctx.request_repaint();
            }
        } else if let Some(sensor_id) = self.ui_state.pending_sensor_run.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let (p_tx, p_rx) = tokio::sync::mpsc::channel(32);
            let (s_tx, s_rx) = tokio::sync::oneshot::channel();
            handle.spawn(async move {
                if let Some(snap) =
                    crate::engine::CortexEngine::run_single_sensor(sensor_id, p_tx).await
                {
                    let _ = s_tx.send(snap);
                }
            });
            self.state = AppState::Scanning {
                progress_rx: p_rx,
                snapshot_rx: s_rx,
                current_progress: 0.0,
                last_message: format!("Running individual sensor: {sensor_id}..."),
                recent_messages: Vec::new(),
                sweep_angle: 0.0,
                start_time: std::time::Instant::now(),
            };
            ctx.request_repaint();
        }
    }
}

#[cfg(test)]
fn pump(state: &mut AppState, ctx: &egui::Context) {
    let mut ui_state = DashboardUiState::default();
    pump_with_ui(state, &mut ui_state, ctx);
}

fn pump_with_ui(state: &mut AppState, ui_state: &mut DashboardUiState, ctx: &egui::Context) {
    match state {
        AppState::Ready => {
            if !ui_state.decrypt_modal_open && !ctx.wants_keyboard_input() {
                ctx.input(|i| {
                    if i.key_pressed(egui::Key::Escape) && ui_state.show_help {
                        ui_state.show_help = false;
                    } else if i.key_pressed(egui::Key::D) {
                        open_decrypt_modal(ui_state);
                    } else if i.key_pressed(egui::Key::F1) || i.key_pressed(egui::Key::Questionmark)
                    {
                        ui_state.show_help = !ui_state.show_help;
                    }
                });
            }
            egui::CentralPanel::default().show(ctx, |ui| {
                match scanning::render_tactical_scanner_interactive(
                    ui,
                    0.0,
                    "Ready — Click SCAN ALL or RUN any individual module",
                    &[],
                    0.0,
                    0.0,
                    false,
                ) {
                    scanning::ScannerAction::ScanAll => {
                        ui_state.rescan_requested = true;
                    }
                    scanning::ScannerAction::RunSensor(sensor_id) => {
                        ui_state.pending_sensor_run = Some(sensor_id);
                    }
                    scanning::ScannerAction::OpenDecrypt => {
                        open_decrypt_modal(ui_state);
                    }
                    scanning::ScannerAction::ToggleHelp => {
                        ui_state.show_help = !ui_state.show_help;
                    }
                    scanning::ScannerAction::None => {}
                }
            });
            render_help_modal(ctx, ui_state);
            render_decrypt_modal(ctx, state, ui_state);
        }
        AppState::Scanning {
            progress_rx,
            snapshot_rx,
            current_progress,
            last_message,
            recent_messages,
            sweep_angle,
            start_time,
        } => {
            // 1. Drain the progress update channel without blocking the UI thread.
            while let Ok(update) = progress_rx.try_recv() {
                *current_progress = update.percentage;
                if !update.message.is_empty() && last_message.as_str() != update.message {
                    recent_messages.push(update.message.clone());
                    if recent_messages.len() > 12 {
                        recent_messages.remove(0);
                    }
                }
                *last_message = update.message;
            }

            // 2. Poll for the final engine snapshot.
            match snapshot_rx.try_recv() {
                Ok(snapshot) => {
                    *state = AppState::Dashboard {
                        snapshot,
                        export_status: None,
                        selected_tab: tabs::DashboardTab::default(),
                        inspector_view: preview::InspectorView::default(),
                    };
                    ctx.request_repaint();
                    return pump_with_ui(state, ui_state, ctx);
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    *state = AppState::Failed {
                        message: "Engine task ended without a snapshot.".to_string(),
                    };
                    ctx.request_repaint();
                    return pump_with_ui(state, ui_state, ctx);
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            }

            // Animate rotating radar and request repaint for smooth animation
            *sweep_angle += 0.06_f32;
            let elapsed_secs = start_time.elapsed().as_secs_f32();
            ctx.request_repaint_after(std::time::Duration::from_millis(16));

            // 3. Render the Tactical Scanner View.
            egui::CentralPanel::default().show(ctx, |ui| {
                scanning::render_tactical_scanner(
                    ui,
                    *current_progress,
                    last_message,
                    recent_messages,
                    *sweep_angle,
                    elapsed_secs,
                );
            });
        }

        AppState::Dashboard {
            snapshot,
            export_status,
            selected_tab,
            inspector_view,
        } => {
            // 4. Render the Final Tactical Dashboard View.
            egui::CentralPanel::default().show(ctx, |ui| {
                render_dashboard(
                    ui,
                    snapshot,
                    export_status,
                    selected_tab,
                    inspector_view,
                    ui_state,
                );
            });
            render_decrypt_modal(ctx, state, ui_state);
        }
        AppState::Failed { message } => {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(80.0);
                    ui.heading("CORTEX ENGINE STOPPED");
                    ui.add_space(16.0);
                    ui.label(message.as_str());
                });
            });
        }
    }
}

/// Helper function to render the security audit dashboard grid with multi-tab navigation.
fn render_dashboard(
    ui: &mut egui::Ui,
    snapshot: &Snapshot,
    export_status: &mut Option<String>,
    selected_tab: &mut tabs::DashboardTab,
    inspector_view: &mut preview::InspectorView,
    ui_state: &mut DashboardUiState,
) {
    let matrix = crate::exporter::mitre::evaluate_mitre_matrix(snapshot);
    let afi_map = crate::exporter::mitre::calculate_adversary_feasibility(&matrix);
    let avg_afi = if !afi_map.is_empty() {
        afi_map.values().sum::<f32>() / afi_map.len() as f32
    } else {
        0.0
    };

    // Global cockpit shortcuts (suppressed while typing into filter or while a modal is open)
    let ctx = ui.ctx().clone();
    let wants_kb = ctx.wants_keyboard_input();
    let modal_open = ui_state.decrypt_modal_open || ui_state.passphrase_modal_open;
    let prev_tab = *selected_tab;
    ctx.input(|i| {
        if i.key_pressed(egui::Key::Escape) {
            if !modal_open {
                if ui_state.show_help {
                    ui_state.show_help = false;
                } else if ui_state.filter_active {
                    ui_state.filter_active = false;
                    ui_state.filter_query.clear();
                }
            }
        } else if !modal_open && !wants_kb {
            if (i.modifiers.ctrl && i.key_pressed(egui::Key::F)) || i.key_pressed(egui::Key::Slash)
            {
                ui_state.filter_active = true;
                ui_state.filter_focus_requested = true;
            } else if i.key_pressed(egui::Key::F1) || i.key_pressed(egui::Key::Questionmark) {
                ui_state.show_help = !ui_state.show_help;
            } else if i.key_pressed(egui::Key::R) {
                ui_state.rescan_requested = true;
            } else if !i.modifiers.ctrl && i.key_pressed(egui::Key::D) {
                open_decrypt_modal(ui_state);
            } else if !i.modifiers.ctrl && i.key_pressed(egui::Key::E) {
                ui_state.export_target = PendingExportTarget::Dat;
                ui_state.passphrase_modal_open = true;
                ui_state.passphrase_focus_requested = true;
            } else if i.key_pressed(egui::Key::J) || i.key_pressed(egui::Key::ArrowDown) {
                ui_state.scroll_offset_y =
                    (ui_state.scroll_offset_y + 48.0).min(ui_state.scroll_max_y.max(0.0));
            } else if i.key_pressed(egui::Key::K) || i.key_pressed(egui::Key::ArrowUp) {
                ui_state.scroll_offset_y = (ui_state.scroll_offset_y - 48.0).max(0.0);
            } else if (i.modifiers.ctrl && i.key_pressed(egui::Key::D))
                || i.key_pressed(egui::Key::PageDown)
            {
                ui_state.scroll_offset_y =
                    (ui_state.scroll_offset_y + 280.0).min(ui_state.scroll_max_y.max(0.0));
            } else if (i.modifiers.ctrl && i.key_pressed(egui::Key::U))
                || i.key_pressed(egui::Key::PageUp)
            {
                ui_state.scroll_offset_y = (ui_state.scroll_offset_y - 280.0).max(0.0);
            } else if i.key_pressed(egui::Key::Home)
                || (i.key_pressed(egui::Key::G) && !i.modifiers.shift)
            {
                ui_state.scroll_offset_y = 0.0;
            } else if i.key_pressed(egui::Key::End)
                || (i.key_pressed(egui::Key::G) && i.modifiers.shift)
            {
                ui_state.scroll_offset_y = ui_state.scroll_max_y.max(0.0);
            }
        }
    });

    // 1. Top Persistent Header HUD & Tab Navigation Bar
    egui::TopBottomPanel::top("tactical_header").show_inside(ui, |ui| {
        header::render_header_with_controls(
            ui,
            snapshot,
            avg_afi,
            &mut ui_state.guided_mode,
            &mut ui_state.light_theme,
        );
        ui.add_space(8.0);
        if !modal_open {
            tabs::process_tab_hotkeys(ui.ctx(), selected_tab);
        }
        if *selected_tab != prev_tab {
            ui_state.scroll_offset_y = 0.0;
        }
        tabs::render_tab_bar(ui, selected_tab);
        if ui_state.filter_active {
            let pal = theme::active_palette(ui.ctx());
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("FILTER:")
                        .monospace()
                        .strong()
                        .color(pal.accent),
                );
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut ui_state.filter_query)
                        .hint_text("Filter findings by keyword (Enter to lock, Esc to clear)...")
                        .desired_width(360.0),
                );
                if ui_state.filter_focus_requested {
                    resp.request_focus();
                    ui_state.filter_focus_requested = false;
                }
                if ui.button("[CLEAR]").clicked() {
                    ui_state.filter_query.clear();
                    ui_state.filter_active = false;
                }
            });
        }
        ui.add_space(4.0);
    });

    // 2. Persistent Bottom Exfiltration Bar
    egui::TopBottomPanel::bottom("footer").show_inside(ui, |ui| {
        render_footer(ui, export_status, ui_state);
    });

    // 3. Central Tab Content Viewport
    let filter_q = ui_state.filter_query.trim().to_ascii_lowercase();
    egui::CentralPanel::default().show_inside(ui, |ui| {
        let scroll_out = egui::ScrollArea::vertical()
            .vertical_scroll_offset(ui_state.scroll_offset_y)
            .show(ui, |ui| {
                ui.add_space(8.0);
                match *selected_tab {
                    tabs::DashboardTab::Overview => render_overview_tab(
                        ui,
                        snapshot,
                        &filter_q,
                        ui_state.guided_mode,
                        selected_tab,
                    ),
                    tabs::DashboardTab::EdrRadar => render_edr_radar_tab(ui, snapshot),
                    tabs::DashboardTab::StigArmor => render_stig_armor_tab(ui, snapshot),
                    tabs::DashboardTab::MitreAttack => {
                        render_mitre_attack_tab(ui, snapshot, &matrix, &afi_map)
                    }
                    tabs::DashboardTab::ChainOfCustody => render_custody_tab(ui, snapshot),
                    tabs::DashboardTab::PocketBrain => {
                        render_pocket_brain_tab(ui, snapshot, inspector_view)
                    }
                    tabs::DashboardTab::KernelPqc => render_kernel_pqc_tab(ui, snapshot, &filter_q),
                    tabs::DashboardTab::Playbook => visualizers::render_playbook_view(
                        ui, snapshot, &matrix, &afi_map, &filter_q,
                    ),
                }
                ui.add_space(20.0);
            });
        ui_state.scroll_offset_y = scroll_out.state.offset.y;
        ui_state.scroll_max_y =
            (scroll_out.content_size.y - scroll_out.inner_rect.height()).max(0.0);
    });

    // 4. Optional Modal Overlays (Masked Passphrase + Keybinding Help)
    render_passphrase_modal(&ctx, snapshot, export_status, ui_state);
    render_help_modal(&ctx, ui_state);
}

fn filter_summary_lines(text: &str, filter_q: &str) -> String {
    if filter_q.is_empty() {
        return text.to_string();
    }
    let matched: Vec<&str> = text
        .lines()
        .filter(|line| line.to_ascii_lowercase().contains(filter_q))
        .collect();
    if matched.is_empty() {
        "No matching lines for active filter.".to_string()
    } else {
        matched.join("\n")
    }
}

/// [Tab 1] Overview: Guided Executive Brief (default) or Technical Analyst 2x2 grid.
fn render_overview_tab(
    ui: &mut egui::Ui,
    snapshot: &Snapshot,
    filter_q: &str,
    guided_mode: bool,
    selected_tab: &mut tabs::DashboardTab,
) {
    if !guided_mode {
        render_technical_overview_grid(ui, snapshot, filter_q);
        return;
    }

    let pal = theme::active_palette(ui.ctx());
    let data = insights::analyze_snapshot(snapshot);

    // 1. Verdict Banner + Segmented Status Distribution Bar
    let verdict_color = if data.crit_count > 0 || data.hardening_score < 0.5 {
        pal.crimson
    } else if data.warn_count > 0 || data.hardening_score < 0.8 {
        pal.amber
    } else {
        pal.emerald
    };

    widgets::tactical_card(
        ui,
        data.verdict_title,
        Some("Executive Endpoint Summary"),
        verdict_color,
        |ui| {
            ui.label(
                egui::RichText::new(&data.verdict_subtitle)
                    .size(13.0)
                    .color(pal.text_primary),
            );
            ui.add_space(8.0);
            widgets::segmented_status_bar(
                ui,
                data.pass_count,
                data.warn_count,
                data.crit_count,
                data.info_count,
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                widgets::status_pill(
                    ui,
                    &format!("{} PASSED", data.pass_count),
                    widgets::PillLevel::Secure,
                );
                widgets::status_pill(
                    ui,
                    &format!("{} WARNINGS", data.warn_count),
                    widgets::PillLevel::Warning,
                );
                widgets::status_pill(
                    ui,
                    &format!("{} CRITICAL", data.crit_count),
                    widgets::PillLevel::Critical,
                );
                widgets::status_pill(
                    ui,
                    &format!("{} OPEN PORTS", data.listening_ports.len()),
                    widgets::PillLevel::Info,
                );
            });
        },
    );

    ui.add_space(12.0);

    // 2. Two-Column Visual Intelligence: Left (Charts + Vitals/Ports), Right (Priority Actions)
    ui.columns(2, |columns| {
        columns[0].vertical(|ui| {
            widgets::tactical_card(
                ui,
                "4-PILLAR SECURITY SCORECARD",
                Some("0% = Exposed · 100% = Hardened"),
                pal.accent,
                |ui| {
                    widgets::horizontal_metric_bar(
                        ui,
                        "OS & Firmware Hardening",
                        data.hardening_score,
                        theme::posture_color(data.hardening_score),
                        "Secure Boot, VBS/HVCI, Credential Guard, Registry & STIG posture",
                    );
                    ui.add_space(6.0);
                    widgets::horizontal_metric_bar(
                        ui,
                        "EDR & Kernel Monitoring",
                        data.monitoring_score,
                        pal.amber,
                        "Active AV/EDR agents, ETW-TI autologgers, and syscall visibility",
                    );
                    ui.add_space(6.0);
                    widgets::horizontal_metric_bar(
                        ui,
                        "Network Surface Hygiene",
                        data.network_score,
                        theme::posture_color(data.network_score),
                        "Exposure from listening TCP ports (RDP 3389, SMB 445, WinRM 5985)",
                    );
                    ui.add_space(6.0);
                    widgets::horizontal_metric_bar(
                        ui,
                        "Post-Quantum Crypto (PQC)",
                        data.pqc_score,
                        theme::posture_color(data.pqc_score),
                        "Quantum-safe ML-KEM-1024 / TLS readiness",
                    );
                },
            );

            ui.add_space(12.0);

            widgets::tactical_card(
                ui,
                "SYSTEM VITALS & NETWORK PORTS",
                Some("Host Health & Listening Services"),
                theme::MATRIX_VIOLET,
                |ui| {
                    if let (Some(used), Some(total), Some(pct)) =
                        (data.ram_used_gb, data.ram_total_gb, data.ram_pct)
                    {
                        widgets::horizontal_metric_bar(
                            ui,
                            &format!("Memory Usage ({used:.2} GB / {total:.2} GB)"),
                            pct,
                            if pct > 0.85 { pal.crimson } else { pal.accent },
                            "Physical RAM consumption on target endpoint",
                        );
                        ui.add_space(6.0);
                    }
                    if let Some(up) = &data.uptime {
                        ui.label(
                            egui::RichText::new(format!("System Uptime: {up}"))
                                .small()
                                .color(pal.text_muted),
                        );
                    }
                    if let Some(proc_info) = &data.heavy_process {
                        ui.label(
                            egui::RichText::new(format!("Top Memory Process: {proc_info}"))
                                .small()
                                .color(pal.text_muted),
                        );
                    }
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new("LISTENING NETWORK SERVICES:")
                            .strong()
                            .size(11.0)
                            .color(pal.text_primary),
                    );
                    ui.add_space(4.0);
                    if data.listening_ports.is_empty() {
                        ui.label(
                            egui::RichText::new("No exposed TCP listeners parsed.")
                                .small()
                                .color(pal.text_muted),
                        );
                    } else {
                        let mut sorted_ports = data.listening_ports.clone();
                        sorted_ports.sort_by_key(|(port, _)| {
                            let is_risky =
                                matches!(port, 21 | 23 | 135 | 139 | 445 | 3389 | 5900 | 5985);
                            (!is_risky, *port)
                        });

                        const MAX_CHIPS: usize = 12;
                        let visible_count = sorted_ports.len().min(MAX_CHIPS);
                        egui::Grid::new("overview_ports_grid")
                            .num_columns(3)
                            .spacing([6.0, 6.0])
                            .show(ui, |ui| {
                                for (idx, (port, svc)) in
                                    sorted_ports.iter().take(visible_count).enumerate()
                                {
                                    let level = if matches!(
                                        port,
                                        21 | 23 | 135 | 139 | 445 | 3389 | 5900 | 5985
                                    ) {
                                        widgets::PillLevel::Warning
                                    } else {
                                        widgets::PillLevel::Info
                                    };
                                    widgets::status_pill(ui, &format!("{port} {svc}"), level);
                                    if idx % 3 == 2 {
                                        ui.end_row();
                                    }
                                }
                            });

                        if sorted_ports.len() > MAX_CHIPS {
                            let hidden = sorted_ports.len() - MAX_CHIPS;
                            ui.add_space(6.0);
                            egui::CollapsingHeader::new(
                                egui::RichText::new(format!(
                                    "+{hidden} more listening port(s) — expand full list"
                                ))
                                .small()
                                .color(pal.accent),
                            )
                            .default_open(false)
                            .show(ui, |ui| {
                                let all_ports: Vec<String> = sorted_ports
                                    .iter()
                                    .map(|(p, svc)| format!("{p} ({svc})"))
                                    .collect();
                                ui.label(
                                    egui::RichText::new(all_ports.join(", "))
                                        .monospace()
                                        .small()
                                        .color(pal.text_muted),
                                );
                            });
                        }
                    }
                },
            );
        });

        columns[1].vertical(|ui| {
            widgets::tactical_card(
                ui,
                "PRIORITY FINDINGS & REMEDIATION",
                Some("Plain-English Action Plan"),
                pal.amber,
                |ui| {
                    let filtered: Vec<&insights::PlainFinding> = data
                        .findings
                        .iter()
                        .filter(|f| {
                            filter_q.is_empty()
                                || f.title.to_ascii_lowercase().contains(filter_q)
                                || f.explanation.to_ascii_lowercase().contains(filter_q)
                                || f.pillar.to_ascii_lowercase().contains(filter_q)
                        })
                        .collect();

                    if filtered.is_empty() {
                        ui.label(
                            egui::RichText::new("No findings match the active filter.")
                                .small()
                                .color(pal.text_muted),
                        );
                    }

                    for finding in filtered {
                        let (label, pill) = match finding.severity {
                            insights::FindingSeverity::Critical => {
                                ("CRITICAL", widgets::PillLevel::Critical)
                            }
                            insights::FindingSeverity::Warning => {
                                ("IMPROVE", widgets::PillLevel::Warning)
                            }
                            insights::FindingSeverity::Pass => ("GOOD", widgets::PillLevel::Secure),
                            insights::FindingSeverity::Info => ("INFO", widgets::PillLevel::Info),
                        };

                        let card_frame = egui::Frame::none()
                            .fill(pal.elevated)
                            .stroke(egui::Stroke::new(1.0_f32, pal.border))
                            .rounding(egui::Rounding::same(4.0))
                            .inner_margin(egui::Margin::same(10.0));

                        card_frame.show(ui, |ui| {
                            ui.horizontal(|ui| {
                                widgets::status_pill(ui, label, pill);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if finding.target_tab != tabs::DashboardTab::Overview
                                            && ui
                                                .button(egui::RichText::new("INSPECT ->").small())
                                                .clicked()
                                        {
                                            *selected_tab = finding.target_tab;
                                        }
                                    },
                                );
                            });
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(&finding.title)
                                    .strong()
                                    .size(12.0)
                                    .color(pal.text_primary),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(&finding.explanation)
                                    .size(11.5)
                                    .color(pal.text_muted),
                            );
                            if let Some(fix) = finding.remediation {
                                ui.add_space(4.0);
                                ui.label(
                                    egui::RichText::new(format!("Fix: {fix}"))
                                        .small()
                                        .color(pal.text_muted),
                                );
                            }
                            if let Some(cmd) = finding.remediation_command {
                                ui.add_space(3.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        egui::RichText::new(cmd)
                                            .monospace()
                                            .small()
                                            .color(pal.accent),
                                    );
                                    widgets::copy_button(ui, cmd);
                                });
                            }
                        });
                        ui.add_space(6.0);
                    }
                },
            );
        });
    });

    ui.add_space(10.0);
    egui::CollapsingHeader::new("Raw Sensor Telemetry (Technical Preview)")
        .default_open(false)
        .show(ui, |ui| {
            render_technical_overview_grid(ui, snapshot, filter_q);
        });
}

fn render_technical_overview_grid(ui: &mut egui::Ui, snapshot: &Snapshot, filter_q: &str) {
    let watchers = filter_summary_lines(&snapshot.watchers_summary, filter_q);
    let armor = filter_summary_lines(&snapshot.armor_summary, filter_q);
    let surface = filter_summary_lines(&snapshot.surface_summary, filter_q);
    let vitals = filter_summary_lines(&snapshot.vitals_summary, filter_q);

    ui.columns(2, |columns| {
        // [Top-Left] THE WATCHERS
        widgets::tactical_card(
            &mut columns[0],
            "THE WATCHERS",
            Some("Detection Agents & Monitoring"),
            theme::TELEMETRY_CYAN,
            |ui| {
                ui.set_min_height(140.0);
                ui.label(egui::RichText::new(watchers).monospace());
            },
        );

        // [Top-Right] THE ARMOR
        widgets::tactical_card(
            &mut columns[1],
            "THE ARMOR",
            Some("OS Hardening & Exploit Mitigations"),
            theme::SIGNAL_EMERALD,
            |ui| {
                ui.set_min_height(140.0);
                ui.label(egui::RichText::new(armor).monospace());
            },
        );
    });

    ui.add_space(16.0);

    ui.columns(2, |columns| {
        // [Bottom-Left] THE SURFACE
        widgets::tactical_card(
            &mut columns[0],
            "THE SURFACE",
            Some("Network Exposure & Privileged Access"),
            theme::ALERT_CRIMSON,
            |ui| {
                ui.set_min_height(140.0);
                ui.label(egui::RichText::new(surface).monospace());
            },
        );

        // [Bottom-Right] SYSTEM VITALS
        widgets::tactical_card(
            &mut columns[1],
            "SYSTEM VITALS",
            Some("Host Telemetry & Environment Health"),
            theme::MATRIX_VIOLET,
            |ui| {
                ui.set_min_height(140.0);
                ui.label(egui::RichText::new(vitals).monospace());
            },
        );
    });
}

/// [Tab 2] EDR Radar & Memory Countermeasures.
fn render_edr_radar_tab(ui: &mut egui::Ui, snapshot: &Snapshot) {
    ui.horizontal(|ui| {
        widgets::status_pill(
            ui,
            "ACTIVE EDR TELEMETRY & HOOK INSPECTION",
            widgets::PillLevel::Info,
        );
    });
    ui.add_space(8.0);

    visualizers::render_minifilter_ladder(ui, &snapshot.watchers_summary);
    ui.add_space(14.0);
    visualizers::render_hook_disassembly_view(ui, &snapshot.watchers_summary);
}

/// [Tab 3] DISA STIG Compliance & Hardware Isolation.
fn render_stig_armor_tab(ui: &mut egui::Ui, snapshot: &Snapshot) {
    ui.horizontal(|ui| {
        widgets::status_pill(
            ui,
            "DoD DISA STIG BENCHMARKS & HARDENING",
            widgets::PillLevel::Info,
        );
    });
    ui.add_space(8.0);

    visualizers::render_stig_compliance_table(ui, &snapshot.armor_summary);
}

/// [Tab 4] MITRE ATT&CK Matrix & AFI Scoring.
fn render_mitre_attack_tab(
    ui: &mut egui::Ui,
    _snapshot: &Snapshot,
    matrix: &[crate::exporter::mitre::MitreTechnique],
    afi_map: &std::collections::HashMap<String, f32>,
) {
    visualizers::render_mitre_matrix_navigator(ui, matrix, afi_map);
}

/// [Tab 5] Cryptographic Hardware Attestation & Merkle Custody Seals.
fn render_custody_tab(ui: &mut egui::Ui, snapshot: &Snapshot) {
    visualizers::render_merkle_graph_view(ui, snapshot);
}

/// [Tab 6] Pocket-Brain Offline AI Synthesis & RAG Telemetry.
fn render_pocket_brain_tab(
    ui: &mut egui::Ui,
    snapshot: &Snapshot,
    inspector_view: &mut preview::InspectorView,
) {
    preview::render_report_inspector(ui, snapshot, inspector_view);
}

/// [Tab 7] Deep-Kernel Telemetry & Post-Quantum Cryptography (PQC) Readiness.
fn render_kernel_pqc_tab(ui: &mut egui::Ui, snapshot: &Snapshot, filter_q: &str) {
    let pqc_level = if snapshot.armor_summary.contains("QUANTUM-SAFE") {
        ("QUANTUM-SAFE", widgets::PillLevel::Secure)
    } else if snapshot.armor_summary.contains("PQC-CAPABLE") {
        ("PQC-CAPABLE", widgets::PillLevel::Warning)
    } else {
        ("PQC AUDIT", widgets::PillLevel::Info)
    };

    ui.horizontal(|ui| {
        widgets::status_pill(
            ui,
            "DEEP-KERNEL SENSORS & PQC CRYPTOGRAPHY",
            widgets::PillLevel::Info,
        );
        widgets::status_pill(ui, pqc_level.0, pqc_level.1);
    });
    ui.add_space(10.0);

    let extract = |source: &str, keys: &[&str]| -> String {
        let lines: Vec<&str> = source
            .lines()
            .filter(|l| {
                let lower = l.to_ascii_lowercase();
                let key_hit = keys.iter().any(|k| lower.contains(k));
                let filter_hit = filter_q.is_empty() || lower.contains(filter_q);
                key_hit && filter_hit
            })
            .collect();
        if lines.is_empty() {
            "No matching deep-kernel telemetry recorded.".to_string()
        } else {
            lines.join("\n")
        }
    };

    ui.columns(2, |columns| {
        widgets::tactical_card(
            &mut columns[0],
            "DRIVERS, ETW-TI & HVCI",
            Some("DriverRadar · EtwTiScanner · HvciRadar"),
            theme::TELEMETRY_CYAN,
            |ui| {
                ui.set_min_height(130.0);
                ui.label(
                    egui::RichText::new(extract(
                        &format!("{}\n{}", snapshot.watchers_summary, snapshot.armor_summary),
                        &["driver", "byovd", "etw", "hvci", "vbs", "lsm", "lockdown"],
                    ))
                    .monospace(),
                );
            },
        );

        widgets::tactical_card(
            &mut columns[1],
            "UEFI FIRMWARE & MEMORY ANOMALIES",
            Some("UefiSensor · MemoryAnomalyRadar"),
            theme::TACTICAL_AMBER,
            |ui| {
                ui.set_min_height(130.0);
                ui.label(
                    egui::RichText::new(extract(
                        &format!("{}\n{}", snapshot.armor_summary, snapshot.vitals_summary),
                        &[
                            "uefi",
                            "secure boot",
                            "tpm",
                            "memory",
                            "hollow",
                            "unbacked",
                            "wx",
                        ],
                    ))
                    .monospace(),
                );
            },
        );
    });

    ui.add_space(12.0);

    ui.columns(2, |columns| {
        widgets::tactical_card(
            &mut columns[0],
            "NETRADAR STEALTH TELEMETRY",
            Some("NetRadar · Socket & Listener Exposure"),
            theme::ALERT_CRIMSON,
            |ui| {
                ui.set_min_height(120.0);
                ui.label(
                    egui::RichText::new(extract(
                        &snapshot.surface_summary,
                        &["netradar", "tcp", "listen", "port", "socket", "raw"],
                    ))
                    .monospace(),
                );
            },
        );

        widgets::tactical_card(
            &mut columns[1],
            "POST-QUANTUM CRYPTOGRAPHY (PQC)",
            Some("PqcRadar · Hybrid ML-KEM-1024 + AES-256-GCM"),
            theme::SIGNAL_EMERALD,
            |ui| {
                ui.set_min_height(120.0);
                ui.label(
                    egui::RichText::new(extract(
                        &snapshot.armor_summary,
                        &[
                            "pqc",
                            "quantum",
                            "ml-kem",
                            "kyber",
                            "dilithium",
                            "tls",
                            "crtxpqc1",
                        ],
                    ))
                    .monospace(),
                );
            },
        );
    });
}

fn execute_encrypted_export(
    snapshot: &Snapshot,
    passphrase: Option<&str>,
    export_status: &mut Option<String>,
    ui_state: &mut DashboardUiState,
) {
    match crate::exporter::export_to_json_with_passphrase(snapshot, passphrase) {
        Ok(path) => {
            ui_state.last_export_dir = path.parent().map(|p| p.to_path_buf());
            let seal = crate::exporter::seal_path_for(&path);
            *export_status = Some(if seal.is_file() {
                format!("ENCRYPTED: {} (+ .seal.json)", path.display())
            } else {
                format!("ENCRYPTED: {}", path.display())
            });
        }
        Err(e) => {
            *export_status = Some(format!("EXPORT FAILED: {}", e));
        }
    }
}

fn execute_encrypted_txt_export(
    snapshot: &Snapshot,
    passphrase: Option<&str>,
    export_status: &mut Option<String>,
    ui_state: &mut DashboardUiState,
) {
    match crate::exporter::export_to_txt_encrypted(snapshot, passphrase) {
        Ok(path) => {
            ui_state.last_export_dir = path.parent().map(|p| p.to_path_buf());
            *export_status = Some(format!("ENCRYPTED TXT: {}", path.display()));
        }
        Err(e) => {
            *export_status = Some(format!("EXPORT FAILED: {}", e));
        }
    }
}

fn render_passphrase_modal(
    ctx: &egui::Context,
    snapshot: &Snapshot,
    export_status: &mut Option<String>,
    ui_state: &mut DashboardUiState,
) {
    if !ui_state.passphrase_modal_open {
        return;
    }

    let pal = theme::active_palette(ctx);
    let mut close_modal = false;
    let mut submit = false;
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        close_modal = true;
    }
    let prompt_caption = match ui_state.export_target {
        PendingExportTarget::Dat => {
            "Enter a transport passphrase to seal the CRTXPQC1 (.dat) + ZeroClaw envelope:"
        }
        PendingExportTarget::EncryptedTxt => {
            "Enter a transport passphrase to seal the encrypted text report (.txt.dat):"
        }
    };

    egui::Window::new("ENCRYPTED EXFILTRATION PASSPHRASE")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| {
            ui.label(
                egui::RichText::new(prompt_caption)
                    .small()
                    .color(pal.text_muted),
            );
            ui.add_space(8.0);
            let resp = ui.add(
                egui::TextEdit::singleline(&mut ui_state.passphrase_input)
                    .password(true)
                    .desired_width(340.0)
                    .hint_text("Transport passphrase..."),
            );
            if ui_state.passphrase_focus_requested {
                resp.request_focus();
                ui_state.passphrase_focus_requested = false;
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let seal_btn =
                    ui.button(egui::RichText::new("SEAL & EXPORT [Enter]").color(pal.text_primary));
                let cancel_btn =
                    ui.button(egui::RichText::new("CANCEL [Esc]").color(pal.text_primary));
                if seal_btn.clicked() {
                    submit = true;
                }
                if cancel_btn.clicked() {
                    close_modal = true;
                }
                if !close_modal
                    && !cancel_btn.has_focus()
                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                {
                    submit = true;
                }
            });
        });

    if submit {
        use zeroize::Zeroize;
        let trimmed = ui_state.passphrase_input.trim().to_string();
        if !trimmed.is_empty() {
            match ui_state.export_target {
                PendingExportTarget::Dat => {
                    execute_encrypted_export(snapshot, Some(&trimmed), export_status, ui_state);
                }
                PendingExportTarget::EncryptedTxt => {
                    execute_encrypted_txt_export(snapshot, Some(&trimmed), export_status, ui_state);
                }
            }
        } else {
            *export_status = Some("EXPORT CANCELED: Empty passphrase.".to_string());
        }
        ui_state.passphrase_input.zeroize();
        ui_state.passphrase_modal_open = false;
    } else if close_modal {
        use zeroize::Zeroize;
        ui_state.passphrase_input.zeroize();
        ui_state.passphrase_modal_open = false;
    }
}

fn render_help_modal(ctx: &egui::Context, ui_state: &mut DashboardUiState) {
    if !ui_state.show_help {
        return;
    }
    let pal = theme::active_palette(ctx);
    egui::Window::new("CORTEX COCKPIT SHORTCUTS")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| {
            let shortcuts = [
                (
                    "1-8 / h l / <- ->",
                    "Switch or cycle between 8 operational tabs",
                ),
                ("j k / Up Down", "Scroll viewport down / up (Vim keys)"),
                (
                    "Ctrl+D / Ctrl+U",
                    "Scroll half-page down / up (or PageDown / PageUp)",
                ),
                ("g / G", "Jump to top / bottom of viewport (or Home / End)"),
                ("/ / Ctrl+F", "Toggle live keyword filter bar"),
                ("D", "Open Decrypt modal (.dat / .txt.dat; Ctrl+O browse)"),
                ("E", "Open Export DAT passphrase modal"),
                ("R", "Re-run full 19-sensor audit"),
                ("? / F1", "Toggle this shortcut overlay"),
                ("Esc", "Close active modal or clear filter"),
            ];
            for (k, desc) in shortcuts {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("{k:<18}"))
                            .monospace()
                            .strong()
                            .color(pal.accent),
                    );
                    ui.label(egui::RichText::new(desc).small().color(pal.text_primary));
                });
            }
            ui.add_space(8.0);
            if ui.button("CLOSE").clicked() {
                ui_state.show_help = false;
            }
        });
}

fn open_decrypt_modal(ui_state: &mut DashboardUiState) {
    use zeroize::Zeroize;
    ui_state.decrypt_passphrase_input.zeroize();
    ui_state.decrypt_status = None;
    ui_state.decrypt_preview_text = None;
    ui_state.decrypt_modal_open = true;
    ui_state.decrypt_focus_requested = true;
}

fn close_decrypt_modal(ui_state: &mut DashboardUiState) {
    use zeroize::Zeroize;
    ui_state.decrypt_passphrase_input.zeroize();
    ui_state.decrypt_modal_open = false;
}

fn decrypted_output_path(vault_path: &str, is_json: bool) -> String {
    let trimmed = vault_path.trim();
    let stem = trimmed
        .strip_suffix(".dat")
        .or_else(|| trimmed.strip_suffix(".bin"))
        .unwrap_or(trimmed);
    if is_json {
        let clean = stem.strip_suffix(".json").unwrap_or(stem);
        format!("{clean}.decrypted.json")
    } else {
        let clean = stem.strip_suffix(".txt").unwrap_or(stem);
        format!("{clean}.decrypted.txt")
    }
}

fn write_decrypted_file(out_path: &str, plaintext: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(out_path)
            .map_err(|e| format!("Write failed: {e}"))?;
        f.write_all(plaintext.as_bytes())
            .map_err(|e| format!("Write failed: {e}"))
    }
    #[cfg(not(unix))]
    {
        std::fs::write(out_path, plaintext.as_bytes()).map_err(|e| format!("Write failed: {e}"))
    }
}

fn execute_decrypt_vault(
    state: &mut AppState,
    ui_state: &mut DashboardUiState,
    load_into_cockpit: bool,
) {
    use zeroize::Zeroize;
    let vault_path = ui_state.decrypt_vault_path.trim().to_string();
    if vault_path.is_empty() {
        ui_state.decrypt_status = Some((false, "Select or enter a .dat file path.".to_string()));
        return;
    }

    let pass = ui_state.decrypt_passphrase_input.trim().to_string();
    let pass_opt = if pass.is_empty() {
        None
    } else {
        Some(pass.as_str())
    };
    let result =
        crate::decoder::decode_file_with_passphrase(std::path::Path::new(&vault_path), pass_opt);
    ui_state.decrypt_passphrase_input.zeroize();

    match result {
        Ok(plaintext) => {
            if load_into_cockpit && let Ok(snapshot) = serde_json::from_str::<Snapshot>(&plaintext)
            {
                *state = AppState::Dashboard {
                    snapshot,
                    export_status: Some(format!("DECRYPTED & LOADED: {vault_path}")),
                    selected_tab: tabs::DashboardTab::Overview,
                    inspector_view: preview::InspectorView::default(),
                };
                ui_state.decrypt_modal_open = false;
                ui_state.decrypt_preview_text = None;
                ui_state.decrypt_status = None;
                ui_state.last_export_dir = std::path::Path::new(&vault_path)
                    .parent()
                    .map(|p| p.to_path_buf());
                return;
            }

            let is_json = serde_json::from_str::<serde_json::Value>(&plaintext).is_ok();
            let out_path = decrypted_output_path(&vault_path, is_json);
            match write_decrypted_file(&out_path, &plaintext) {
                Ok(()) => {
                    ui_state.decrypt_status = Some((true, format!("Decrypted -> {out_path}")));
                    ui_state.decrypt_preview_text = Some(plaintext);
                    ui_state.last_export_dir = std::path::Path::new(&out_path)
                        .parent()
                        .map(|p| p.to_path_buf());
                }
                Err(e) => {
                    ui_state.decrypt_status = Some((false, e));
                }
            }
        }
        Err(e) => {
            ui_state.decrypt_status = Some((false, format!("Decryption failed: {e}")));
        }
    }
}

fn render_decrypt_modal(
    ctx: &egui::Context,
    state: &mut AppState,
    ui_state: &mut DashboardUiState,
) {
    if !ui_state.decrypt_modal_open {
        return;
    }

    let pal = theme::active_palette(ctx);
    let mut do_load = false;
    let mut do_save = false;
    let mut do_cancel = false;
    let mut browse_vault = false;

    ctx.input(|i| {
        if i.key_pressed(egui::Key::Escape) {
            do_cancel = true;
        } else if i.modifiers.ctrl && i.key_pressed(egui::Key::O) {
            browse_vault = true;
        } else if i.modifiers.ctrl && i.key_pressed(egui::Key::S) {
            do_save = true;
        }
    });

    egui::Window::new("DECRYPT SEALED REPORT (.DAT / .TXT.DAT)")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| {
            ui.set_min_width(500.0);
            ui.label(
                egui::RichText::new(
                    "Supports CRTXPQC1 (ML-KEM-1024 + AES-256-GCM) and legacy pre-PQC .dat files. (Tab cycles fields · Ctrl+O Browse · Ctrl+S Save)",
                )
                .small()
                .color(pal.text_muted),
            );
            ui.add_space(8.0);
            ui.label("Encrypted Report File (.dat / .txt.dat):");
            let mut browse_focused = false;
            ui.horizontal(|ui| {
                let path_resp = ui.add(
                    egui::TextEdit::singleline(&mut ui_state.decrypt_vault_path)
                        .desired_width(390.0)
                        .hint_text("Select or paste path to sealed .dat file..."),
                );
                if ui_state.decrypt_focus_requested && ui_state.decrypt_vault_path.trim().is_empty()
                {
                    path_resp.request_focus();
                    ui_state.decrypt_focus_requested = false;
                }
                let browse_btn = ui.button("BROWSE... [Ctrl+O]");
                browse_focused = browse_btn.has_focus();
                if browse_btn.clicked() {
                    browse_vault = true;
                }
            });

            ui.add_space(8.0);
            ui.label("Transport Passphrase (leave empty for Windows host-bound .dat):");
            let key_resp = ui.add(
                egui::TextEdit::singleline(&mut ui_state.decrypt_passphrase_input)
                    .password(true)
                    .desired_width(480.0)
                    .hint_text("Passphrase..."),
            );
            if ui_state.decrypt_focus_requested {
                key_resp.request_focus();
                ui_state.decrypt_focus_requested = false;
            }

            if let Some((ok, ref msg)) = ui_state.decrypt_status {
                ui.add_space(6.0);
                let color = if ok { pal.emerald } else { pal.crimson };
                ui.colored_label(color, msg);
            }

            if let Some(ref preview) = ui_state.decrypt_preview_text {
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .max_height(160.0)
                    .show(ui, |ui| {
                        ui.monospace(preview);
                    });
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let load_btn = ui.button(
                    egui::RichText::new("DECRYPT & LOAD COCKPIT [Enter]")
                        .color(pal.emerald)
                        .strong(),
                );
                let save_btn = ui.button(
                    egui::RichText::new("DECRYPT & SAVE FILE [Ctrl+S]").color(pal.text_primary),
                );
                let cancel_btn =
                    ui.button(egui::RichText::new("CANCEL [Esc]").color(pal.text_primary));
                if load_btn.clicked() {
                    do_load = true;
                }
                if save_btn.clicked() {
                    do_save = true;
                }
                if cancel_btn.clicked() {
                    do_cancel = true;
                }
                if !do_cancel
                    && !browse_focused
                    && !save_btn.has_focus()
                    && !cancel_btn.has_focus()
                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                {
                    do_load = true;
                }
            });
        });

    if browse_vault
        && let Some(selected) = pick_file_dialog(
            "Select Sealed Cortex Report",
            "Cortex Reports (*.dat;*.bin)\0*.dat;*.bin\0All Files (*.*)\0*.*\0\0",
        )
    {
        ui_state.decrypt_vault_path = selected;
    }

    if do_load {
        execute_decrypt_vault(state, ui_state, true);
    } else if do_save {
        execute_decrypt_vault(state, ui_state, false);
    } else if do_cancel {
        close_decrypt_modal(ui_state);
    }
}

/// Opens the native OS open-file dialog without external crate dependencies.
fn pick_file_dialog(title: &str, filter_spec: &str) -> Option<String> {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct OpenFileNameW {
            l_struct_size: u32,
            hwnd_owner: usize,
            h_instance: usize,
            lpstr_filter: *const u16,
            lpstr_custom_filter: *mut u16,
            n_max_custom_filter: u32,
            n_filter_index: u32,
            lpstr_file: *mut u16,
            n_max_file: u32,
            lpstr_file_title: *mut u16,
            n_max_file_title: u32,
            lpstr_initial_dir: *const u16,
            lpstr_title: *const u16,
            flags: u32,
            n_file_offset: u16,
            n_file_extension: u16,
            lpstr_def_ext: *const u16,
            l_cust_data: isize,
            lpfn_hook: usize,
            lp_template_name: *const u16,
            pv_reserved: *mut core::ffi::c_void,
            dw_reserved: u32,
            flags_ex: u32,
        }

        #[link(name = "comdlg32")]
        unsafe extern "system" {
            fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
        }

        const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
        const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
        const OFN_NOCHANGEDIR: u32 = 0x0000_0008;

        let filter_w: Vec<u16> = filter_spec.encode_utf16().collect();
        let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        let mut file_buf = vec![0u16; 4096];

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: 0,
            h_instance: 0,
            lpstr_filter: filter_w.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_custom_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title_w.as_ptr(),
            flags: OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: std::ptr::null(),
            l_cust_data: 0,
            lpfn_hook: 0,
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok != 0 {
            let end = file_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(file_buf.len());
            let selected = String::from_utf16_lossy(&file_buf[..end]);
            if !selected.trim().is_empty() {
                return Some(selected);
            }
        }
        None
    }

    #[cfg(not(windows))]
    {
        let _ = filter_spec;
        if let Ok(out) = std::process::Command::new("zenity")
            .args(["--file-selection", &format!("--title={title}")])
            .output()
            && out.status.success()
        {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                return Some(p);
            }
        }
        None
    }
}

/// Persistent footer with report export controls.
fn render_footer(
    ui: &mut egui::Ui,
    export_status: &mut Option<String>,
    ui_state: &mut DashboardUiState,
) {
    let pal = theme::active_palette(ui.ctx());
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("REPORT EXPORT:")
                .strong()
                .color(pal.text_primary),
        );

        if ui
            .button(
                egui::RichText::new("EXPORT DAT [E]")
                    .strong()
                    .color(pal.text_primary),
            )
            .on_hover_text(
                "Prompt for passphrase and seal CRTXPQC1 .dat + custody seal (Hotkey: E)",
            )
            .clicked()
        {
            ui_state.export_target = PendingExportTarget::Dat;
            ui_state.passphrase_modal_open = true;
            ui_state.passphrase_focus_requested = true;
        }

        if ui
            .button(
                egui::RichText::new("EXPORT TXT")
                    .strong()
                    .color(pal.text_primary),
            )
            .on_hover_text("Prompt for passphrase and seal encrypted text report (.txt.dat)")
            .clicked()
        {
            ui_state.export_target = PendingExportTarget::EncryptedTxt;
            ui_state.passphrase_modal_open = true;
            ui_state.passphrase_focus_requested = true;
        }

        if ui
            .button(
                egui::RichText::new("DECRYPT [D]")
                    .strong()
                    .color(pal.text_primary),
            )
            .on_hover_text(
                "Decrypt a sealed .dat or .txt.dat report into the cockpit or file (Hotkey: D)",
            )
            .clicked()
        {
            open_decrypt_modal(ui_state);
        }

        if ui
            .button(
                egui::RichText::new("RESCAN [R]")
                    .strong()
                    .color(pal.text_primary),
            )
            .on_hover_text("Re-run all 19 sensors without closing the elevated session (Hotkey: R)")
            .clicked()
        {
            ui_state.rescan_requested = true;
        }

        if ui
            .button(
                egui::RichText::new("SCANNER")
                    .strong()
                    .color(pal.text_primary),
            )
            .on_hover_text("Return to the 19-sensor launcher to run individual modules or SCAN ALL")
            .clicked()
        {
            ui_state.return_to_scanner = true;
        }

        if ui
            .button(
                egui::RichText::new("[?] KEYS")
                    .strong()
                    .color(pal.text_primary),
            )
            .on_hover_text("Keyboard & Vim shortcuts (Hotkey: ? or F1)")
            .clicked()
        {
            ui_state.show_help = !ui_state.show_help;
        }

        ui.label(
            egui::RichText::new("[1-8][h/l] Tabs · [j/k][g/G] Scroll · [/] Filter")
                .small()
                .monospace()
                .color(pal.text_muted),
        );

        if let Some(dir) = &ui_state.last_export_dir
            && ui
                .button(
                    egui::RichText::new("OPEN VAULT")
                        .small()
                        .color(pal.text_primary),
                )
                .clicked()
        {
            #[cfg(windows)]
            {
                let _ = std::process::Command::new("explorer.exe").arg(dir).spawn();
            }
            #[cfg(not(windows))]
            {
                let _ = dir;
            }
        }

        if let Some(status) = export_status {
            let pal = theme::active_palette(ui.ctx());
            ui.add_space(10.0);
            ui.label(
                egui::RichText::new(status.as_str())
                    .italics()
                    .color(pal.amber),
            );
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let pal = theme::active_palette(ui.ctx());
            ui.label(egui::RichText::new("v1.1.0").small().color(pal.text_muted));
        });
    });
    ui.add_space(10.0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{SensorCategory, SensorResult, Snapshot};
    use tokio::sync::{mpsc, oneshot};

    #[test]
    fn test_app_initialization() {
        let (_ptx, prx) = mpsc::channel(1);
        let (_stx, srx) = oneshot::channel();
        let _app = CortexApp::new(prx, srx);
    }

    #[test]
    fn test_app_state_scanning() {
        let (_ptx, prx) = mpsc::channel(1);
        let (_stx, srx) = oneshot::channel();
        let state = AppState::Scanning {
            progress_rx: prx,
            snapshot_rx: srx,
            current_progress: 0.5,
            last_message: "Testing".to_string(),
            recent_messages: vec!["Testing".to_string()],
            sweep_angle: 0.0,
            start_time: std::time::Instant::now(),
        };

        if let AppState::Scanning {
            current_progress, ..
        } = state
        {
            assert_eq!(current_progress, 0.5);
        } else {
            panic!("Expected Scanning state");
        }
    }

    #[test]
    fn test_app_state_dashboard() {
        let snapshot =
            Snapshot::from_results(vec![SensorResult::new(SensorCategory::Vitals, "OK")]);
        let state = AppState::Dashboard {
            snapshot,
            export_status: Some("Done".to_string()),
            selected_tab: tabs::DashboardTab::default(),
            inspector_view: preview::InspectorView::default(),
        };

        if let AppState::Dashboard { export_status, .. } = state {
            assert_eq!(export_status.unwrap(), "Done");
        } else {
            panic!("Expected Dashboard state");
        }
    }

    fn paint(state: &mut AppState) {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            pump(state, ctx);
        });
    }

    fn sample(weight: f32) -> Snapshot {
        let mut result = SensorResult::new(SensorCategory::Armor, "armor");
        result.status_weight = weight;
        Snapshot::from_results(vec![result])
    }

    #[test]
    fn scanning_paints_progress_then_dashboard_and_failure() {
        let (progress_tx, progress_rx) = mpsc::channel(4);
        let (snapshot_tx, snapshot_rx) = oneshot::channel();
        progress_tx
            .blocking_send(ProgressUpdate {
                percentage: 0.4,
                message: "armor".to_string(),
            })
            .unwrap();
        let mut state = AppState::Scanning {
            progress_rx,
            snapshot_rx,
            current_progress: 0.0,
            last_message: String::new(),
            recent_messages: Vec::new(),
            sweep_angle: 0.0,
            start_time: std::time::Instant::now(),
        };
        paint(&mut state);
        snapshot_tx.send(sample(1.0)).unwrap();
        paint(&mut state);
        assert!(matches!(state, AppState::Dashboard { .. }));

        for weight in [1.0, 0.6, 0.2] {
            let mut shown = AppState::Dashboard {
                snapshot: sample(weight),
                export_status: None,
                selected_tab: tabs::DashboardTab::default(),
                inspector_view: preview::InspectorView::default(),
            };
            paint(&mut shown);
        }
        let mut failed = AppState::Failed {
            message: "stopped".to_string(),
        };
        paint(&mut failed);

        let (_progress_tx, progress_rx) = mpsc::channel(1);
        let (snapshot_tx, snapshot_rx) = oneshot::channel::<Snapshot>();
        drop(snapshot_tx);
        let mut closed = AppState::Scanning {
            progress_rx,
            snapshot_rx,
            current_progress: 0.0,
            last_message: String::new(),
            recent_messages: Vec::new(),
            sweep_angle: 0.0,
            start_time: std::time::Instant::now(),
        };
        paint(&mut closed);
        assert!(matches!(closed, AppState::Failed { .. }));
    }

    #[test]
    fn cli_prints_a_finished_audit_and_a_dropped_channel() {
        let (progress_tx, progress_rx) = mpsc::channel(4);
        let (snapshot_tx, snapshot_rx) = oneshot::channel();
        progress_tx
            .blocking_send(ProgressUpdate {
                percentage: 1.0,
                message: "done".to_string(),
            })
            .unwrap();
        drop(progress_tx);
        snapshot_tx.send(sample(0.6)).unwrap();
        assert!(run_cli(progress_rx, snapshot_rx, false, false));

        let (progress_tx, progress_rx) = mpsc::channel(1);
        drop(progress_tx);
        let (snapshot_tx, snapshot_rx) = oneshot::channel();
        drop(snapshot_tx);
        assert!(!run_cli(progress_rx, snapshot_rx, false, true));
    }

    #[test]
    fn test_all_dashboard_tabs_render_cleanly() {
        let snapshot = sample(0.85);
        for tab in tabs::DashboardTab::ALL {
            let mut state = AppState::Dashboard {
                snapshot: snapshot.clone(),
                export_status: None,
                selected_tab: tab,
                inspector_view: preview::InspectorView::default(),
            };
            paint(&mut state);
        }
    }

    #[test]
    fn test_dashboard_overlays_and_filter_render_cleanly() {
        let snapshot = sample(0.72);
        let mut state = AppState::Dashboard {
            snapshot,
            export_status: Some("ENCRYPTED: test.dat".to_string()),
            selected_tab: tabs::DashboardTab::KernelPqc,
            inspector_view: preview::InspectorView::default(),
        };
        let mut ui_state = DashboardUiState::default();
        ui_state.filter_active = true;
        ui_state.filter_query = "pqc".to_string();
        ui_state.show_help = true;
        ui_state.passphrase_modal_open = true;
        ui_state.passphrase_input = "secret".to_string();
        ui_state.export_target = PendingExportTarget::EncryptedTxt;
        ui_state.last_export_dir = Some(std::path::PathBuf::from("."));
        ui_state.guided_mode = true;
        ui_state.light_theme = true;
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            pump_with_ui(&mut state, &mut ui_state, ctx);
        });
    }

    #[test]
    fn test_ready_state_renders_cleanly() {
        let mut state = AppState::Ready;
        let mut ui_state = DashboardUiState::default();
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            pump_with_ui(&mut state, &mut ui_state, ctx);
        });
        assert!(matches!(state, AppState::Ready));
    }

    #[test]
    fn gui_decrypt_modal_loads_pqc_dat_into_cockpit() {
        let dir = std::env::temp_dir().join(format!("cortex_gui_decrypt_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let snapshot = sample(0.88);
        let sealed_path =
            crate::exporter::export_encrypted(&snapshot, &dir, Some("gui-secret-2026")).unwrap();

        let mut state = AppState::Ready;
        let mut ui_state = DashboardUiState::default();
        open_decrypt_modal(&mut ui_state);
        assert!(ui_state.decrypt_modal_open);
        ui_state.decrypt_vault_path = sealed_path.to_string_lossy().into_owned();
        ui_state.decrypt_passphrase_input = "gui-secret-2026".to_string();

        execute_decrypt_vault(&mut state, &mut ui_state, true);
        assert!(!ui_state.decrypt_modal_open);
        assert!(ui_state.decrypt_passphrase_input.is_empty());
        assert!(matches!(state, AppState::Dashboard { .. }));
        if let AppState::Dashboard {
            snapshot: loaded,
            export_status,
            ..
        } = state
        {
            assert!((loaded.confidence_score - 0.88).abs() < 0.001);
            assert!(
                export_status
                    .unwrap_or_default()
                    .contains("DECRYPTED & LOADED")
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gui_decrypt_modal_esc_and_enter_work_on_ready_state() {
        let dir =
            std::env::temp_dir().join(format!("cortex_gui_decrypt_keys_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let snapshot = sample(0.91);
        let sealed_path =
            crate::exporter::export_encrypted(&snapshot, &dir, Some("key-test-2026")).unwrap();

        let mut state = AppState::Ready;
        let mut ui_state = DashboardUiState::default();
        open_decrypt_modal(&mut ui_state);
        assert!(ui_state.decrypt_modal_open);

        let ctx = egui::Context::default();
        let mut esc_input = egui::RawInput::default();
        esc_input.events.push(egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(esc_input, |ctx| {
            pump_with_ui(&mut state, &mut ui_state, ctx);
        });
        assert!(!ui_state.decrypt_modal_open);

        open_decrypt_modal(&mut ui_state);
        ui_state.decrypt_vault_path = sealed_path.to_string_lossy().into_owned();
        ui_state.decrypt_passphrase_input = "key-test-2026".to_string();
        let mut enter_input = egui::RawInput::default();
        enter_input.events.push(egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(enter_input, |ctx| {
            pump_with_ui(&mut state, &mut ui_state, ctx);
        });
        assert!(!ui_state.decrypt_modal_open);
        assert!(matches!(state, AppState::Dashboard { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gui_vim_keys_switch_tabs_and_scroll_dashboard() {
        let mut state = AppState::Dashboard {
            snapshot: sample(0.75),
            export_status: None,
            selected_tab: tabs::DashboardTab::Overview,
            inspector_view: preview::InspectorView::default(),
        };
        let mut ui_state = DashboardUiState::default();
        let ctx = egui::Context::default();

        // First frame establishes scroll_max_y
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            pump_with_ui(&mut state, &mut ui_state, ctx);
        });

        // Press 'l' -> next tab (EdrRadar)
        let mut l_input = egui::RawInput::default();
        l_input.events.push(egui::Event::Key {
            key: egui::Key::L,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(l_input, |ctx| {
            pump_with_ui(&mut state, &mut ui_state, ctx);
        });
        if let AppState::Dashboard { selected_tab, .. } = state {
            assert_eq!(selected_tab, tabs::DashboardTab::EdrRadar);
        }

        // Press 'h' -> back to Overview
        let mut h_input = egui::RawInput::default();
        h_input.events.push(egui::Event::Key {
            key: egui::Key::H,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(h_input, |ctx| {
            pump_with_ui(&mut state, &mut ui_state, ctx);
        });
        if let AppState::Dashboard { selected_tab, .. } = state {
            assert_eq!(selected_tab, tabs::DashboardTab::Overview);
        }
    }
}
