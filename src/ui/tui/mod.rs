//! # TERMINAL COCKPIT (AEGIS-DARK RATATUI + LINEAR FALLBACK)
//!
//! Provides a full-screen Ratatui + Crossterm interactive cockpit on real TTYs
//! while preserving plain/ANSI linear output for `--headless` and piped runs.

pub mod cockpit;
pub mod scanning;
pub mod terminal;

use crate::exporter::attestation::{
    MerkleTree, TpmAttestationStatus, create_forensic_custody_seal,
};
use crate::exporter::mitre::{
    calculate_adversary_feasibility, evaluate_mitre_matrix, generate_embedding_hints,
};
use crate::models::Snapshot;
use std::io::{self, IsTerminal, Write};

pub use cockpit::{CockpitState, CockpitTab, draw_cockpit, handle_key, run_interactive_cockpit};
pub use scanning::{ScanningState, draw_scanning, run_live_scanning_tui};
pub use terminal::TerminalGuard;

/// ANSI color when stdout is a terminal. Pipes and log captures stay plain.
pub fn paint(code: &str, text: &str) -> String {
    if io::stdout().is_terminal() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// Formats a status badge with bracketed ANSI styling.
pub fn badge(label: &str, code: &str) -> String {
    format!("[{}]", paint(code, label))
}

/// Returns a color-coded hardening label and ANSI code.
pub fn hardening_badge(score: f32) -> String {
    let pct = format!("{:.1}%", score * 100.0);
    if score >= 0.8 {
        format!("{} {}", paint("1;32", &pct), badge("HEALTHY", "1;32"))
    } else if score >= 0.5 {
        format!("{} {}", paint("1;33", &pct), badge("CAUTION", "1;33"))
    } else {
        format!("{} {}", paint("1;31", &pct), badge("EXPOSED", "1;31"))
    }
}

/// Renders the comprehensive 8-tab Tactical Cockpit report to stdout (used in `--headless` / piped mode).
pub fn render_cockpit(snapshot: &Snapshot) {
    let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let report = crate::exporter::report::format_comprehensive_report(
        snapshot,
        &timestamp,
        io::stdout().is_terminal(),
    );
    println!("\n{report}");
    let _ = io::stdout().flush();
}

fn print_pillar_block(body: &str) {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        println!("  (No findings emitted for this quadrant)");
        return;
    }
    for line in trimmed.lines() {
        let l = line.trim();
        if !l.is_empty() {
            println!("  {l}");
        }
    }
}

/// Renders detailed findings for a specific tactical subsystem (linear fallback).
pub fn render_pillar_detail(snapshot: &Snapshot, pillar_idx: usize) {
    match pillar_idx {
        1 => {
            let matrix = evaluate_mitre_matrix(snapshot);
            let exposed_count = matrix.iter().filter(|t| t.exposed).count();
            println!(
                "\n{}",
                paint("1;36", "=== [1] EXECUTIVE OVERVIEW (FOUR PILLARS) ===")
            );
            println!(
                "  Exposed MITRE   : {}/{}  |  Hardening Conf.: {}  |  EDR Scrutiny: {}",
                exposed_count,
                matrix.len(),
                hardening_badge(snapshot.confidence_score),
                hardening_badge(snapshot.scrutiny_score)
            );
            println!(
                "{}",
                paint(
                    "1;32",
                    "\n--- THE ARMOR (OS Hardening, DISA STIGs, UEFI, HVCI/VBS & PQC) ---"
                )
            );
            print_pillar_block(&snapshot.armor_summary);
            println!(
                "{}",
                paint(
                    "1;34",
                    "\n--- THE WATCHERS (EDR Processes, Hooks, Minifilters & ETW-Ti) ---"
                )
            );
            print_pillar_block(&snapshot.watchers_summary);
            println!(
                "{}",
                paint(
                    "1;31",
                    "\n--- THE SURFACE (Network Ports, UAC, NetRadar & Exposure) ---"
                )
            );
            print_pillar_block(&snapshot.surface_summary);
            println!(
                "{}",
                paint(
                    "1;35",
                    "\n--- SYSTEM VITALS (CPU, RAM, Uptime & Host Health) ---"
                )
            );
            print_pillar_block(&snapshot.vitals_summary);
        }
        2 => {
            println!(
                "\n{}",
                paint("1;36", "=== [2] DEFENSIVE EDR RADAR & COUNTERMEASURES ===")
            );
            println!(
                "  Monitoring Scrutiny: {}",
                hardening_badge(snapshot.scrutiny_score)
            );
            print_pillar_block(&snapshot.watchers_summary);
        }
        3 => {
            println!(
                "\n{}",
                paint("1;36", "=== [3] DoD DISA STIG BENCHMARKS & HARDENING ===")
            );
            println!(
                "  Hardening Confidence: {}",
                hardening_badge(snapshot.confidence_score)
            );
            print_pillar_block(&snapshot.armor_summary);
        }
        4 => {
            println!(
                "\n{}",
                paint(
                    "1;36",
                    "=== [4] MITRE ATT&CK MATRIX & ADVERSARY FEASIBILITY ==="
                )
            );
            let matrix = evaluate_mitre_matrix(snapshot);
            let afi_map = calculate_adversary_feasibility(&matrix);
            for (tactic, score) in &afi_map {
                println!("  {:<24} AFI: {:.2}", tactic, score);
            }
            for tech in &matrix {
                println!(
                    "  • {:<10} {} [{}]",
                    tech.technique_id,
                    tech.name,
                    if tech.exposed { "EXPOSED" } else { "BLOCKED" }
                );
            }
        }
        5 => {
            println!(
                "\n{}",
                paint(
                    "1;36",
                    "=== [5] CRYPTOGRAPHIC CHAIN-OF-CUSTODY & MERKLE SEAL ==="
                )
            );
            let seal = create_forensic_custody_seal(snapshot);
            let tree = MerkleTree::from_snapshot(snapshot);
            println!("  Seal Schema    : {}", seal.schema);
            println!("  Seal Timestamp : {}", seal.timestamp_utc);
            println!("  Merkle Root    : {}", tree.root_hex());
        }
        6 => {
            println!(
                "\n{}",
                paint("1;36", "=== [6] OFFLINE AI INTAKE & RAG TELEMETRY ===")
            );
            let matrix = evaluate_mitre_matrix(snapshot);
            for hint in generate_embedding_hints(snapshot, &matrix) {
                println!("  • {hint}");
            }
        }
        7 => {
            println!(
                "\n{}",
                paint(
                    "1;36",
                    "=== [7] DEEP-KERNEL SENSORY RADAR, HYPERVISOR & PQC READINESS ==="
                )
            );
            print_pillar_block(&snapshot.armor_summary);
        }
        _ => {}
    }
    let _ = io::stdout().flush();
}

/// Renders the ZeroClaw Offline War Room RAG prompt directly to stdout.
pub fn render_war_room_prompt(snapshot: &Snapshot) {
    let matrix = evaluate_mitre_matrix(snapshot);
    let afi_map = calculate_adversary_feasibility(&matrix);
    let avg_afi = if !afi_map.is_empty() {
        afi_map.values().sum::<f32>() / afi_map.len() as f32
    } else {
        0.0
    };
    let seal = create_forensic_custody_seal(snapshot);
    let tree = MerkleTree::from_snapshot(snapshot);
    let hints = generate_embedding_hints(snapshot, &matrix);

    println!("\n⚡ CORTEX OFFLINE TRIAGE // ZEROCLAW RAG REASONING PROMPTBOOK");
    println!("TIMESTAMP        : {}", seal.timestamp_utc);
    println!("MERKLE ROOT      : {}", tree.root_hex());
    let tpm_desc = match &seal.tpm_attestation {
        TpmAttestationStatus::Present(_) => "TPM 2.0 Hardware PCR Quote Active",
        TpmAttestationStatus::NotDetected => "TPM 2.0 Not Detected",
        TpmAttestationStatus::Disabled => "TPM 2.0 Disabled",
        TpmAttestationStatus::Unsupported(r) => r.as_str(),
    };
    println!("ATTESTATION SEAL : Merkle Root Valid | TPM: {tpm_desc}");
    println!(
        "POSTURE RATING   : {:.1}% | AVG AFI: {:.2}",
        snapshot.confidence_score * 100.0,
        avg_afi
    );
    for hint in hints {
        println!("  - {hint}");
    }
}

/// Launches the interactive full-screen Ratatui cockpit when running on a real TTY.
pub fn interactive_cockpit_loop(snapshot: &Snapshot) {
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return;
    }
    if let Ok(mut guard) = TerminalGuard::new() {
        run_interactive_cockpit(&mut guard, snapshot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ProgressUpdate, SensorCategory, SensorResult};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::{Terminal, backend::TestBackend};

    fn sample_snapshot() -> Snapshot {
        let mut r1 = SensorResult::new(
            SensorCategory::Armor,
            "✅ HVCI Radar: VBS active\n⚠️ UEFI Secure Boot Disabled\n⚠️ PQC Radar [PQC-CAPABLE (DISABLED)]: Schannel PQC Hybrid Key Exchange Disabled",
        );
        r1.status_weight = 0.55;
        let mut r2 = SensorResult::new(SensorCategory::Watchers, "✅ Minifilters: 3 active");
        r2.status_weight = 0.9;
        Snapshot::from_results(vec![r1, r2])
    }

    #[test]
    fn test_ratatui_all_7_tabs_and_keybindings() {
        let snap = sample_snapshot();
        let mut state = CockpitState::new(&snap);
        let backend = TestBackend::new(110, 36);
        let mut terminal = Terminal::new(backend).unwrap();

        for tab in CockpitTab::ALL {
            state.tab = tab;
            terminal.draw(|f| draw_cockpit(f, &state)).unwrap();
        }

        // Exercise Help overlay, Filter input, and MITRE row navigation
        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE)
        ));
        assert!(state.show_help);
        terminal.draw(|f| draw_cockpit(f, &state)).unwrap();
        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)
        ));
        assert!(!state.show_help);

        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('6'), KeyModifiers::NONE)
        ));
        assert_eq!(state.tab, CockpitTab::Playbook);
        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)
        ));
        assert_eq!(state.playbook_idx, 1);
        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE)
        ));
        assert!(
            state
                .toast
                .as_ref()
                .is_some_and(|(m, _)| m.contains("Copied Fix #2"))
        );
        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE)
        ));
        assert!(
            state
                .toast
                .as_ref()
                .is_some_and(|(m, _)| m.contains("Copied Verify #2"))
        );
        terminal.draw(|f| draw_cockpit(f, &state)).unwrap();

        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('5'), KeyModifiers::NONE)
        ));
        assert_eq!(state.tab, CockpitTab::Mitre);
        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)
        ));
        assert_eq!(state.mitre_idx, 1);

        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE)
        ));
        assert!(state.filter_mode);
        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE)
        ));
        assert_eq!(state.filter_query, "p");
        terminal.draw(|f| draw_cockpit(f, &state)).unwrap();

        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)
        ));
        assert!(!state.filter_mode);

        // Exercise interactive passphrase modal on 'e' exfiltration
        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE)
        ));
        assert!(state.passphrase_mode);
        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE)
        ));
        assert_eq!(state.passphrase_input, "s");
        terminal.draw(|f| draw_cockpit(f, &state)).unwrap();
        assert!(!handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)
        ));
        assert!(!state.passphrase_mode);
        assert!(state.passphrase_input.is_empty());

        assert!(handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)
        ));
        assert!(!state.rescan_requested);

        assert!(handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE)
        ));
        assert!(state.rescan_requested);
    }

    #[test]
    fn test_ratatui_scanning_screen() {
        let mut state = ScanningState::default();
        state.push_update(ProgressUpdate {
            percentage: 0.42,
            message: "MODULE COMPLETE: HVCI RADAR".to_string(),
        });
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw_scanning(f, &state)).unwrap();
    }

    #[test]
    fn test_render_pillar_details_without_panic() {
        let snapshot = sample_snapshot();
        render_cockpit(&snapshot);
        for idx in 1..=7 {
            render_pillar_detail(&snapshot, idx);
        }
        render_war_room_prompt(&snapshot);
    }

    #[test]
    fn test_badge_helpers() {
        assert!(hardening_badge(0.9).contains("HEALTHY"));
        assert!(hardening_badge(0.6).contains("CAUTION"));
        assert!(hardening_badge(0.2).contains("EXPOSED"));
    }
}
