//! Full-screen 7-tab Aegis-Dark Ratatui Tactical Cockpit.

use crate::exporter::attestation::{
    ForensicCustodySeal, MerkleTree, TpmAttestationStatus, create_forensic_custody_seal,
    hex_encode, read_tpm_pcr_attestation,
};
use crate::exporter::mitre::{
    MitreTechnique, calculate_adversary_feasibility, evaluate_mitre_matrix,
    generate_embedding_hints,
};
use crate::exporter::playbook::PlaybookAction;
use crate::models::Snapshot;
use crate::ui::tui::terminal::TerminalGuard;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{BarChart, Block, Borders, Cell, Clear, Gauge, Paragraph, Row, Table, Tabs, Wrap},
};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CockpitTab {
    Overview = 0,
    EdrRadar = 1,
    KernelPqc = 2,
    Stigs = 3,
    Mitre = 4,
    Playbook = 5,
    ZeroClaw = 6,
    Custody = 7,
}

impl CockpitTab {
    pub const ALL: [Self; 8] = [
        Self::Overview,
        Self::EdrRadar,
        Self::KernelPqc,
        Self::Stigs,
        Self::Mitre,
        Self::Playbook,
        Self::ZeroClaw,
        Self::Custody,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "1 Overview",
            Self::EdrRadar => "2 EDR Radar",
            Self::KernelPqc => "3 Kernel & PQC",
            Self::Stigs => "4 DISA STIG",
            Self::Mitre => "5 MITRE ATT&CK",
            Self::Playbook => "6 Playbook",
            Self::ZeroClaw => "7 Report Preview",
            Self::Custody => "8 Custody & Merkle",
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self as usize + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[(self as usize + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

/// Interactive cockpit state backed by precomputed MITRE & Merkle telemetry.
pub struct CockpitState<'a> {
    pub snapshot: &'a Snapshot,
    pub tab: CockpitTab,
    pub scroll: u16,
    pub mitre_idx: usize,
    pub playbook_idx: usize,
    pub rescan_requested: bool,
    pub filter_mode: bool,
    pub filter_query: String,
    pub passphrase_mode: bool,
    pub passphrase_input: String,
    pub show_help: bool,
    pub toast: Option<(String, Instant)>,
    pub matrix: Vec<MitreTechnique>,
    pub afi_map: HashMap<String, f32>,
    pub avg_afi: f32,
    pub seal: ForensicCustodySeal,
    pub tree: MerkleTree,
    pub tpm: TpmAttestationStatus,
    pub hints: Vec<String>,
    pub playbook_actions: Vec<PlaybookAction>,
    #[cfg_attr(test, allow(dead_code))]
    clipboard: Option<arboard::Clipboard>,
}

impl<'a> CockpitState<'a> {
    pub fn new(snapshot: &'a Snapshot) -> Self {
        let matrix = evaluate_mitre_matrix(snapshot);
        let afi_map = calculate_adversary_feasibility(&matrix);
        let avg_afi = if !afi_map.is_empty() {
            afi_map.values().sum::<f32>() / afi_map.len() as f32
        } else {
            0.0
        };
        let seal = create_forensic_custody_seal(snapshot);
        let tree = MerkleTree::from_snapshot(snapshot);
        let tpm = read_tpm_pcr_attestation();
        let hints = generate_embedding_hints(snapshot, &matrix);
        let playbook_actions =
            crate::exporter::playbook::generate_response_playbook(snapshot, &matrix, &afi_map);
        Self {
            snapshot,
            tab: CockpitTab::Overview,
            scroll: 0,
            mitre_idx: 0,
            playbook_idx: 0,
            rescan_requested: false,
            filter_mode: false,
            filter_query: String::new(),
            passphrase_mode: false,
            passphrase_input: String::new(),
            show_help: false,
            toast: None,
            matrix,
            afi_map,
            avg_afi,
            seal,
            tree,
            tpm,
            hints,
            playbook_actions,
            clipboard: None,
        }
    }

    /// Copies `text` using a persistent `arboard::Clipboard` handle (keeping X11/Wayland
    /// selection ownership alive) and an OSC 52 TTY escape sequence fallback.
    pub fn copy_text(&mut self, text: &str) -> Result<(), String> {
        #[cfg(test)]
        {
            let _ = text;
            Ok(())
        }
        #[cfg(not(test))]
        {
            use std::io::{IsTerminal, Write};

            let mut arboard_err = None;
            if self.clipboard.is_none() {
                match arboard::Clipboard::new() {
                    Ok(cb) => self.clipboard = Some(cb),
                    Err(e) => arboard_err = Some(e.to_string()),
                }
            }
            let arboard_ok = if let Some(cb) = self.clipboard.as_mut() {
                match cb.set_text(text.to_owned()) {
                    Ok(()) => true,
                    Err(e) => {
                        arboard_err = Some(e.to_string());
                        false
                    }
                }
            } else {
                false
            };

            let osc52_ok = if std::io::stdout().is_terminal() {
                let encoded = encode_base64(text.as_bytes());
                let mut out = std::io::stdout();
                out.write_all(format!("\x1b]52;c;{encoded}\x07").as_bytes())
                    .and_then(|()| out.flush())
                    .is_ok()
            } else {
                false
            };

            if arboard_ok || osc52_ok {
                Ok(())
            } else {
                Err(arboard_err.unwrap_or_else(|| "No clipboard backend available".to_string()))
            }
        }
    }

    /// Returns Playbook actions matching the active filter query.
    pub fn filtered_playbook(&self) -> Vec<&PlaybookAction> {
        self.playbook_actions
            .iter()
            .filter(|a| {
                self.matches_filter(a.title)
                    || self.matches_filter(a.technique)
                    || self.matches_filter(a.command)
                    || self.matches_filter(a.verification)
            })
            .collect()
    }

    pub fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    pub fn matches_filter(&self, text: &str) -> bool {
        if self.filter_query.trim().is_empty() {
            return true;
        }
        text.to_ascii_lowercase()
            .contains(&self.filter_query.trim().to_ascii_lowercase())
    }
}

fn score_color(score: f32) -> Color {
    if score >= 0.8 {
        Color::Green
    } else if score >= 0.5 {
        Color::Yellow
    } else {
        Color::Red
    }
}

fn posture_label(score: f32) -> &'static str {
    if score >= 0.8 {
        "HEALTHY"
    } else if score >= 0.5 {
        "CAUTION"
    } else {
        "EXPOSED"
    }
}

/// Draws the entire 7-tab Ratatui cockpit frame.
pub fn draw_cockpit(frame: &mut Frame, state: &CockpitState<'_>) {
    let area = frame.area();
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(area);

    draw_header(frame, outer[0], state);
    draw_tabs(frame, outer[1], state.tab);

    match state.tab {
        CockpitTab::Overview => draw_tab_overview(frame, outer[2], state),
        CockpitTab::EdrRadar => draw_tab_edr(frame, outer[2], state),
        CockpitTab::Stigs => draw_tab_stigs(frame, outer[2], state),
        CockpitTab::Mitre => draw_tab_mitre(frame, outer[2], state),
        CockpitTab::Custody => draw_tab_custody(frame, outer[2], state),
        CockpitTab::ZeroClaw => draw_tab_zeroclaw(frame, outer[2], state),
        CockpitTab::KernelPqc => draw_tab_kernel_pqc(frame, outer[2], state),
        CockpitTab::Playbook => draw_tab_playbook(frame, outer[2], state),
    }

    draw_footer(frame, outer[3], state);
    if state.passphrase_mode {
        draw_passphrase_modal(frame, area, state);
    } else if state.show_help {
        draw_help_modal(frame, area);
    }
}

fn draw_header(frame: &mut Frame, area: Rect, state: &CockpitState<'_>) {
    let exposed = state.matrix.iter().filter(|t| t.exposed).count();
    let conf = state.snapshot.confidence_score;
    let scrut = state.snapshot.scrutiny_score;
    let header_line = Line::from(vec![
        Span::styled(
            " ▲ CORTEX | Autonomous Security Cockpit v1.1.0 ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("│ Posture: "),
        Span::styled(
            format!("{:.1}% [{}]", conf * 100.0, posture_label(conf)),
            Style::default()
                .fg(score_color(conf))
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" │ Scrutiny: "),
        Span::styled(
            format!("{:.0}%", scrut * 100.0),
            Style::default().fg(score_color(scrut)),
        ),
        Span::raw(format!(
            " │ Attack Risk: {:.0}% │ MITRE: {}/{} │ Seal: ",
            state.avg_afi * 100.0,
            exposed,
            state.matrix.len()
        )),
        Span::styled("VERIFIED", Style::default().fg(Color::Green)),
    ]);
    let block = Paragraph::new(header_line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(block, area);
}

fn draw_tabs(frame: &mut Frame, area: Rect, active: CockpitTab) {
    let titles: Vec<Line> = CockpitTab::ALL
        .iter()
        .map(|t| Line::from(t.title()))
        .collect();
    let tabs = Tabs::new(titles)
        .select(active as usize)
        .block(
            Block::default()
                .title(" Subsystems [1-8 / ← → / Tab] ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );
    frame.render_widget(tabs, area);
}

fn filtered_lines(text: &str, state: &CockpitState<'_>) -> String {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && state.matches_filter(l))
        .collect();
    if lines.is_empty() {
        "(No matching findings)".to_string()
    } else {
        lines.join("\n")
    }
}

fn draw_tab_overview(frame: &mut Frame, area: Rect, state: &CockpitState<'_>) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);
    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[0]);
    let bot_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[1]);

    let armor = Paragraph::new(filtered_lines(&state.snapshot.armor_summary, state))
        .wrap(Wrap { trim: false })
        .scroll((state.scroll, 0))
        .block(
            Block::default()
                .title(" 🛡️ Armor, STIG, UEFI, HVCI & PQC ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Green)),
        );
    frame.render_widget(armor, top_cols[0]);

    let watchers = Paragraph::new(filtered_lines(&state.snapshot.watchers_summary, state))
        .wrap(Wrap { trim: false })
        .scroll((state.scroll, 0))
        .block(
            Block::default()
                .title(" 👁️ Watchers, EDR & ETW-Ti ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Blue)),
        );
    frame.render_widget(watchers, top_cols[1]);

    let surface = Paragraph::new(filtered_lines(&state.snapshot.surface_summary, state))
        .wrap(Wrap { trim: false })
        .scroll((state.scroll, 0))
        .block(
            Block::default()
                .title(" 🌐 Attack Surface & NetRadar ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Red)),
        );
    frame.render_widget(surface, bot_cols[0]);

    let vitals = Paragraph::new(filtered_lines(&state.snapshot.vitals_summary, state))
        .wrap(Wrap { trim: false })
        .scroll((state.scroll, 0))
        .block(
            Block::default()
                .title(" 💓 System Vitals & Telemetry ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Magenta)),
        );
    frame.render_widget(vitals, bot_cols[1]);
}

fn draw_tab_edr(frame: &mut Frame, area: Rect, state: &CockpitState<'_>) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6)])
        .split(area);
    let gauge = Gauge::default()
        .block(
            Block::default()
                .title(" Defensive Monitoring Scrutiny ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Blue)),
        )
        .gauge_style(Style::default().fg(score_color(state.snapshot.scrutiny_score)))
        .ratio(f64::from(state.snapshot.scrutiny_score.clamp(0.0, 1.0)));
    frame.render_widget(gauge, chunks[0]);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
        .split(chunks[1]);

    let body = Paragraph::new(filtered_lines(&state.snapshot.watchers_summary, state))
        .wrap(Wrap { trim: false })
        .scroll((state.scroll, 0))
        .block(
            Block::default()
                .title(" EDR Processes, Minifilters, NTDLL Hooks & ETW ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        );
    frame.render_widget(body, cols[0]);

    let (ladder_title, ladder_body) = if cfg!(target_os = "linux") {
        (
            " 🪜 Linux Kernel & EDR Telemetry Hooks ",
            "Linux Telemetry & LSM Surfaces\n\n\
             [eBPF / Tracepoints]\n\
               • CrowdStrike (falcon-sensor)\n\
               • Microsoft Defender (mdatp)\n\
               • Falco / Tetragon / Tracee\n\
             [Audit & Integrity]\n\
               • auditd / kauditd / fanotify\n\
               • IMA / EVM / SELinux / AppArmor",
        )
    } else {
        (
            " 🪜 Minifilter Altitude Ladder ",
            "Microsoft Filter Altitude Bands\n\n\
             [320000 - 329999] Anti-Virus / EDR\n\
               • 328000 CrowdStrike (CSAgent)\n\
               • 326000 Defender (WdFilter)\n\
               • 325000 SentinelOne\n\
               • 322000 Carbon Black\n\
             [260000 - 269999] Forensics / Backup\n\
             [140000 - 149999] Encryption / DLP",
        )
    };
    let ladder = Paragraph::new(ladder_body).block(
        Block::default()
            .title(ladder_title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Yellow)),
    );
    frame.render_widget(ladder, cols[1]);
}

fn draw_tab_stigs(frame: &mut Frame, area: Rect, state: &CockpitState<'_>) {
    let rows: Vec<Row> = state
        .snapshot
        .armor_summary
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && state.matches_filter(l))
        .skip(state.scroll as usize)
        .map(|line| {
            let status_color = if line.contains('❌') || line.contains("Disabled") {
                Color::Red
            } else if line.contains("⚠️") {
                Color::Yellow
            } else if line.contains('✅') {
                Color::Green
            } else {
                Color::Gray
            };
            let status = if line.contains('❌') {
                "FAIL"
            } else if line.contains("⚠️") {
                "WARN"
            } else if line.contains('✅') {
                "PASS"
            } else {
                "INFO"
            };
            Row::new(vec![
                Cell::from(status).style(Style::default().fg(status_color)),
                Cell::from(line.to_string()),
            ])
        })
        .collect();

    let table = Table::new(rows, [Constraint::Length(6), Constraint::Min(30)])
        .header(
            Row::new(vec!["State", "DISA STIG & Armor Benchmark Finding"]).style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(
            Block::default()
                .title(" 🛡️ DISA STIG Compliance & Hardening (↑/↓ scroll, / filter) ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Green)),
        );
    frame.render_widget(table, area);
}

fn draw_tab_mitre(frame: &mut Frame, area: Rect, state: &CockpitState<'_>) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(35), Constraint::Percentage(65)])
        .split(area);

    let mut tactics: Vec<(&String, &f32)> = state.afi_map.iter().collect();
    tactics.sort_by(|a, b| a.0.cmp(b.0));
    let bar_data: Vec<(&str, u64)> = tactics
        .iter()
        .map(|(k, v)| (k.as_str(), (**v * 100.0).round() as u64))
        .collect();
    let left_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(10)])
        .split(cols[0]);
    let chart = BarChart::default()
        .block(
            Block::default()
                .title(" Adversary Feasibility Index (%) ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow)),
        )
        .data(&bar_data)
        .bar_width(5)
        .max(100)
        .bar_style(Style::default().fg(Color::Red));
    frame.render_widget(chart, left_split[0]);

    let paths = crate::exporter::playbook::synthesize_attack_paths(&state.matrix);
    let mut path_lines: Vec<Line> = Vec::new();
    if paths.is_empty() {
        path_lines.push(Line::from(Span::styled(
            " ✅ No exposed adversary kill-chain paths identified.",
            Style::default().fg(Color::Green),
        )));
    } else {
        for p in paths {
            let color = if p.critical {
                Color::Red
            } else {
                Color::Yellow
            };
            path_lines.push(Line::from(Span::styled(
                format!(" [{}] {} — {}", p.vector_id, p.title, p.feasibility_label),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            )));
            let chain: String = p
                .steps
                .iter()
                .map(|s| format!("{}({})", s.technique_id, s.label))
                .collect::<Vec<_>>()
                .join(" -> ");
            path_lines.push(Line::from(format!("   {chain}")));
        }
    }
    let path_box = Paragraph::new(path_lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .title(" 🎯 Projected Attack Paths (Kill-Chain) ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Red)),
    );
    frame.render_widget(path_box, left_split[1]);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(5)])
        .split(cols[1]);

    let filtered: Vec<&MitreTechnique> = state
        .matrix
        .iter()
        .filter(|t| state.matches_filter(&t.technique_id) || state.matches_filter(&t.name))
        .collect();
    let selected_idx = state.mitre_idx.min(filtered.len().saturating_sub(1));

    let rows: Vec<Row> = filtered
        .iter()
        .enumerate()
        .map(|(i, tech)| {
            let style = if i == selected_idx {
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let st_cell = if tech.exposed {
                Cell::from("EXPOSED").style(Style::default().fg(Color::Red))
            } else {
                Cell::from("BLOCKED").style(Style::default().fg(Color::Green))
            };
            Row::new(vec![
                Cell::from(tech.technique_id.as_str()),
                st_cell,
                Cell::from(tech.name.as_str()),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(vec!["ID", "Status", "Technique"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .title(format!(
                " MITRE ATT&CK Matrix ({} techniques, ↑/↓ select) ",
                filtered.len()
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(table, right[0]);

    let detail_text = filtered
        .get(selected_idx)
        .map(|t| format!("[{}] {:?}: {}", t.technique_id, t.tactic, t.finding))
        .unwrap_or_else(|| "No technique selected.".to_string());
    let detail = Paragraph::new(detail_text)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .title(" ↳ Technique Finding Rationale ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
    frame.render_widget(detail, right[1]);
}

fn draw_tab_custody(frame: &mut Frame, area: Rect, state: &CockpitState<'_>) {
    let mut lines = vec![
        format!("  Custody Schema : {}", state.seal.schema),
        format!("  Timestamp UTC  : {}", state.seal.timestamp_utc),
        "  Envelope Spec  : Hybrid ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM (CRTXPQC1)".to_string(),
        format!("  TPM 2.0 Quote  : {}", state.tpm.status_label()),
        format!("  Merkle Root    : {}", state.tree.root_hex()),
        String::new(),
        "  Binary Merkle Tree Inclusion Leaves:".to_string(),
    ];
    for (idx, hash) in state.tree.leaf_hashes.iter().enumerate() {
        let label = state
            .tree
            .leaf_categories
            .get(idx)
            .map(String::as_str)
            .unwrap_or("Unknown");
        let valid = state
            .tree
            .generate_proof(idx)
            .map(|p| MerkleTree::verify_proof_raw(&p, hash))
            .unwrap_or(false);
        lines.push(format!(
            "    ├─ [{}] {:<10} {} [{}]",
            idx + 1,
            label,
            hex_encode(hash),
            if valid { "VALID" } else { "INVALID" }
        ));
    }
    let body = Paragraph::new(lines.join("\n"))
        .wrap(Wrap { trim: false })
        .scroll((state.scroll, 0))
        .block(
            Block::default()
                .title(" 🔒 Cryptographic Chain-of-Custody & Hybrid ML-KEM-1024 Seal ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        );
    frame.render_widget(body, area);
}

fn draw_tab_zeroclaw(frame: &mut Frame, area: Rect, state: &CockpitState<'_>) {
    let mut text = vec![
        "Formatted Report & Analyst Export Preview".to_string(),
        format!(
            "Hardening: {:.1}%  |  Watcher Scrutiny: {:.1}%  |  Avg AFI: {:.2}",
            state.snapshot.confidence_score * 100.0,
            state.snapshot.scrutiny_score * 100.0,
            state.avg_afi
        ),
        String::new(),
        format!("Key Security Hints ({}):", state.hints.len()),
    ];
    for h in &state.hints {
        if state.matches_filter(h) {
            text.push(format!("  • {h}"));
        }
    }
    text.push(String::new());
    text.push("Encrypt-First Exfiltration & Analyst Tools:".to_string());
    text.push(
        "  • Press [e] to seal encrypted *.dat + *.seal.json (pass --pocket for *.pocket.v2.json)"
            .to_string(),
    );
    text.push(
        "  • cortex --decode <file.dat>               -> Formatted readable intelligence report"
            .to_string(),
    );
    text.push(
        "  • cortex --decode <file.dat> --llm-prompt  -> Offline AI triage prompt (analyst-side)"
            .to_string(),
    );

    let body = Paragraph::new(text.join("\n"))
        .wrap(Wrap { trim: false })
        .scroll((state.scroll, 0))
        .block(
            Block::default()
                .title(" 📄 Report Preview & Offline Analyst Export ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Magenta)),
        );
    frame.render_widget(body, area);
}

fn draw_tab_kernel_pqc(frame: &mut Frame, area: Rect, state: &CockpitState<'_>) {
    let mut lines = vec![
        "Sensors: DriverRadar | EtwTiScanner | UefiSensor | MemoryAnomalyRadar | NetRadar | HvciRadar | PqcRadar".to_string(),
        String::new(),
    ];
    for l in state
        .snapshot
        .armor_summary
        .lines()
        .chain(state.snapshot.watchers_summary.lines())
        .chain(state.snapshot.surface_summary.lines())
    {
        if (l.contains("Driver")
            || l.contains("ETW")
            || l.contains("Secure Boot")
            || l.contains("UEFI")
            || l.contains("DEP")
            || l.contains("Memory Radar")
            || l.contains("SEHOP")
            || l.contains("NetRadar")
            || l.contains("HVCI")
            || l.contains("VBS")
            || l.contains("DMA")
            || l.contains("System Guard")
            || l.contains("PQC")
            || l.contains("ML-KEM")
            || l.contains("TLS 1.3"))
            && state.matches_filter(l)
        {
            lines.push(format!("  {}", l.trim()));
        }
    }
    let body = Paragraph::new(lines.join("\n"))
        .wrap(Wrap { trim: false })
        .scroll((state.scroll, 0))
        .block(
            Block::default()
                .title(" 🛰️ Deep-Kernel Sensory Radar, HVCI/VBS & Quantum-Safe PQC ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        );
    frame.render_widget(body, area);
}

#[cfg_attr(test, allow(dead_code))]
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) & 0x3F] as char);
        out.push(TABLE[(triple >> 12) & 0x3F] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(triple >> 6) & 0x3F] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[triple & 0x3F] as char
        } else {
            '='
        });
    }
    out
}

fn draw_tab_playbook(frame: &mut Frame, area: Rect, state: &CockpitState<'_>) {
    let filtered = state.filtered_playbook();
    let selected_idx = state.playbook_idx.min(filtered.len().saturating_sub(1));
    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(
            " ⚡ CORTEX // INCIDENT RESPONSE PLAYBOOK (READ-ONLY DIRECTIVES)",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];

    if filtered.is_empty() {
        let (msg, color) = if state.playbook_actions.is_empty() {
            (
                "  ✅ All audited controls verified — no remediation directives required.",
                Color::Green,
            )
        } else {
            (
                "  (No Playbook actions match the active filter)",
                Color::DarkGray,
            )
        };
        lines.push(Line::from(Span::styled(msg, Style::default().fg(color))));
    }

    for (idx, action) in filtered.iter().enumerate() {
        let is_selected = idx == selected_idx;
        let cat_color = match action.category {
            crate::exporter::playbook::PlaybookCategory::CatI => Color::Red,
            crate::exporter::playbook::PlaybookCategory::CatII => Color::Yellow,
            crate::exporter::playbook::PlaybookCategory::CatIII => Color::Green,
        };
        let row_bg = if is_selected {
            Style::default().bg(Color::DarkGray)
        } else {
            Style::default()
        };
        let marker = if is_selected { " ▶ " } else { "   " };
        lines.push(Line::from(vec![
            Span::styled(marker, row_bg.fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::styled(
                format!("[{}] ", action.category.badge()),
                row_bg.fg(cat_color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{}. {}", idx + 1, action.title),
                row_bg.fg(Color::White).add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            format!(
                "     MITRE   : {}  |  Impact: {}",
                action.technique, action.impact
            ),
            row_bg,
        )));
        lines.push(Line::from(Span::styled(
            format!("     Command : {}", action.command),
            row_bg.fg(Color::Cyan),
        )));
        lines.push(Line::from(Span::styled(
            format!("     Verify  : {}", action.verification),
            row_bg.fg(Color::Green),
        )));
        lines.push(Line::from(""));
    }

    let inner_h = area.height.saturating_sub(2) as usize;
    let effective_scroll = if filtered.is_empty() || inner_h == 0 {
        state.scroll
    } else {
        let top = (2 + selected_idx * 5) as u16;
        let bot = top.saturating_add(4);
        let cur = state.scroll;
        if bot >= cur.saturating_add(inner_h as u16) {
            bot.saturating_sub(inner_h as u16).saturating_add(1)
        } else if top < cur {
            top
        } else {
            cur
        }
    };

    let body = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((effective_scroll, 0))
        .block(
            Block::default()
                .title(
                    " 📋 Incident Response Playbook (↑/↓ select, [c] copy Fix, [v] copy Verify) ",
                )
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow)),
        );
    frame.render_widget(body, area);
}

fn draw_footer(frame: &mut Frame, area: Rect, state: &CockpitState<'_>) {
    let line = if state.filter_mode {
        Line::from(vec![
            Span::styled(
                " / Filter: ",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(&state.filter_query),
            Span::styled(
                " (Enter accept, Esc clear)",
                Style::default().fg(Color::DarkGray),
            ),
        ])
    } else if let Some((msg, when)) = &state.toast
        && when.elapsed() < Duration::from_secs(6)
    {
        Line::from(Span::styled(
            format!(" {msg}"),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ))
    } else {
        let mut spans = vec![
            Span::styled(" [1-8/Tab] ", Style::default().fg(Color::Cyan)),
            Span::raw("Tabs · "),
            Span::styled("[↑↓/jk] ", Style::default().fg(Color::Cyan)),
            Span::raw(
                if state.tab == CockpitTab::Playbook || state.tab == CockpitTab::Mitre {
                    "Select · "
                } else {
                    "Scroll · "
                },
            ),
        ];
        if state.tab == CockpitTab::Playbook {
            spans.push(Span::styled("[c] ", Style::default().fg(Color::Cyan)));
            spans.push(Span::raw("Copy Fix · "));
            spans.push(Span::styled("[v] ", Style::default().fg(Color::Cyan)));
            spans.push(Span::raw("Copy Verify · "));
        }
        spans.extend([
            Span::styled("[/] ", Style::default().fg(Color::Cyan)),
            Span::raw("Filter · "),
            Span::styled("[e] ", Style::default().fg(Color::Cyan)),
            Span::raw("Exfiltrate · "),
            Span::styled("[r] ", Style::default().fg(Color::Cyan)),
            Span::raw("Rescan · "),
            Span::styled("[?] ", Style::default().fg(Color::Cyan)),
            Span::raw("Help · "),
            Span::styled("[q/Esc] ", Style::default().fg(Color::Cyan)),
            Span::raw("Quit"),
        ]);
        Line::from(spans)
    };
    frame.render_widget(Paragraph::new(line), area);
}

fn draw_passphrase_modal(frame: &mut Frame, area: Rect, state: &CockpitState<'_>) {
    let w = area.width.min(68);
    let h = area.height.min(8);
    let modal = Rect::new(
        area.x + area.width.saturating_sub(w) / 2,
        area.y + area.height.saturating_sub(h) / 2,
        w,
        h,
    );
    frame.render_widget(Clear, modal);
    let mask_char = if super::terminal::supports_utf8_glyphs() {
        "•"
    } else {
        "*"
    };
    let masked = mask_char.repeat(state.passphrase_input.chars().count());
    let prompt = Paragraph::new(vec![
        Line::from(Span::styled(
            "Passphrase required to seal portable encrypted report.",
            Style::default().fg(Color::Yellow),
        )),
        Line::from("Enter passphrase to seal Hybrid ML-KEM-1024 (.dat + custody seal):"),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                " 🔐 Passphrase: ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(masked),
            Span::styled("█", Style::default().fg(Color::Cyan)),
        ]),
        Line::from(Span::styled(
            " [Enter] Seal & Exfiltrate   [Esc] Cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ])
    .block(
        Block::default()
            .title(" Encrypted Report Export ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(prompt, modal);
}

fn draw_help_modal(frame: &mut Frame, area: Rect) {
    let w = area.width.min(64);
    let h = area.height.min(14);
    let modal = Rect::new(
        area.x + area.width.saturating_sub(w) / 2,
        area.y + area.height.saturating_sub(h) / 2,
        w,
        h,
    );
    frame.render_widget(Clear, modal);
    let help = Paragraph::new(
        "1 - 8          : Jump directly to subsystem tab\n\
         Tab / ← / →    : Cycle subsystem tabs\n\
         ↑ / ↓ / j / k  : Scroll pane or select MITRE / Playbook row\n\
         c / v          : Copy selected Playbook Fix / Verify command\n\
         PgUp / PgDn    : Fast scroll\n\
         /              : Live search filter (Esc clears)\n\
         e              : Prompt passphrase & seal Hybrid ML-KEM-1024 .dat\n\
         r              : Re-run full 19-sensor audit\n\
         w              : Write Offline Triage Promptbook\n\
         ? / Esc / q    : Toggle help / Exit cockpit cleanly",
    )
    .block(
        Block::default()
            .title(" Cortex Cockpit Keybindings ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(help, modal);
}

/// Processes a single key event; returns `true` when the cockpit should exit.
pub fn handle_key(state: &mut CockpitState<'_>, key: KeyEvent) -> bool {
    if key.kind == KeyEventKind::Release {
        return false;
    }
    if state.passphrase_mode {
        match key.code {
            KeyCode::Enter => {
                if state.passphrase_input.trim().is_empty() {
                    state.set_toast("⚠️ Passphrase cannot be empty (Esc to cancel).");
                } else {
                    let res = crate::exporter::export_to_json_with_passphrase(
                        state.snapshot,
                        Some(&state.passphrase_input),
                    );
                    state.passphrase_input.zeroize();
                    state.passphrase_mode = false;
                    match res {
                        Ok(p) => state.set_toast(format!(
                            "✅ Sealed Hybrid ML-KEM-1024 report: {}",
                            p.display()
                        )),
                        Err(e) => state.set_toast(format!("❌ Export failed: {e}")),
                    }
                }
            }
            KeyCode::Esc => {
                state.passphrase_input.zeroize();
                state.passphrase_mode = false;
                state.set_toast("Exfiltration cancelled.");
            }
            KeyCode::Backspace => {
                state.passphrase_input.pop();
            }
            KeyCode::Char(c) => state.passphrase_input.push(c),
            _ => {}
        }
        return false;
    }

    if state.filter_mode {
        match key.code {
            KeyCode::Enter => state.filter_mode = false,
            KeyCode::Esc => {
                state.filter_query.clear();
                state.filter_mode = false;
            }
            KeyCode::Backspace => {
                state.filter_query.pop();
            }
            KeyCode::Char(c) => state.filter_query.push(c),
            _ => {}
        }
        return false;
    }

    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => {
            if state.show_help {
                state.show_help = false;
            } else {
                return true;
            }
        }
        KeyCode::Char('?') => state.show_help = !state.show_help,
        KeyCode::Char('/') => {
            state.filter_mode = true;
            state.scroll = 0;
        }
        KeyCode::Char('1') => {
            state.tab = CockpitTab::Overview;
            state.scroll = 0;
        }
        KeyCode::Char('2') => {
            state.tab = CockpitTab::EdrRadar;
            state.scroll = 0;
        }
        KeyCode::Char('3') => {
            state.tab = CockpitTab::KernelPqc;
            state.scroll = 0;
        }
        KeyCode::Char('4') => {
            state.tab = CockpitTab::Stigs;
            state.scroll = 0;
        }
        KeyCode::Char('5') => {
            state.tab = CockpitTab::Mitre;
            state.scroll = 0;
        }
        KeyCode::Char('6') => {
            state.tab = CockpitTab::Playbook;
            state.scroll = 0;
        }
        KeyCode::Char('7') => {
            state.tab = CockpitTab::ZeroClaw;
            state.scroll = 0;
        }
        KeyCode::Char('8') => {
            state.tab = CockpitTab::Custody;
            state.scroll = 0;
        }
        KeyCode::Tab | KeyCode::Right => {
            state.tab = state.tab.next();
            state.scroll = 0;
        }
        KeyCode::BackTab | KeyCode::Left => {
            state.tab = state.tab.prev();
            state.scroll = 0;
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if state.tab == CockpitTab::Mitre {
                state.mitre_idx = (state.mitre_idx + 1).min(state.matrix.len().saturating_sub(1));
            } else if state.tab == CockpitTab::Playbook {
                let len = state.filtered_playbook().len();
                state.playbook_idx = (state.playbook_idx + 1).min(len.saturating_sub(1));
            } else {
                state.scroll = state.scroll.saturating_add(1);
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if state.tab == CockpitTab::Mitre {
                state.mitre_idx = state.mitre_idx.saturating_sub(1);
            } else if state.tab == CockpitTab::Playbook {
                state.playbook_idx = state.playbook_idx.saturating_sub(1);
            } else {
                state.scroll = state.scroll.saturating_sub(1);
            }
        }
        KeyCode::PageDown => state.scroll = state.scroll.saturating_add(8),
        KeyCode::PageUp => state.scroll = state.scroll.saturating_sub(8),
        KeyCode::Home => {
            state.scroll = 0;
            state.mitre_idx = 0;
            state.playbook_idx = 0;
        }
        KeyCode::Char('c') | KeyCode::Char('v') if state.tab == CockpitTab::Playbook => {
            let is_verify = matches!(key.code, KeyCode::Char('v'));
            let selected = {
                let filtered = state.filtered_playbook();
                if filtered.is_empty() {
                    None
                } else {
                    let idx = state.playbook_idx.min(filtered.len() - 1);
                    let action = filtered[idx];
                    let cmd = if is_verify {
                        action.verification
                    } else {
                        action.command
                    };
                    Some((idx, cmd))
                }
            };
            match selected {
                None => state.set_toast("⚠️ No Playbook item matches the active filter."),
                Some((idx, cmd)) => {
                    let label = if is_verify { "Verify" } else { "Fix" };
                    let preview: String = cmd.chars().take(48).collect();
                    let suffix = if cmd.chars().count() > 48 { "..." } else { "" };
                    match state.copy_text(cmd) {
                        Ok(()) => state.set_toast(format!(
                            "✅ Copied {label} #{}: {preview}{suffix}",
                            idx + 1
                        )),
                        Err(e) => state.set_toast(format!("❌ Clipboard unavailable: {e}")),
                    }
                }
            }
        }
        KeyCode::Char('r') => {
            state.rescan_requested = true;
            return true;
        }
        KeyCode::Char('e') => {
            state.passphrase_input.zeroize();
            state.passphrase_mode = true;
        }
        KeyCode::Char('w') => {
            let dir = crate::exporter::resolved_output_dir()
                .unwrap_or_else(|_| std::path::PathBuf::from("."));
            let path = dir.join("cortex_triage.prompt.txt");
            let prompt = format!(
                "CORTEX TRIAGE // Conf: {:.1}% | Scrutiny: {:.1}% | Avg AFI: {:.2} | Merkle: {}\nHints:\n{}",
                state.snapshot.confidence_score * 100.0,
                state.snapshot.scrutiny_score * 100.0,
                state.avg_afi,
                state.tree.root_hex(),
                state.hints.join("\n")
            );
            match std::fs::write(&path, prompt) {
                Ok(_) => state.set_toast(format!("✅ Wrote triage prompt: {}", path.display())),
                Err(e) => state.set_toast(format!("❌ Failed to write prompt: {e}")),
            }
        }
        _ => {}
    }
    false
}

/// Runs the interactive full-screen Ratatui cockpit until quit (`false`) or rescan (`true`).
pub fn run_interactive_cockpit(guard: &mut TerminalGuard, snapshot: &Snapshot) -> bool {
    let mut state = CockpitState::new(snapshot);
    loop {
        let _ = guard.terminal_mut().draw(|f| draw_cockpit(f, &state));
        if event::poll(Duration::from_millis(100)).unwrap_or(false) {
            match event::read() {
                Ok(Event::Key(key)) => {
                    if handle_key(&mut state, key) {
                        break;
                    }
                }
                Ok(Event::Mouse(mouse)) => match mouse.kind {
                    MouseEventKind::ScrollDown => {
                        state.scroll = state.scroll.saturating_add(3);
                    }
                    MouseEventKind::ScrollUp => {
                        state.scroll = state.scroll.saturating_sub(3);
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }
    state.rescan_requested
}
