//! Live 19-sensor scanning dashboard for interactive Ratatui sessions.

use crate::models::{ProgressUpdate, Snapshot};
use crate::ui::tui::terminal::TerminalGuard;
use crossterm::event::{self, Event, KeyCode};
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Gauge, List, ListItem, Paragraph},
};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc::Receiver as MpscReceiver, oneshot::Receiver as OneshotReceiver};

/// Tracks live scan progress across the 19-sensor engine.
pub struct ScanningState {
    pub percentage: f32,
    pub current_message: String,
    pub events: Vec<String>,
    pub started: Instant,
}

impl Default for ScanningState {
    fn default() -> Self {
        Self {
            percentage: 0.0,
            current_message: "INITIALIZING CORE AUDIT ENGINE...".to_string(),
            events: Vec::new(),
            started: Instant::now(),
        }
    }
}

impl ScanningState {
    pub fn push_update(&mut self, update: ProgressUpdate) {
        self.percentage = update.percentage.clamp(0.0, 1.0);
        self.current_message = update.message.clone();
        self.events.push(format!(
            "[{:>3.0}%] {}",
            self.percentage * 100.0,
            update.message
        ));
    }
}

/// Renders the live Aegis-Dark scanning dashboard into a Ratatui frame.
pub fn draw_scanning(frame: &mut Frame, state: &ScanningState) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(7),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(6),
        ])
        .split(area);

    let title = Paragraph::new(vec![
        Line::from(vec![
            Span::styled("   ╭───╮  ", Style::default().fg(Color::Cyan)),
            Span::styled(
                "CORTEX | Autonomous Security Cockpit v1.1.0",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("  ╱  ", Style::default().fg(Color::Cyan)),
            Span::styled(
                "▲",
                Style::default()
                    .fg(Color::LightCyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  ╲ ", Style::default().fg(Color::Cyan)),
            Span::styled(
                " LIVE SCAN (19 CONCURRENT SENSORS)",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(vec![
            Span::styled(" │   ", Style::default().fg(Color::Cyan)),
            Span::styled("│", Style::default().fg(Color::LightCyan)),
            Span::styled("   │", Style::default().fg(Color::Cyan)),
            Span::styled(
                "  Read-Only · Zero-Install · Offline",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(vec![
            Span::styled("  ╲  ", Style::default().fg(Color::Cyan)),
            Span::styled("●", Style::default().fg(Color::Green)),
            Span::styled("  ╱ ", Style::default().fg(Color::Cyan)),
        ]),
        Line::from(Span::styled("   ╰─┬─╯  ", Style::default().fg(Color::Cyan))),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(title, chunks[0]);

    let ratio = f64::from(state.percentage.clamp(0.0, 1.0));
    let gauge = Gauge::default()
        .block(
            Block::default()
                .title(format!(
                    " Telemetry Progress ({:.1}s elapsed) ",
                    state.started.elapsed().as_secs_f32()
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .gauge_style(
            Style::default()
                .fg(Color::Green)
                .bg(Color::Black)
                .add_modifier(Modifier::BOLD),
        )
        .ratio(ratio);
    frame.render_widget(gauge, chunks[1]);

    let active = Paragraph::new(format!(" ▶ {}", state.current_message))
        .style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
        .block(
            Block::default()
                .title(" Active Sensor ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
    frame.render_widget(active, chunks[2]);

    let visible_rows = chunks[3].height.saturating_sub(2) as usize;
    let start = state.events.len().saturating_sub(visible_rows);
    let items: Vec<ListItem> = state.events[start..]
        .iter()
        .map(|ev| {
            let color = if ev.contains("COMPLETE") {
                Color::Green
            } else if ev.contains("DETECTED") || ev.contains("⚠️") {
                Color::Yellow
            } else {
                Color::Gray
            };
            ListItem::new(Line::from(Span::styled(
                ev.as_str(),
                Style::default().fg(color),
            )))
        })
        .collect();
    let list = List::new(items).block(
        Block::default()
            .title(format!(
                " Live Sensor Event Stream ({} events) ",
                state.events.len()
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Blue)),
    );
    frame.render_widget(list, chunks[3]);
}

/// Runs the live scanning UI loop until `snapshot_rx` resolves.
pub fn run_live_scanning_tui(
    guard: &mut TerminalGuard,
    progress_rx: &mut MpscReceiver<ProgressUpdate>,
    mut snapshot_rx: OneshotReceiver<Snapshot>,
) -> Option<Snapshot> {
    let mut state = ScanningState::default();
    loop {
        while let Ok(update) = progress_rx.try_recv() {
            state.push_update(update);
        }
        let _ = guard.terminal_mut().draw(|f| draw_scanning(f, &state));

        if let Ok(snapshot) = snapshot_rx.try_recv() {
            return Some(snapshot);
        }

        if event::poll(Duration::from_millis(50)).unwrap_or(false)
            && let Ok(Event::Key(key)) = event::read()
            && matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
        {
            return None;
        }
    }
}
