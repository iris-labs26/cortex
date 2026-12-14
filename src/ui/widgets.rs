//! # REUSABLE TACTICAL UI WIDGETS
//!
//! Provides modular UI primitives built on top of egui:
//! * `tactical_card`: Sharp-bordered geometric container with accent bars.
//! * `radial_gauge`: Circular arc posture gauge with numerical readouts.
//! * `status_pill`: Compact tag for compliance and security states.
//! * `copy_button`: One-click clipboard copy utility.

use eframe::egui::{self, Color32, Pos2, Response, RichText, Rounding, Sense, Stroke, Ui, Vec2};

// ============================================================================
// TACTICAL CARD CONTAINER
// ============================================================================

/// Renders a theme-aware rounded card with an optional top accent bar.
pub fn tactical_card<R>(
    ui: &mut Ui,
    title: &str,
    subtitle: Option<&str>,
    accent_color: Color32,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> (Response, R) {
    let pal = super::theme::active_palette(ui.ctx());
    let frame = egui::Frame::none()
        .fill(pal.card)
        .stroke(Stroke::new(1.0_f32, pal.border))
        .rounding(Rounding::same(6.0))
        .inner_margin(egui::Margin::same(14.0));

    let mut inner_result = None;
    let response = frame
        .show(ui, |ui| {
            // Top accent indicator bar (2px height)
            let (bar_rect, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 2.5), Sense::hover());
            ui.painter().rect_filled(bar_rect, 2.0, accent_color);
            ui.add_space(6.0);

            // Header section
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(title.to_uppercase())
                        .strong()
                        .size(13.0)
                        .color(accent_color),
                );
                if let Some(sub) = subtitle {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(sub).small().color(pal.text_muted));
                    });
                }
            });

            ui.add_space(4.0);
            ui.separator();
            ui.add_space(6.0);

            inner_result = Some(add_contents(ui));
        })
        .response;

    (response, inner_result.expect("Card content executed"))
}

// ============================================================================
// RADIAL ARC GAUGE
// ============================================================================

/// Renders a circular radial arc gauge from -135° to +135° representing 0.0 to 1.0.
pub fn radial_gauge(
    ui: &mut Ui,
    score: f32,
    label: &str,
    accent_color: Color32,
    size: f32,
) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter();
    let center = rect.center();
    let radius = size * 0.42;

    let clamped = score.clamp(0.0, 1.0);
    let start_angle = -135.0_f32.to_radians();
    let end_angle = 135.0_f32.to_radians();
    let total_arc = end_angle - start_angle;
    let score_angle = start_angle + total_arc * clamped;

    let pal = super::theme::active_palette(ui.ctx());
    // Track arc (background)
    let segments = 32;
    let track_points: Vec<Pos2> = (0..=segments)
        .map(|i| {
            let frac = i as f32 / segments as f32;
            let theta = start_angle + frac * total_arc;
            Pos2::new(
                center.x + radius * theta.cos(),
                center.y + radius * theta.sin(),
            )
        })
        .collect();
    painter.add(egui::Shape::line(
        track_points,
        Stroke::new(4.0_f32, pal.elevated),
    ));

    // Active score arc
    let active_segments = ((segments as f32 * clamped).ceil() as usize).max(1);
    let active_points: Vec<Pos2> = (0..=active_segments)
        .map(|i| {
            let frac = i as f32 / active_segments as f32;
            let theta = start_angle + frac * (score_angle - start_angle);
            Pos2::new(
                center.x + radius * theta.cos(),
                center.y + radius * theta.sin(),
            )
        })
        .collect();
    painter.add(egui::Shape::line(
        active_points,
        Stroke::new(4.5_f32, accent_color),
    ));

    // Score readout text in center
    let pct_text = format!("{:.0}%", clamped * 100.0);
    painter.text(
        Pos2::new(center.x, center.y - size * 0.06),
        egui::Align2::CENTER_CENTER,
        pct_text,
        egui::FontId::proportional(size * 0.22),
        pal.text_primary,
    );

    // Subtitle label below percentage
    painter.text(
        Pos2::new(center.x, center.y + size * 0.16),
        egui::Align2::CENTER_CENTER,
        label.to_uppercase(),
        egui::FontId::monospace(size * 0.10),
        pal.text_muted,
    );

    response
}

// ============================================================================
// STATUS PILL BADGE
// ============================================================================

/// Severity or compliance level for status pills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PillLevel {
    Secure,
    Warning,
    Critical,
    Info,
    Muted,
}

impl PillLevel {
    pub fn color(&self) -> Color32 {
        match self {
            Self::Secure => Color32::from_rgb(0, 255, 127),
            Self::Warning => Color32::from_rgb(255, 184, 0),
            Self::Critical => Color32::from_rgb(255, 59, 48),
            Self::Info => Color32::from_rgb(0, 229, 255),
            Self::Muted => Color32::from_rgb(100, 116, 139),
        }
    }

    pub fn palette_color(&self, pal: &super::theme::ThemePalette) -> Color32 {
        match self {
            Self::Secure => pal.emerald,
            Self::Warning => pal.amber,
            Self::Critical => pal.crimson,
            Self::Info => pal.accent,
            Self::Muted => pal.text_muted,
        }
    }
}

/// Renders a rounded, theme-aware status tag pill with calibrated contrast.
pub fn status_pill(ui: &mut Ui, text: &str, level: PillLevel) -> Response {
    let pal = super::theme::active_palette(ui.ctx());
    let color = level.palette_color(&pal);
    let bg = super::theme::ThemePalette::blend(pal.card, color, 0.14);
    let border = super::theme::ThemePalette::blend(pal.border, color, 0.65);

    let frame = egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(10.0))
        .inner_margin(egui::Margin::symmetric(8.0, 2.0));

    frame
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(text.to_uppercase())
                        .size(10.0)
                        .monospace()
                        .strong()
                        .color(color),
                )
                .wrap_mode(egui::TextWrapMode::Extend),
            )
        })
        .inner
}

// ============================================================================
// ONE-CLICK COPY UTILITY BUTTON
// ============================================================================

/// Renders a clipboard copy button that copies `text` to system clipboard and shows `[COPIED]` briefly.
pub fn copy_button(ui: &mut Ui, text: &str) -> bool {
    let pal = super::theme::active_palette(ui.ctx());
    let state_id = ui.next_auto_id().with("copied_at");
    let copied_at = ui
        .ctx()
        .data(|d| d.get_temp::<std::time::Instant>(state_id));
    let recently_copied = copied_at.is_some_and(|t| t.elapsed().as_secs_f32() < 1.8);

    if recently_copied {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(100));
    }

    let (label, text_color, border_color) = if recently_copied {
        ("[COPIED]", pal.emerald, pal.emerald)
    } else {
        ("[COPY]", pal.text_primary, pal.border)
    };

    let response = ui.add(
        egui::Button::new(RichText::new(label).small().monospace().color(text_color))
            .fill(pal.elevated)
            .stroke(Stroke::new(1.0_f32, border_color)),
    );

    if response.clicked() {
        ui.ctx().copy_text(text.to_string());
        ui.ctx()
            .data_mut(|d| d.insert_temp(state_id, std::time::Instant::now()));
        ui.ctx().request_repaint();
        return true;
    }
    false
}

/// Renders a horizontal segmented distribution bar (Passed / Warnings / Critical / Info).
pub fn segmented_status_bar(ui: &mut Ui, pass: usize, warn: usize, crit: usize, info: usize) {
    let pal = super::theme::active_palette(ui.ctx());
    let total = (pass + warn + crit + info).max(1) as f32;
    let bar_w = ui.available_width().max(120.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, 12.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 4.0, pal.elevated);

    let segments = [
        (pass, pal.emerald),
        (warn, pal.amber),
        (crit, pal.crimson),
        (info, pal.accent),
    ];
    let mut cursor_x = rect.left();
    for (count, color) in segments {
        if count == 0 {
            continue;
        }
        let seg_w = (count as f32 / total) * rect.width();
        let seg_rect = egui::Rect::from_min_max(
            egui::Pos2::new(cursor_x, rect.top()),
            egui::Pos2::new((cursor_x + seg_w).min(rect.right()), rect.bottom()),
        );
        painter.rect_filled(seg_rect, 2.0, color);
        cursor_x += seg_w;
    }
}

/// Renders a labeled horizontal metric progress bar (0.0–1.0) with percentage and hover tooltip.
pub fn horizontal_metric_bar(ui: &mut Ui, label: &str, value: f32, color: Color32, hint: &str) {
    let pal = super::theme::active_palette(ui.ctx());
    let clamped = value.clamp(0.0, 1.0);
    ui.vertical(|ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(label)
                    .strong()
                    .size(11.5)
                    .color(pal.text_primary),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("{:.0}%", clamped * 100.0))
                        .monospace()
                        .strong()
                        .size(11.5)
                        .color(color),
                );
            });
        });
        let (rect, resp) = ui.allocate_exact_size(
            Vec2::new(ui.available_width().max(80.0), 8.0),
            Sense::hover(),
        );
        let painter = ui.painter();
        painter.rect_filled(rect, 4.0, pal.elevated);
        if clamped > 0.0 {
            let fill_rect = egui::Rect::from_min_max(
                rect.min,
                egui::Pos2::new(rect.left() + rect.width() * clamped, rect.bottom()),
            );
            painter.rect_filled(fill_rect, 4.0, color);
        }
        if !hint.is_empty() {
            resp.on_hover_text(hint);
        }
    });
}

/// Collects all rendered text strings from `egui` clipped shapes for UI unit tests.
#[cfg(test)]
pub(crate) fn collect_egui_text(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
    fn walk(shape: &egui::epaint::Shape, out: &mut Vec<String>) {
        match shape {
            egui::epaint::Shape::Text(t) => out.push(t.galley.text().to_string()),
            egui::epaint::Shape::Vec(items) => {
                for s in items {
                    walk(s, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for cs in shapes {
        walk(&cs.shape, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tactical_widgets_render_without_panic() {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let _ = tactical_card(ui, "Test Card", Some("Subtitle"), Color32::GREEN, |ui| {
                    ui.label("Content");
                });
                let _ = radial_gauge(ui, 0.85, "Hardening", Color32::GREEN, 80.0);
                let _ = status_pill(ui, "ENFORCED", PillLevel::Secure);
                let _ = copy_button(ui, "secret_data");
            });
        });
    }

    #[test]
    fn test_pill_level_colors() {
        assert_eq!(PillLevel::Secure.color(), Color32::from_rgb(0, 255, 127));
        assert_eq!(PillLevel::Critical.color(), Color32::from_rgb(255, 59, 48));
    }
}
