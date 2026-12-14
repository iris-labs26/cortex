//! # PROCEDURAL TACTICAL ICONOGRAPHY
//!
//! Renders vector iconography mathematically using `egui::Painter`.
//! Conforms strictly to the portable, zero-install design: zero external PNG/SVG assets,
//! zero disk I/O, and zero asset leakage during operations.

use eframe::egui::{self, Color32, Pos2, Rect, Stroke, Vec2};
use std::f32::consts::PI;

/// Paints the full Cortex emblem (dark badge, radar rings, ballistic shield, chevron, and emerald node)
/// matching `docs/assets/cortex-logo.svg`.
pub fn paint_cortex_logo(painter: &egui::Painter, rect: Rect, cyan: Color32, emerald: Color32) {
    let center = rect.center();
    let w = rect.width();
    let h = rect.height();
    let rounding = (w.min(h) * 0.20).max(2.0);

    // Dark badge background + subtle border
    painter.rect_filled(rect, rounding, Color32::from_rgb(0x0B, 0x11, 0x1A));
    painter.rect_stroke(
        rect,
        rounding,
        Stroke::new(1.0_f32, Color32::from_rgb(0x1E, 0x29, 0x3B)),
    );

    // Subtle concentric radar rings
    let radius = w.min(h) * 0.36;
    painter.circle_stroke(
        center,
        radius,
        Stroke::new(0.8_f32, cyan.gamma_multiply(0.22)),
    );
    painter.circle_stroke(
        center,
        radius * 0.65,
        Stroke::new(0.7_f32, cyan.gamma_multiply(0.16)),
    );

    // Ballistic shield silhouette
    let p_top = Pos2::new(center.x, rect.top() + h * 0.17);
    let p_tr = Pos2::new(rect.right() - w * 0.23, rect.top() + h * 0.27);
    let p_br = Pos2::new(rect.right() - w * 0.29, rect.top() + h * 0.61);
    let p_bot = Pos2::new(center.x, rect.bottom() - h * 0.19);
    let p_bl = Pos2::new(rect.left() + w * 0.29, rect.top() + h * 0.61);
    let p_tl = Pos2::new(rect.left() + w * 0.23, rect.top() + h * 0.27);
    let shield_pts = vec![p_top, p_tr, p_br, p_bot, p_bl, p_tl];

    painter.add(egui::Shape::convex_polygon(
        shield_pts,
        Color32::from_rgba_unmultiplied(0x0F, 0x17, 0x2A, 225),
        Stroke::new((w.min(h) * 0.045).max(1.2), cyan),
    ));

    // Central stem + upward chevron
    let stem_top = Pos2::new(center.x, rect.top() + h * 0.35);
    let stem_bot = Pos2::new(center.x, rect.top() + h * 0.59);
    let chev_l = Pos2::new(center.x - w * 0.095, rect.top() + h * 0.45);
    let chev_r = Pos2::new(center.x + w * 0.095, rect.top() + h * 0.45);
    let stroke_w = (w.min(h) * 0.05).max(1.2);
    painter.line_segment([stem_top, stem_bot], Stroke::new(stroke_w, cyan));
    painter.line_segment([chev_l, stem_top], Stroke::new(stroke_w, cyan));
    painter.line_segment([stem_top, chev_r], Stroke::new(stroke_w, cyan));

    // Emerald telemetry node
    let dot_r = (w.min(h) * 0.045).max(1.2);
    painter.circle_filled(Pos2::new(center.x, rect.top() + h * 0.64), dot_r, emerald);
}

/// Paints a tactical pentagonal defense shield glyph within `rect`.
pub fn paint_shield(painter: &egui::Painter, rect: Rect, color: Color32, filled: bool) {
    let center = rect.center();
    let w = rect.width();
    let h = rect.height();

    // Define vertices for a crisp ballistic shield
    let p_top = Pos2::new(center.x, rect.top() + h * 0.1);
    let p_tr = Pos2::new(rect.right() - w * 0.1, rect.top() + h * 0.25);
    let p_br = Pos2::new(rect.right() - w * 0.2, rect.top() + h * 0.65);
    let p_bottom = Pos2::new(center.x, rect.bottom() - h * 0.05);
    let p_bl = Pos2::new(rect.left() + w * 0.2, rect.top() + h * 0.65);
    let p_tl = Pos2::new(rect.left() + w * 0.1, rect.top() + h * 0.25);

    let points = vec![p_top, p_tr, p_br, p_bottom, p_bl, p_tl];

    if filled {
        let fill_color = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 40);
        painter.add(egui::Shape::convex_polygon(
            points.clone(),
            fill_color,
            Stroke::new(1.5_f32, color),
        ));
    } else {
        painter.add(egui::Shape::closed_line(
            points,
            Stroke::new(1.5_f32, color),
        ));
    }

    // Inner tactical chevron accent
    let chev_top = Pos2::new(center.x, center.y - h * 0.1);
    let chev_bot = Pos2::new(center.x, center.y + h * 0.15);
    painter.line_segment([chev_top, chev_bot], Stroke::new(1.2_f32, color));
}

/// Paints a circular radar reticle with concentric range rings and crosshairs.
pub fn paint_radar(painter: &egui::Painter, rect: Rect, sweep_angle: f32, color: Color32) {
    let center = rect.center();
    let radius = (rect.width().min(rect.height()) / 2.0) * 0.85;

    // Outer & inner tactical range rings
    painter.circle_stroke(center, radius, Stroke::new(1.2_f32, color));
    painter.circle_stroke(
        center,
        radius * 0.6,
        Stroke::new(0.8_f32, color.gamma_multiply(0.6)),
    );
    painter.circle_stroke(
        center,
        radius * 0.25,
        Stroke::new(0.6_f32, color.gamma_multiply(0.4)),
    );

    // Crosshairs
    painter.line_segment(
        [
            Pos2::new(center.x - radius, center.y),
            Pos2::new(center.x + radius, center.y),
        ],
        Stroke::new(0.8_f32, color.gamma_multiply(0.5)),
    );
    painter.line_segment(
        [
            Pos2::new(center.x, center.y - radius),
            Pos2::new(center.x, center.y + radius),
        ],
        Stroke::new(0.8_f32, color.gamma_multiply(0.5)),
    );

    // Active sweep beam
    let sweep_end = Pos2::new(
        center.x + radius * sweep_angle.cos(),
        center.y + radius * sweep_angle.sin(),
    );
    painter.line_segment([center, sweep_end], Stroke::new(1.8_f32, color));
}

/// Paints a cryptographic padlock glyph.
pub fn paint_lock(painter: &egui::Painter, rect: Rect, locked: bool, color: Color32) {
    let w = rect.width();
    let h = rect.height();

    // Body of the lock
    let body_rect = Rect::from_min_max(
        Pos2::new(rect.left() + w * 0.15, rect.top() + h * 0.45),
        Pos2::new(rect.right() - w * 0.15, rect.bottom() - h * 0.05),
    );
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 35);
    painter.rect(body_rect, 0.0, fill, Stroke::new(1.5_f32, color));

    // Shackle
    let shackle_center = Pos2::new(rect.center().x, rect.top() + h * 0.45);
    let shackle_radius = w * 0.25;

    // Draw curved shackle using polyline
    let segments = 12;
    let (start_angle, end_angle) = if locked {
        (PI, 2.0 * PI)
    } else {
        (PI * 1.15, 2.0 * PI * 0.95)
    };

    let shackle_points: Vec<Pos2> = (0..=segments)
        .map(|i| {
            let frac = i as f32 / segments as f32;
            let theta = start_angle + frac * (end_angle - start_angle);
            Pos2::new(
                shackle_center.x + shackle_radius * theta.cos(),
                shackle_center.y - (shackle_radius * theta.sin()).abs(),
            )
        })
        .collect();

    painter.add(egui::Shape::line(
        shackle_points,
        Stroke::new(1.5_f32, color),
    ));

    // Keyhole
    let keyhole_top = Pos2::new(body_rect.center().x, body_rect.center().y - h * 0.05);
    let keyhole_bot = Pos2::new(body_rect.center().x, body_rect.center().y + h * 0.10);
    painter.line_segment([keyhole_top, keyhole_bot], Stroke::new(1.5_f32, color));
}

/// Paints a semiconductor microchip / TPM 2.0 package glyph with pin traces.
pub fn paint_chip(painter: &egui::Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();

    // Package die
    let die_rect = Rect::from_min_max(
        Pos2::new(rect.left() + w * 0.25, rect.top() + h * 0.25),
        Pos2::new(rect.right() - w * 0.25, rect.bottom() - h * 0.25),
    );
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 30);
    painter.rect(die_rect, 0.0, fill, Stroke::new(1.5_f32, color));

    // Corner alignment notch
    let notch_p1 = Pos2::new(die_rect.left(), die_rect.top() + h * 0.1);
    let notch_p2 = Pos2::new(die_rect.left() + w * 0.1, die_rect.top());
    painter.line_segment([notch_p1, notch_p2], Stroke::new(1.2_f32, color));

    // Outer pins (4 pins per side)
    let pin_len = w * 0.15;
    for i in 1..=3 {
        let frac = i as f32 / 4.0;
        let x = die_rect.left() + die_rect.width() * frac;
        let y = die_rect.top() + die_rect.height() * frac;

        // Top & bottom pins
        painter.line_segment(
            [
                Pos2::new(x, die_rect.top()),
                Pos2::new(x, die_rect.top() - pin_len),
            ],
            Stroke::new(1.0_f32, color),
        );
        painter.line_segment(
            [
                Pos2::new(x, die_rect.bottom()),
                Pos2::new(x, die_rect.bottom() + pin_len),
            ],
            Stroke::new(1.0_f32, color),
        );

        // Left & right pins
        painter.line_segment(
            [
                Pos2::new(die_rect.left(), y),
                Pos2::new(die_rect.left() - pin_len, y),
            ],
            Stroke::new(1.0_f32, color),
        );
        painter.line_segment(
            [
                Pos2::new(die_rect.right(), y),
                Pos2::new(die_rect.right() + pin_len, y),
            ],
            Stroke::new(1.0_f32, color),
        );
    }
}

/// Paints a cryptographic Merkle tree branch connector glyph.
pub fn paint_merkle_branch(painter: &egui::Painter, rect: Rect, color: Color32) {
    let center = rect.center();
    let w = rect.width();
    let h = rect.height();

    let root_node = Pos2::new(center.x, rect.top() + h * 0.15);
    let left_leaf = Pos2::new(rect.left() + w * 0.2, rect.bottom() - h * 0.2);
    let right_leaf = Pos2::new(rect.right() - w * 0.2, rect.bottom() - h * 0.2);

    // Connector tree lines
    painter.line_segment(
        [root_node, Pos2::new(root_node.x, center.y)],
        Stroke::new(1.2_f32, color),
    );
    painter.line_segment(
        [
            Pos2::new(left_leaf.x, center.y),
            Pos2::new(right_leaf.x, center.y),
        ],
        Stroke::new(1.2_f32, color),
    );
    painter.line_segment(
        [Pos2::new(left_leaf.x, center.y), left_leaf],
        Stroke::new(1.2_f32, color),
    );
    painter.line_segment(
        [Pos2::new(right_leaf.x, center.y), right_leaf],
        Stroke::new(1.2_f32, color),
    );

    // Nodes
    painter.circle_filled(root_node, 3.0, color);
    painter.circle_filled(left_leaf, 2.5, color);
    painter.circle_filled(right_leaf, 2.5, color);
}

/// Paints a terminal console command prompt chevron (`>_`) glyph.
pub fn paint_terminal(painter: &egui::Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();

    // Chevron '>'
    let p1 = Pos2::new(rect.left() + w * 0.15, rect.top() + h * 0.25);
    let p2 = Pos2::new(rect.left() + w * 0.45, rect.center().y);
    let p3 = Pos2::new(rect.left() + w * 0.15, rect.bottom() - h * 0.25);
    painter.add(egui::Shape::line(
        vec![p1, p2, p3],
        Stroke::new(1.6_f32, color),
    ));

    // Underscore cursor '_'
    let u1 = Pos2::new(rect.left() + w * 0.55, rect.bottom() - h * 0.25);
    let u2 = Pos2::new(rect.right() - w * 0.15, rect.bottom() - h * 0.25);
    painter.line_segment([u1, u2], Stroke::new(1.8_f32, color));
}

/// Paints an icon by size into the UI at the cursor position.
pub fn icon(
    ui: &mut egui::Ui,
    size: Vec2,
    paint_fn: impl FnOnce(&egui::Painter, Rect),
) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter();
    paint_fn(painter, rect);
    response
}

/// Generates a procedural 32x32 RGBA Aegis-Dark ballistic shield icon (`egui::IconData`)
/// in memory with zero external `.png` or `.ico` assets on disk.
pub fn generate_app_icon() -> egui::IconData {
    const SIZE: usize = 32;
    let mut rgba = Vec::with_capacity(SIZE * SIZE * 4);
    for y in 0..SIZE {
        for x in 0..SIZE {
            let nx = (x as f32 + 0.5) / SIZE as f32;
            let ny = (y as f32 + 0.5) / SIZE as f32;
            let dx = (nx - 0.5).abs();

            // Shield silhouette bounds: tapered pentagon/ballistic profile
            let max_half_w = if ny < 0.25 {
                0.38
            } else if ny < 0.65 {
                0.38 - (ny - 0.25) * 0.25
            } else {
                (0.92 - ny).max(0.0) * 1.04
            };

            let in_shield = (0.14..=0.88).contains(&ny) && dx <= max_half_w;
            let on_border =
                in_shield && (ny <= 0.20 || (max_half_w - dx) <= 0.06 || ny >= 0.82 && dx <= 0.08);
            let on_stem = in_shield && (0.34..=0.58).contains(&ny) && dx <= 0.045;
            let on_chevron =
                in_shield && (0.34..=0.48).contains(&ny) && (dx - (ny - 0.34)).abs() <= 0.045;
            let on_emerald_dot =
                in_shield && ((nx - 0.5).powi(2) + (ny - 0.64).powi(2)) <= 0.055_f32.powi(2);

            let [r, g, b, a] = if on_emerald_dot {
                [0x10, 0xB9, 0x81, 0xFF] // SIGNAL_EMERALD
            } else if on_border || on_stem || on_chevron {
                [0x00, 0xE5, 0xFF, 0xFF] // TELEMETRY_CYAN
            } else if in_shield {
                [0x0F, 0x17, 0x2A, 0xFF] // SHIELD_INTERIOR
            } else {
                [0x0B, 0x11, 0x1A, 0xFF] // VOID_DEEP
            };
            rgba.extend_from_slice(&[r, g, b, a]);
        }
    }
    egui::IconData {
        rgba,
        width: SIZE as u32,
        height: SIZE as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_app_icon() {
        let icon = generate_app_icon();
        assert_eq!(icon.width, 32);
        assert_eq!(icon.height, 32);
        assert_eq!(icon.rgba.len(), 32 * 32 * 4);
    }

    #[test]
    fn test_procedural_icon_drawing_does_not_panic() {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let rect = Rect::from_min_size(Pos2::ZERO, Vec2::splat(32.0));
                let painter = ui.painter();
                paint_shield(painter, rect, Color32::GREEN, true);
                paint_cortex_logo(
                    painter,
                    rect,
                    Color32::from_rgb(0, 229, 255),
                    Color32::from_rgb(16, 185, 129),
                );
                paint_radar(painter, rect, 0.75, Color32::from_rgb(0, 229, 255));
                paint_lock(painter, rect, true, Color32::GOLD);
                paint_chip(painter, rect, Color32::LIGHT_BLUE);
                paint_merkle_branch(painter, rect, Color32::WHITE);
                paint_terminal(painter, rect, Color32::GREEN);
            });
        });
    }
}
