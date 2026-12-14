//! # AEGIS TACTICAL THEME & VISUAL TOKENS
//!
//! Provides the visual design system for Cortex: a high-contrast, zero-radius,
//! military-grade cybersecurity dashboard aesthetic inspired by tactical aerospace
//! and SOC command-and-control displays.

use eframe::egui::{self, Color32, Rounding, Stroke, Style, Visuals};

// ============================================================================
// AEGIS PALETTE DESIGN TOKENS
// ============================================================================

/// Deep Obsidian canvas (#0D1117).
pub const VOID_DEEP: Color32 = Color32::from_rgb(13, 17, 23);

/// Elevated card and container surface (#161B22).
pub const PANEL_SURFACE: Color32 = Color32::from_rgb(22, 27, 34);

/// Interactive control / hover surface (#21262D).
pub const SURFACE_ELEVATED: Color32 = Color32::from_rgb(33, 38, 45);

/// Subtle hairline border (#30363D).
pub const BORDER_COLOR: Color32 = Color32::from_rgb(48, 54, 61);

/// Highlight border for hovered interactive items (#38BDF8).
pub const BORDER_ACCENT: Color32 = Color32::from_rgb(56, 189, 248);

/// Signal Emerald: Hardened, clean, compliant status (#3FB950).
pub const SIGNAL_EMERALD: Color32 = Color32::from_rgb(63, 185, 80);

/// Tactical Amber: Scrutiny, caution, warning, audit mode (#F59E0B).
pub const TACTICAL_AMBER: Color32 = Color32::from_rgb(245, 158, 11);

/// Alert Crimson: Exposed, vulnerable, hooked, critical threat (#F85149).
pub const ALERT_CRIMSON: Color32 = Color32::from_rgb(248, 81, 73);

/// Telemetry Cyan: Cryptographic attestation, Pocket-Brain AI, sensors (#38BDF8).
pub const TELEMETRY_CYAN: Color32 = Color32::from_rgb(56, 189, 248);

/// Matrix Violet: MITRE ATT&CK techniques, tactic matrix (#8B5CF6).
pub const MATRIX_VIOLET: Color32 = Color32::from_rgb(139, 92, 246);

/// High-readability primary foreground text (#F0F6FC).
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(240, 246, 252);

/// Secondary and muted metadata text (#8B949E, >5.8:1 contrast on #161B22).
pub const TEXT_MUTED: Color32 = Color32::from_rgb(139, 148, 158);

/// Active UI theme mode (Dark Obsidian vs. High-Clarity Light).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

/// Resolved surface and text palette for the active theme mode.
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub bg: Color32,
    pub card: Color32,
    pub elevated: Color32,
    pub border: Color32,
    pub text_primary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub emerald: Color32,
    pub amber: Color32,
    pub crimson: Color32,
    pub is_light: bool,
}

impl ThemePalette {
    /// Blend `tint` onto `base` by `t` in `0.0..=1.0` for crisp opaque surface tints.
    pub fn blend(base: Color32, tint: Color32, t: f32) -> Color32 {
        let t = t.clamp(0.0, 1.0);
        let inv = 1.0 - t;
        Color32::from_rgb(
            (base.r() as f32 * inv + tint.r() as f32 * t).round() as u8,
            (base.g() as f32 * inv + tint.g() as f32 * t).round() as u8,
            (base.b() as f32 * inv + tint.b() as f32 * t).round() as u8,
        )
    }

    pub const fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self {
                bg: VOID_DEEP,
                card: PANEL_SURFACE,
                elevated: SURFACE_ELEVATED,
                border: BORDER_COLOR,
                text_primary: TEXT_PRIMARY,
                text_muted: TEXT_MUTED,
                accent: TELEMETRY_CYAN,
                emerald: SIGNAL_EMERALD,
                amber: TACTICAL_AMBER,
                crimson: ALERT_CRIMSON,
                is_light: false,
            },
            ThemeMode::Light => Self {
                bg: Color32::from_rgb(244, 246, 249),
                card: Color32::from_rgb(255, 255, 255),
                elevated: Color32::from_rgb(235, 240, 246),
                border: Color32::from_rgb(208, 215, 222),
                text_primary: Color32::from_rgb(31, 35, 40),
                text_muted: Color32::from_rgb(87, 96, 106),
                accent: Color32::from_rgb(2, 132, 199),
                emerald: Color32::from_rgb(26, 127, 55),
                amber: Color32::from_rgb(180, 83, 9),
                crimson: Color32::from_rgb(207, 34, 46),
                is_light: true,
            },
        }
    }
}

/// Returns the currently active `ThemePalette` stored on `ctx` (defaults to Obsidian Dark).
pub fn active_palette(ctx: &egui::Context) -> ThemePalette {
    let is_light = ctx
        .data(|d| d.get_temp::<bool>(egui::Id::new("cortex_light_theme")))
        .unwrap_or(false);
    ThemePalette::for_mode(if is_light {
        ThemeMode::Light
    } else {
        ThemeMode::Dark
    })
}

// ============================================================================
// THEME APPLICATION
// ============================================================================

/// Applies the Aegis-Dark Tactical Theme to the given `egui::Context`.
///
/// Applies the Obsidian Dark Tactical Theme (default) to the given `egui::Context`.
pub fn apply_aegis_theme(ctx: &egui::Context) {
    apply_theme(ctx, ThemeMode::Dark);
}

/// Applies the requested `ThemeMode` (`Dark` Obsidian Slate or `Light` Defender-style) with
/// modern 4px/6px rounded corners and calibrated WCAG-AA contrast.
pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let pal = ThemePalette::for_mode(mode);
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("cortex_light_theme"), pal.is_light));

    let mut visuals = if pal.is_light {
        Visuals::light()
    } else {
        Visuals::dark()
    };

    // Global backgrounds
    visuals.dark_mode = !pal.is_light;
    visuals.window_fill = pal.bg;
    visuals.panel_fill = pal.bg;
    visuals.faint_bg_color = pal.card;
    visuals.extreme_bg_color = pal.bg;

    // Modern Windows 11 Fluent-inspired soft rounding
    let card_round = Rounding::same(4.0);
    visuals.window_rounding = Rounding::same(6.0);
    visuals.menu_rounding = Rounding::same(6.0);

    // Non-interactive containers & cards
    visuals.widgets.noninteractive.weak_bg_fill = pal.card;
    visuals.widgets.noninteractive.bg_fill = pal.card;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);
    visuals.widgets.noninteractive.rounding = card_round;

    // Inactive interactive widgets (default button, text box)
    visuals.widgets.inactive.weak_bg_fill = pal.elevated;
    visuals.widgets.inactive.bg_fill = pal.card;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);
    visuals.widgets.inactive.rounding = card_round;

    // Hovered interactive widgets
    let hover_bg = ThemePalette::blend(pal.elevated, pal.accent, 0.16);
    visuals.widgets.hovered.weak_bg_fill = hover_bg;
    visuals.widgets.hovered.bg_fill = hover_bg;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, pal.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.5_f32, pal.text_primary);
    visuals.widgets.hovered.rounding = card_round;

    // Active / Clicked widgets (also supplies visuals.strong_text_color() in egui 0.30)
    let active_bg = ThemePalette::blend(pal.elevated, pal.accent, 0.28);
    visuals.widgets.active.weak_bg_fill = active_bg;
    visuals.widgets.active.bg_fill = active_bg;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, pal.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5_f32, pal.text_primary);
    visuals.widgets.active.rounding = card_round;

    // Open dropdowns / popups
    visuals.widgets.open.weak_bg_fill = pal.elevated;
    visuals.widgets.open.bg_fill = pal.card;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, pal.accent);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);
    visuals.widgets.open.rounding = card_round;

    // Selection styling
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(56, 189, 248, 45);
    visuals.selection.stroke = Stroke::new(1.0_f32, pal.accent);

    let mut style = Style {
        visuals,
        ..Default::default()
    };

    // Spacing calibrated for multi-level readability
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.window_margin = egui::Margin::same(12.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.indent = 16.0;

    ctx.set_style(style);
    install_windows_fonts(ctx);
}

/// Registers read-only Windows system fonts (`CascadiaMono`/`Consolas`, `Segoe UI`, `Segoe UI Symbol`)
/// into `egui::FontDefinitions` once per context so monospace tables and glyphs never render as `□`.
#[cfg(windows)]
fn install_windows_fonts(ctx: &egui::Context) {
    let already_installed_id = egui::Id::new("cortex_windows_fonts_installed");
    if ctx
        .data(|d| d.get_temp::<bool>(already_installed_id))
        .unwrap_or(false)
    {
        return;
    }
    ctx.data_mut(|d| d.insert_temp(already_installed_id, true));

    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let fonts_dir = std::path::PathBuf::from(windir).join("Fonts");
    let mut fonts = egui::FontDefinitions::default();

    let candidates = [
        ("win_mono", ["CascadiaMono.ttf", "consola.ttf"].as_slice()),
        ("win_ui", ["segoeui.ttf"].as_slice()),
        ("win_sym", ["seguisym.ttf"].as_slice()),
    ];

    for (key, files) in candidates {
        for file in files {
            if let Ok(bytes) = std::fs::read(fonts_dir.join(file)) {
                fonts.font_data.insert(
                    key.to_owned(),
                    std::sync::Arc::new(egui::FontData::from_owned(bytes)),
                );
                break;
            }
        }
    }

    if fonts.font_data.contains_key("win_mono")
        && let Some(mono) = fonts.families.get_mut(&egui::FontFamily::Monospace)
    {
        mono.insert(0, "win_mono".to_owned());
    }
    if fonts.font_data.contains_key("win_ui")
        && let Some(prop) = fonts.families.get_mut(&egui::FontFamily::Proportional)
    {
        prop.insert(0, "win_ui".to_owned());
    }
    if fonts.font_data.contains_key("win_sym") {
        for fam in [egui::FontFamily::Monospace, egui::FontFamily::Proportional] {
            if let Some(list) = fonts.families.get_mut(&fam) {
                list.push("win_sym".to_owned());
            }
        }
    }

    ctx.set_fonts(fonts);
}

#[cfg(not(windows))]
fn install_windows_fonts(_ctx: &egui::Context) {}

/// Resolves the posture indicator color based on an aggregate confidence/hardening score.
pub fn posture_color(score: f32) -> Color32 {
    if score >= 0.8 {
        SIGNAL_EMERALD
    } else if score >= 0.5 {
        TACTICAL_AMBER
    } else {
        ALERT_CRIMSON
    }
}

/// Resolves the human-readable posture classification tag.
pub fn posture_tag(score: f32) -> &'static str {
    if score >= 0.8 {
        "HEALTHY"
    } else if score >= 0.5 {
        "CAUTION"
    } else {
        "EXPOSED"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_posture_color_thresholds() {
        assert_eq!(posture_color(0.95), SIGNAL_EMERALD);
        assert_eq!(posture_color(0.80), SIGNAL_EMERALD);
        assert_eq!(posture_color(0.79), TACTICAL_AMBER);
        assert_eq!(posture_color(0.50), TACTICAL_AMBER);
        assert_eq!(posture_color(0.49), ALERT_CRIMSON);
        assert_eq!(posture_color(0.10), ALERT_CRIMSON);
    }

    #[test]
    fn test_posture_tags() {
        assert_eq!(posture_tag(0.85), "HEALTHY");
        assert_eq!(posture_tag(0.65), "CAUTION");
        assert_eq!(posture_tag(0.30), "EXPOSED");
    }

    #[test]
    fn test_apply_aegis_theme_does_not_panic() {
        let ctx = egui::Context::default();
        apply_aegis_theme(&ctx);
    }

    #[test]
    fn test_dark_and_light_theme_text_and_button_contrast() {
        let ctx = egui::Context::default();
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            apply_theme(&ctx, mode);
            let pal = ThemePalette::for_mode(mode);
            let visuals = ctx.style().visuals.clone();
            assert_eq!(visuals.widgets.active.fg_stroke.color, pal.text_primary);
            assert_eq!(visuals.widgets.inactive.fg_stroke.color, pal.text_primary);
            assert_eq!(visuals.widgets.inactive.weak_bg_fill, pal.elevated);
            let pill_bg = ThemePalette::blend(pal.card, pal.emerald, 0.14);
            assert_ne!(pill_bg, pal.emerald);
        }
    }
}
