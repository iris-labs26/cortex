//! # CORTEX UNIFIED 8-TAB REPORT RENDERER
//!
//! Renders a modern, non-redundant, 8-section security audit report covering all
//! cockpit tabs (Overview, EDR Radar, Kernel & PQC, DISA STIG, MITRE ATT&CK,
//! Incident Response Playbook, Offline AI Hints, and Custody & Merkle).
//! Shared by `--headless` stdout output (ANSI when attached to a TTY) and
//! `cortex_report_*.txt` exports (plain UTF-8).

use crate::exporter::attestation::{
    MerkleTree, TpmAttestationStatus, create_forensic_custody_seal, hex_encode,
};
use crate::exporter::mitre::{
    MitreTechnique, calculate_adversary_feasibility, evaluate_mitre_matrix,
    generate_embedding_hints,
};
use crate::exporter::playbook::{
    PlaybookAction, PlaybookCategory, generate_response_playbook, synthesize_attack_paths,
};
use crate::models::Snapshot;
use crate::sensors::countermeasures::hook_scanner::MONITORED_SYSCALLS;
use crate::ui::insights::{FindingSeverity, SnapshotInsights, analyze_snapshot};
use crate::ui::visualizers::stig_table::CORE_STIG_RULES;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

const REPORT_WIDTH: usize = 88;

struct Styler {
    ansi: bool,
}

impl Styler {
    fn paint(&self, code: &str, text: &str) -> String {
        if self.ansi {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    fn muted(&self, text: &str) -> String {
        self.paint("2", text)
    }

    fn cyan(&self, text: &str) -> String {
        self.paint("1;36", text)
    }

    fn badge(&self, label: &str, code: &str) -> String {
        format!("[{}]", self.paint(code, label))
    }

    fn posture_color(score: f32) -> &'static str {
        if score >= 0.8 {
            "1;32"
        } else if score >= 0.5 {
            "1;33"
        } else {
            "1;31"
        }
    }

    fn risk_color(score: f32) -> &'static str {
        if score >= 0.6 {
            "1;31"
        } else if score >= 0.3 {
            "1;33"
        } else {
            "1;32"
        }
    }

    fn bar(&self, score: f32, width: usize, color_code: &str) -> String {
        let clamped = score.clamp(0.0, 1.0);
        let filled = ((clamped * width as f32).round() as usize).min(width);
        let empty = width.saturating_sub(filled);
        let glyphs = format!("{}{}", "█".repeat(filled), "░".repeat(empty));
        format!(
            "[{}] {:>5.1}%",
            self.paint(color_code, &glyphs),
            clamped * 100.0
        )
    }

    fn section_banner(&self, index: usize, title: &str, subtitle: &str) -> String {
        let prefix = format!("┌─ [{index}/8] {title} ");
        let tail = if subtitle.is_empty() {
            String::new()
        } else {
            format!("· {subtitle} ")
        };
        let used = prefix.chars().count() + tail.chars().count();
        let fill = REPORT_WIDTH.saturating_sub(used).max(2);
        let line = format!("{prefix}{tail}{}", "─".repeat(fill));
        format!("\n{}\n", self.cyan(&line))
    }
}

/// Normalizes raw sensor telemetry lines by replacing emoji glyphs with aligned status tags.
fn normalize_telemetry_line(raw: &str) -> (&'static str, String) {
    let trimmed = raw.trim();
    let tag =
        if trimmed.contains('❌') || trimmed.contains("[HIGH]") || trimmed.contains("[CRITICAL]") {
            "CRIT"
        } else if trimmed.contains("⚠️") || trimmed.contains('⚠') || trimmed.contains("[MEDIUM]")
        {
            "WARN"
        } else if trimmed.contains('✅') {
            "PASS"
        } else if trimmed.contains("ℹ️") || trimmed.contains('ℹ') {
            "INFO"
        } else {
            "NOTE"
        };

    let mut clean = trimmed
        .replace(
            [
                '✅', '❌', '\u{FE0F}', '⚠', 'ℹ', '🌐', '⏱', '🧠', '🔥', '🛡', '👁', '⚙', '⚡',
            ],
            "",
        )
        .trim()
        .to_string();

    // Trim leading connector glyphs like "↳ " when already indented
    if let Some(rest) = clean.strip_prefix("↳") {
        clean = rest.trim().to_string();
    }

    (tag, clean)
}

fn tag_color(tag: &str) -> &'static str {
    match tag {
        "CRIT" | "FAIL" | "EXPOSED" => "1;31",
        "WARN" => "1;33",
        "PASS" | "BLOCKED" | "VALID" => "1;32",
        "INFO" => "1;36",
        _ => "0",
    }
}

/// Evaluates whether an `armor_summary` line belongs in `[3/8] KERNEL & PQC` rather than `[4/8] DISA STIG`.
fn is_kernel_pqc_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("[wn11-cc-") {
        return false;
    }
    [
        "uefi",
        "secure boot",
        "hvci",
        "vbs",
        "dma",
        "system guard",
        "driver blocklist",
        "kernel driver",
        "byovd",
        "memory radar",
        "dep",
        "acg",
        "pqc",
        "quantum",
        "ml-kem",
        "ml-dsa",
        "openssl",
        "tls",
        "tpm",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_noise_subheader(line: &str) -> bool {
    let trimmed = line.trim();
    matches!(
        trimmed,
        "[Registry Hardening]" | "[Platform & Driver Integrity]"
    )
}

/// Evaluates a single DISA STIG rule using the same matching semantics as `stig_table.rs`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StigStatus {
    Compliant,
    ActionNeeded,
    NotApplicable,
}

fn evaluate_stig_status(armor_text: &str, rule_id: &str, keyword: &str) -> StigStatus {
    let matching_line = armor_text
        .lines()
        .find(|l| l.contains(rule_id) || l.contains(keyword));
    match matching_line {
        Some(line) => {
            let na =
                line.contains("not applicable") || line.contains("not read") || line.contains('ℹ');
            let bad = line.contains("Disabled")
                || (line.contains("Enabled") && (keyword == "SMBv1" || keyword == "WDigest"))
                || line.contains("vulnerable")
                || line.contains('⚠')
                || line.contains('❌');
            if na {
                StigStatus::NotApplicable
            } else if bad {
                StigStatus::ActionNeeded
            } else {
                StigStatus::Compliant
            }
        }
        None => StigStatus::NotApplicable,
    }
}

/// Formats the complete, non-redundant 8-tab security audit report.
///
/// Set `ansi` to `true` for interactive TTY stdout rendering and `false` for
/// piped stdout or plain-text `.txt` report files.
pub fn format_comprehensive_report(
    snapshot: &Snapshot,
    timestamp_report: &str,
    ansi: bool,
) -> String {
    let s = Styler { ansi };
    let insights = analyze_snapshot(snapshot);
    let matrix = evaluate_mitre_matrix(snapshot);
    let afi_map = calculate_adversary_feasibility(&matrix);
    let avg_afi = if afi_map.is_empty() {
        0.0
    } else {
        afi_map.values().sum::<f32>() / afi_map.len() as f32
    };
    let playbook = generate_response_playbook(snapshot, &matrix, &afi_map);
    let seal = create_forensic_custody_seal(snapshot);
    let tree = MerkleTree::from_snapshot(snapshot);

    let mut out = String::with_capacity(6144);

    append_executive_header(&mut out, &s, snapshot, &insights, avg_afi, timestamp_report);
    append_tab1_overview(&mut out, &s, snapshot, &insights, &playbook);
    append_tab2_edr_radar(&mut out, &s, snapshot);
    let used_armor_lines = append_tab3_kernel_pqc(&mut out, &s, snapshot);
    append_tab4_disa_stig(&mut out, &s, snapshot, &used_armor_lines);
    append_tab5_mitre(&mut out, &s, &matrix, &afi_map);
    append_tab6_playbook(&mut out, &s, &playbook);
    append_tab7_ai_hints(&mut out, &s, snapshot, &matrix);
    append_tab8_custody(&mut out, &s, &seal, &tree);

    let _ = writeln!(out, "\n{}", s.cyan(&"═".repeat(REPORT_WIDTH)));
    let _ = writeln!(
        out,
        "{:^width$}",
        "END OF CORTEX 8-TAB AUDIT REPORT",
        width = REPORT_WIDTH
    );
    let _ = writeln!(out, "{}", s.cyan(&"═".repeat(REPORT_WIDTH)));
    out
}

fn append_executive_header(
    out: &mut String,
    s: &Styler,
    snapshot: &Snapshot,
    insights: &SnapshotInsights,
    avg_afi: f32,
    timestamp_report: &str,
) {
    let border = "═".repeat(REPORT_WIDTH);
    let priv_label = if crate::utils::is_admin() {
        "ELEVATED ADMIN"
    } else {
        "RESTRICTED USER"
    };
    let platform = std::env::consts::OS.to_ascii_uppercase();

    let _ = writeln!(out, "{}", s.cyan(&border));
    let _ = writeln!(
        out,
        "{}",
        s.bold(&format!(
            "{:^width$}",
            "CORTEX SECURITY AUDIT REPORT",
            width = REPORT_WIDTH
        ))
    );
    let _ = writeln!(
        out,
        "{}",
        s.muted(&format!(
            "{:^width$}",
            format!("TIMESTAMP: {timestamp_report}  ·  PLATFORM: {platform}  ·  PRIVILEGE: {priv_label}  ·  READ-ONLY"),
            width = REPORT_WIDTH
        ))
    );
    let _ = writeln!(out, "{}", s.cyan(&border));

    let hard_tag = if snapshot.confidence_score >= 0.8 {
        "HEALTHY"
    } else if snapshot.confidence_score >= 0.5 {
        "CAUTION"
    } else {
        "EXPOSED"
    };
    let scrut_tag = if snapshot.scrutiny_score >= 0.7 {
        "HEAVY"
    } else if snapshot.scrutiny_score >= 0.4 {
        "MODERATE"
    } else {
        "LOW"
    };
    let afi_tag = if avg_afi >= 0.6 {
        "HIGH RISK"
    } else if avg_afi >= 0.3 {
        "ELEVATED"
    } else {
        "LOW RISK"
    };

    let _ = writeln!(
        out,
        "  Hardening Posture : {} {}  {}",
        s.bar(
            snapshot.confidence_score,
            20,
            Styler::posture_color(snapshot.confidence_score)
        ),
        s.badge(hard_tag, Styler::posture_color(snapshot.confidence_score)),
        s.muted("Higher = Safer")
    );
    let _ = writeln!(
        out,
        "  Watcher Scrutiny  : {} {}  {}",
        s.bar(snapshot.scrutiny_score, 20, "1;33"),
        s.badge(scrut_tag, "1;33"),
        s.muted("AV/EDR Monitoring")
    );
    let _ = writeln!(
        out,
        "  Attack Risk (AFI) : {} {}  {}",
        s.bar(avg_afi, 20, Styler::risk_color(avg_afi)),
        s.badge(afi_tag, Styler::risk_color(avg_afi)),
        s.muted("Lower = Safer")
    );
    let _ = writeln!(out, "  {}", "─".repeat(REPORT_WIDTH - 4));

    let verdict_color = if insights.crit_count > 0 || insights.hardening_score < 0.5 {
        "1;31"
    } else if insights.warn_count > 0 || insights.hardening_score < 0.8 {
        "1;33"
    } else {
        "1;32"
    };
    let _ = writeln!(
        out,
        "  Verdict : {} — {}",
        s.paint(verdict_color, insights.verdict_title),
        insights.verdict_subtitle
    );
    let _ = writeln!(
        out,
        "  Summary : {} Passed  ·  {} Warnings  ·  {} Critical  ·  {} Info  ·  {} Open Ports",
        s.paint("1;32", &insights.pass_count.to_string()),
        s.paint("1;33", &insights.warn_count.to_string()),
        s.paint("1;31", &insights.crit_count.to_string()),
        s.paint("1;36", &insights.info_count.to_string()),
        insights.listening_ports.len()
    );
}

fn append_tab1_overview(
    out: &mut String,
    s: &Styler,
    snapshot: &Snapshot,
    insights: &SnapshotInsights,
    playbook: &[PlaybookAction],
) {
    out.push_str(&s.section_banner(
        1,
        "OVERVIEW",
        "4-Pillar Scorecard, Vitals, Ports & Key Findings",
    ));

    let _ = writeln!(
        out,
        "  OS & Firmware Hardening   : {}",
        s.bar(
            insights.hardening_score,
            18,
            Styler::posture_color(insights.hardening_score)
        )
    );
    let _ = writeln!(
        out,
        "  EDR & Kernel Monitoring   : {}",
        s.bar(insights.monitoring_score, 18, "1;33")
    );
    let _ = writeln!(
        out,
        "  Network Surface Hygiene   : {}",
        s.bar(
            insights.network_score,
            18,
            Styler::posture_color(insights.network_score)
        )
    );
    let _ = writeln!(
        out,
        "  Post-Quantum Crypto (PQC) : {}",
        s.bar(
            insights.pqc_score,
            18,
            Styler::posture_color(insights.pqc_score)
        )
    );

    // Compact Vitals
    let mut vitals_parts = Vec::new();
    if let Some(up) = &insights.uptime {
        vitals_parts.push(format!("Uptime: {up}"));
    }
    if let (Some(used), Some(total), Some(pct)) = (
        insights.ram_used_gb,
        insights.ram_total_gb,
        insights.ram_pct,
    ) {
        vitals_parts.push(format!(
            "RAM: {used:.2} / {total:.2} GB ({:.1}%)",
            pct * 100.0
        ));
    }
    if let Some(proc_info) = &insights.heavy_process {
        vitals_parts.push(format!("Top Proc: {proc_info}"));
    }
    if !vitals_parts.is_empty() {
        let _ = writeln!(out, "\n  System Vitals   : {}", vitals_parts.join("  |  "));
    } else if !snapshot.vitals_summary.trim().is_empty() {
        let raw_vitals: Vec<String> = snapshot
            .vitals_summary
            .lines()
            .map(normalize_telemetry_line)
            .filter(|(_, text)| !text.is_empty())
            .map(|(_, text)| text)
            .collect();
        if !raw_vitals.is_empty() {
            let _ = writeln!(out, "\n  System Vitals   : {}", raw_vitals.join("  |  "));
        }
    }

    // Listening Ports
    if insights.listening_ports.is_empty() {
        let _ = writeln!(out, "  Listening Ports : None detected");
    } else {
        let port_list: Vec<String> = insights
            .listening_ports
            .iter()
            .map(|(p, svc)| {
                let risky = matches!(p, 21 | 23 | 135 | 139 | 445 | 3389 | 5900 | 5985);
                if risky {
                    format!("{p} ({svc}) [SENSITIVE]")
                } else {
                    format!("{p} ({svc})")
                }
            })
            .collect();
        let _ = writeln!(out, "  Listening Ports : {}", port_list.join(", "));
    }

    // Priority Findings (without duplicating Playbook commands emitted verbatim in [6/8])
    let playbook_cmds: HashSet<&str> = playbook.iter().map(|a| a.command).collect();
    let _ = writeln!(out, "\n  Priority Findings & Triage:");
    if insights.findings.is_empty() {
        let _ = writeln!(out, "    (No structured priority findings generated)");
        return;
    }

    for finding in &insights.findings {
        let (badge_txt, color) = match finding.severity {
            FindingSeverity::Critical => ("CRIT", "1;31"),
            FindingSeverity::Warning => ("WARN", "1;33"),
            FindingSeverity::Pass => ("PASS", "1;32"),
            FindingSeverity::Info => ("INFO", "1;36"),
        };
        let _ = writeln!(
            out,
            "    {} [{}] {}",
            s.badge(badge_txt, color),
            finding.pillar,
            s.bold(&finding.title)
        );
        let _ = writeln!(out, "           {}", finding.explanation);
        if let Some(fix) = finding.remediation {
            match finding.remediation_command {
                Some(cmd) if !playbook_cmds.contains(cmd) => {
                    let _ = writeln!(out, "           {} {fix} {}", s.cyan("Fix:"), cmd);
                }
                Some(_) => {
                    let _ = writeln!(
                        out,
                        "           {} {fix} {}",
                        s.cyan("Fix:"),
                        s.muted("(full command in [6/8] Playbook)")
                    );
                }
                None => {
                    let _ = writeln!(out, "           {} {fix}", s.cyan("Fix:"));
                }
            }
        }
    }
}

fn append_tab2_edr_radar(out: &mut String, s: &Styler, snapshot: &Snapshot) {
    out.push_str(&s.section_banner(
        2,
        "EDR RADAR",
        "Security Agents, Minifilters, ETW & NTDLL Syscalls",
    ));

    let mut seen = HashSet::new();
    let mut emitted = 0usize;
    for raw in snapshot.watchers_summary.lines() {
        let (tag, clean) = normalize_telemetry_line(raw);
        if clean.is_empty() || !seen.insert(clean.clone()) {
            continue;
        }
        let _ = writeln!(out, "  {} {}", s.badge(tag, tag_color(tag)), clean);
        emitted += 1;
    }
    if emitted == 0 {
        let _ = writeln!(out, "  (No watcher or EDR telemetry recorded)");
    }

    // NTDLL Syscall Inline Hook Summary
    let hooked: Vec<&str> = MONITORED_SYSCALLS
        .iter()
        .copied()
        .filter(|sys| {
            snapshot.watchers_summary.lines().any(|line| {
                line.contains(sys)
                    && (line.contains("HOOK")
                        || line.contains("DETOUR")
                        || line.contains("inline hook"))
            })
        })
        .collect();

    if hooked.is_empty() {
        let _ = writeln!(
            out,
            "  {} NTDLL Syscalls ({} audited): All canonical ({})",
            s.badge("PASS", "1;32"),
            MONITORED_SYSCALLS.len(),
            MONITORED_SYSCALLS.join(", ")
        );
    } else {
        let _ = writeln!(
            out,
            "  {} NTDLL Inline Hooks Detected on: {}",
            s.badge("CRIT", "1;31"),
            hooked.join(", ")
        );
    }
}

fn append_tab3_kernel_pqc(out: &mut String, s: &Styler, snapshot: &Snapshot) -> HashSet<usize> {
    out.push_str(&s.section_banner(
        3,
        "KERNEL & PQC",
        "Firmware, Hypervisor, Memory, NetRadar & Post-Quantum Crypto",
    ));

    let mut used_indices = HashSet::new();
    let mut seen_text = HashSet::new();

    for (idx, raw) in snapshot.armor_summary.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_noise_subheader(trimmed) {
            continue;
        }
        if is_kernel_pqc_line(trimmed) {
            used_indices.insert(idx);
            let (tag, clean) = normalize_telemetry_line(trimmed);
            if !clean.is_empty() && seen_text.insert(clean.clone()) {
                let _ = writeln!(out, "  {} {}", s.badge(tag, tag_color(tag)), clean);
            }
        }
    }

    // Add Surface lines other than the raw `Ports:` summary already displayed in [1/8]
    for raw in snapshot.surface_summary.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains("Ports:") {
            continue;
        }
        let (tag, clean) = normalize_telemetry_line(trimmed);
        if !clean.is_empty() && seen_text.insert(clean.clone()) {
            let _ = writeln!(out, "  {} {}", s.badge(tag, tag_color(tag)), clean);
        }
    }

    if seen_text.is_empty() {
        let _ = writeln!(out, "  (No deep-kernel or PQC telemetry recorded)");
    }

    used_indices
}

fn append_tab4_disa_stig(
    out: &mut String,
    s: &Styler,
    snapshot: &Snapshot,
    used_armor_lines: &HashSet<usize>,
) {
    out.push_str(&s.section_banner(
        4,
        "DISA STIG",
        "DoD Compliance Benchmarks & Hardening Posture",
    ));

    let mut compliant = Vec::new();
    let mut action_needed = Vec::new();
    let mut not_applicable = Vec::new();

    for rule in CORE_STIG_RULES {
        match evaluate_stig_status(&snapshot.armor_summary, rule.rule_id, rule.keyword) {
            StigStatus::Compliant => compliant.push(rule),
            StigStatus::ActionNeeded => action_needed.push(rule),
            StigStatus::NotApplicable => not_applicable.push(rule),
        }
    }

    let _ = writeln!(
        out,
        "  Benchmark Summary: {} Compliant  ·  {} Action Needed  ·  {} Not Applicable",
        s.paint("1;32", &compliant.len().to_string()),
        s.paint("1;31", &action_needed.len().to_string()),
        not_applicable.len()
    );

    for rule in &action_needed {
        let _ = writeln!(
            out,
            "\n  {} [{} | {}] {}",
            s.badge("FAIL", "1;31"),
            rule.rule_id,
            rule.cat,
            s.bold(rule.title)
        );
        let _ = writeln!(out, "         Detail: {}", rule.description);
        let _ = writeln!(out, "         {} {}", s.cyan("Fix:"), rule.remediation);
    }

    for rule in &compliant {
        let _ = writeln!(
            out,
            "  {} [{} | {}] {}",
            s.badge("PASS", "1;32"),
            rule.rule_id,
            rule.cat,
            rule.title
        );
    }

    if !not_applicable.is_empty() {
        let _ = writeln!(out, "\n  Not Applicable on this host/OS:");
        for rule in &not_applicable {
            let _ = writeln!(
                out,
                "  {} [{} | {}] {}",
                s.badge("N/A ", "2"),
                rule.rule_id,
                rule.cat,
                rule.title
            );
        }
    }

    // Render any remaining non-redundant lines from `armor_summary` not already shown in [3/8]
    // and not directly repeating one of the 8 CORE_STIG_RULES lines when already shown above.
    let mut extra_seen = HashSet::new();
    let mut extra_lines = Vec::new();
    for (idx, raw) in snapshot.armor_summary.lines().enumerate() {
        if used_armor_lines.contains(&idx) {
            continue;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_noise_subheader(trimmed) {
            continue;
        }
        let matches_core_stig = CORE_STIG_RULES
            .iter()
            .any(|r| trimmed.contains(r.rule_id) && trimmed.contains("not applicable"));
        if matches_core_stig {
            continue;
        }
        let (tag, clean) = normalize_telemetry_line(trimmed);
        if !clean.is_empty() && extra_seen.insert(clean.clone()) {
            extra_lines.push((tag, clean));
        }
    }

    if !extra_lines.is_empty() {
        let _ = writeln!(out, "\n  Additional Host Hardening Checks:");
        for (tag, clean) in extra_lines {
            let _ = writeln!(out, "    {} {}", s.badge(tag, tag_color(tag)), clean);
        }
    }
}

fn append_tab5_mitre(
    out: &mut String,
    s: &Styler,
    matrix: &[MitreTechnique],
    afi_map: &HashMap<String, f32>,
) {
    out.push_str(&s.section_banner(
        5,
        "MITRE ATT&CK",
        "Adversary Feasibility, Kill-Chain Paths & Techniques",
    ));

    let mut tactics: Vec<(&String, &f32)> = afi_map.iter().collect();
    tactics.sort_by(|a, b| b.1.total_cmp(a.1).then_with(|| a.0.cmp(b.0)));

    let _ = writeln!(out, "  Adversary Feasibility Index (AFI) by Tactic:");
    for (tactic, score) in &tactics {
        let _ = writeln!(
            out,
            "    {:<22} {}",
            tactic,
            s.bar(**score, 16, Styler::risk_color(**score))
        );
    }

    let paths = synthesize_attack_paths(matrix);
    let _ = writeln!(out, "\n  Projected Attack Paths (Kill-Chain Synthesis):");
    if paths.is_empty() {
        let _ = writeln!(
            out,
            "    {} No exposed adversary kill-chain paths identified.",
            s.badge("PASS", "1;32")
        );
    } else {
        for p in &paths {
            let color = if p.critical { "1;31" } else { "1;33" };
            let _ = writeln!(
                out,
                "    {} {} — {}",
                s.badge(p.vector_id, color),
                s.bold(p.title),
                s.paint(color, p.feasibility_label)
            );
            let chain: Vec<String> = p
                .steps
                .iter()
                .map(|st| format!("[{}] {}", st.technique_id, st.label))
                .collect();
            let _ = writeln!(out, "      Chain: {}", chain.join(" -> "));
        }
    }

    let exposed: Vec<&MitreTechnique> = matrix.iter().filter(|t| t.exposed).collect();
    let blocked: Vec<&MitreTechnique> = matrix.iter().filter(|t| !t.exposed).collect();

    let _ = writeln!(
        out,
        "\n  Technique Matrix ({} Exposed / {} Blocked):",
        exposed.len(),
        blocked.len()
    );
    for tech in exposed {
        let _ = writeln!(
            out,
            "    {} {:<9} ({}) {}",
            s.badge("EXPOSED", "1;31"),
            tech.technique_id,
            tech.tactic.display_name(),
            s.bold(&tech.name)
        );
        let _ = writeln!(out, "              Finding: {}", tech.finding);
    }
    for tech in blocked {
        let _ = writeln!(
            out,
            "    {} {:<9} ({}) {}",
            s.badge("BLOCKED", "1;32"),
            tech.technique_id,
            tech.tactic.display_name(),
            tech.name
        );
    }
}

fn append_tab6_playbook(out: &mut String, s: &Styler, playbook: &[PlaybookAction]) {
    out.push_str(&s.section_banner(
        6,
        "PLAYBOOK",
        "Prioritized Incident Response Fixes & Verification (Read-Only)",
    ));

    if playbook.is_empty() {
        let _ = writeln!(out, "  (No remediation directives triggered)");
        return;
    }

    for (idx, action) in playbook.iter().enumerate() {
        let cat_color = match action.category {
            PlaybookCategory::CatI => "1;31",
            PlaybookCategory::CatII => "1;33",
            PlaybookCategory::CatIII => "1;32",
        };
        let _ = writeln!(
            out,
            "  {} {}. {}",
            s.badge(action.category.badge(), cat_color),
            idx + 1,
            s.bold(action.title)
        );
        let _ = writeln!(out, "     MITRE  : {}", action.technique);
        let _ = writeln!(out, "     Impact : {}", action.impact);
        let _ = writeln!(out, "     {} {}", s.cyan("Fix   :"), action.command);
        let _ = writeln!(
            out,
            "     {} {}",
            s.paint("1;32", "Verify:"),
            action.verification
        );
        if idx + 1 < playbook.len() {
            out.push('\n');
        }
    }
}

fn append_tab7_ai_hints(
    out: &mut String,
    s: &Styler,
    snapshot: &Snapshot,
    matrix: &[MitreTechnique],
) {
    out.push_str(&s.section_banner(
        7,
        "REPORT PREVIEW",
        "Offline AI Triage Hints & Sealed Envelope Schemas",
    ));

    let hints: Vec<String> = generate_embedding_hints(snapshot, matrix)
        .into_iter()
        .filter(|h| {
            !h.starts_with("Defense Watcher Telemetry:")
                && !h.starts_with("Platform Integrity Posture:")
        })
        .collect();
    let _ = writeln!(
        out,
        "  Semantic AI / Pocket-Brain Triage Hints ({}):",
        hints.len()
    );
    for hint in hints {
        let _ = writeln!(out, "    • {hint}");
    }

    let _ = writeln!(out, "\n  Cryptographic Export & Intake Schemas:");
    let _ = writeln!(
        out,
        "    • Sealed Binary   : CRTXPQC1 (Hybrid ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM)"
    );
    let _ = writeln!(
        out,
        "    • Custody Seal    : iris.attestation.v1 (*.seal.json)"
    );
    let _ = writeln!(
        out,
        "    • AI RAG Envelope : iris.pocket-brain.snapshot.v2 (use --pocket)"
    );
    let _ = writeln!(
        out,
        "    • Analyst Decode  : cortex --decode <file.dat> [--llm-prompt]"
    );
}

fn append_tab8_custody(
    out: &mut String,
    s: &Styler,
    seal: &crate::exporter::attestation::ForensicCustodySeal,
    tree: &MerkleTree,
) {
    out.push_str(&s.section_banner(
        8,
        "CUSTODY & MERKLE",
        "TPM 2.0 Attestation & Tamper-Evident Merkle Proofs",
    ));

    let _ = writeln!(out, "  Custody Schema  : {}", seal.schema);
    let _ = writeln!(out, "  Timestamp (UTC) : {}", seal.timestamp_utc);
    let _ = writeln!(out, "  Signer Identity : {}", seal.signer_identity);
    let _ = writeln!(
        out,
        "  TPM 2.0 Status  : {}",
        seal.tpm_attestation.status_label()
    );
    if let TpmAttestationStatus::Present(quote) = &seal.tpm_attestation {
        let _ = writeln!(out, "  TPM Version     : {}", quote.tpm_version);
        for pcr in &quote.pcr_values {
            let _ = writeln!(
                out,
                "    PCR[{:02}] ({})  : {}",
                pcr.pcr_index, pcr.algorithm, pcr.digest_hex
            );
        }
    }
    let _ = writeln!(
        out,
        "  Merkle Root     : {}",
        s.paint("1;32", &tree.root_hex())
    );
    let _ = writeln!(
        out,
        "\n  Binary Merkle Inclusion Leaves ({} pillars):",
        tree.leaf_hashes.len()
    );
    for (idx, hash) in tree.leaf_hashes.iter().enumerate() {
        let label = tree
            .leaf_categories
            .get(idx)
            .map(String::as_str)
            .unwrap_or("Unknown");
        let valid = tree
            .generate_proof(idx)
            .map(|p| MerkleTree::verify_proof_raw(&p, hash))
            .unwrap_or(false);
        let status = if valid {
            s.badge("VALID", "1;32")
        } else {
            s.badge("INVALID", "1;31")
        };
        let _ = writeln!(
            out,
            "    [{}] {:<9} {} {}",
            idx + 1,
            label,
            hex_encode(hash),
            status
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rich_snapshot() -> Snapshot {
        Snapshot {
            watchers_summary: "✅ Userland NTDLL Integrity: All critical syscall stubs verified clean (0 inline hooks).\nNo active security monitors or EDR agents detected. Monitoring scrutiny is low.\n✅ Kernel Minifilter Radar: No known EDR/AV filesystem filter drivers registered.\n✅ ETW Ti Scanner: Kernel Threat-Intelligence provider active.".to_string(),
            armor_summary: "[WN11-CC-000090] ℹ️ WDAC Policy audit not applicable on this OS\n[WN11-CC-000075] ℹ️ Credential Guard registry audit not applicable on this OS\n⚠️ UEFI Sensor: DETECTED 1 pre-boot vulnerability finding(s):\n  - [HIGH] UEFI Secure Boot Not Enforced / Legacy BIOS\n✅ HVCI Radar: VBS, Hypervisor-Enforced Code Integrity, and Kernel DMA protections active.\n⚠️ PQC Radar [PQC-CAPABLE (DISABLED)]: OpenSSL < 3.5.0\n[Platform & Driver Integrity]\n✅ Memory Radar: Hardware DEP enforced\n[Platform & Driver Integrity]".to_string(),
            surface_summary: "🌐 Network: 2 active listening ports detected.\n   ↳ Ports: 53, 3389\n✅ ETW NetRadar: Standard network telemetry active.".to_string(),
            vitals_summary: "⏱️ Uptime: 4h 12m\n🧠 Memory: 1.50 GB / 4.00 GB (37.5%)\n🔥 Heavy process: 'cortex' resident 42.00 MB (1.0% of RAM)".to_string(),
            confidence_score: 0.66,
            scrutiny_score: 0.85,
        }
    }

    #[test]
    fn test_comprehensive_report_covers_all_8_tabs_without_redundancy() {
        let snap = sample_rich_snapshot();
        let report = format_comprehensive_report(&snap, "2026-12-15 13:30:00", false);

        for section in [
            "[1/8] OVERVIEW",
            "[2/8] EDR RADAR",
            "[3/8] KERNEL & PQC",
            "[4/8] DISA STIG",
            "[5/8] MITRE ATT&CK",
            "[6/8] PLAYBOOK",
            "[7/8] REPORT PREVIEW",
            "[8/8] CUSTODY & MERKLE",
        ] {
            assert!(
                report.contains(section),
                "Missing section {section} in report"
            );
        }

        // Verify key findings & fixes are present
        assert!(report.contains("CORTEX SECURITY AUDIT REPORT"));
        assert!(report.contains("3389 (RDP) [SENSITIVE]"));
        assert!(report.contains("UEFI Secure Boot"));
        assert!(report.contains("Merkle Root"));
        assert!(report.contains("[VALID]"));

        // Verify repeated noise header is stripped and HVCI isn't duplicated in DISA STIG section
        assert!(!report.contains("[Platform & Driver Integrity]"));
        assert_eq!(
            report
                .matches("HVCI Radar: VBS, Hypervisor-Enforced Code Integrity")
                .count(),
            1,
            "HVCI Radar line should appear exactly once (in [3/8] KERNEL & PQC)"
        );
        // Verify no ANSI escape codes in plain-text mode
        assert!(!report.contains("\x1b["));
    }

    #[test]
    fn test_comprehensive_report_ansi_mode_emits_colors() {
        let snap = sample_rich_snapshot();
        let report = format_comprehensive_report(&snap, "2026-12-15 13:30:00", true);
        assert!(report.contains("\x1b["));
        assert!(report.contains("[8/8] CUSTODY & MERKLE"));
    }

    #[test]
    fn test_comprehensive_report_includes_stig_fixes_and_playbook_directives() {
        let snap = Snapshot {
            watchers_summary: "No active security monitors".to_string(),
            armor_summary: "[Registry Hardening]\nSMBv1: Enabled\nWDigest: Enabled\n[Registry Hardening]\nCredential Guard: Disabled\nPQC-CAPABLE (DISABLED)".to_string(),
            surface_summary: "Ports: 445, 3389".to_string(),
            vitals_summary: "Uptime: 1h 0m".to_string(),
            confidence_score: 0.30,
            scrutiny_score: 0.20,
        };
        let report = format_comprehensive_report(&snap, "2026-12-15 13:35:00", false);
        assert!(report.contains("WN11-CC-000120"));
        assert!(report.contains("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"));
        assert!(report.contains("WN11-CC-000110"));
        assert!(report.contains("UseLogonCredential"));
        assert!(!report.contains("[Registry Hardening]"));
        assert!(report.contains("Verify:"));
    }
}
