//! # DISA STIG / Defense-Grade Posture Suite
//!
//! Deep system posture auditing conforming to Department of Defense (DoD)
//! DISA STIG (Security Technical Implementation Guides) and CISA hardening baselines.
//!
//! ### Core STIG Modules:
//! - **Credential Guard:** VSM / Isolated LSA (`LsaIso.exe`) and UEFI lock enforcement (`WN11-CC-000075`).
//! - **Exploit Mitigation:** Hardware CET Shadow Stacks, system-wide ASLR/DEP, and mitigation policies.
//! - **WDAC Engine:** Windows Defender Application Control, active `.cip` code integrity policies, and UMCI.

pub mod credential_guard;
pub mod exploit_mitigation;
pub mod wdac;

pub use credential_guard::CredentialGuardSensor;
pub use exploit_mitigation::ExploitMitigationSensor;
pub use wdac::WdacSensor;

/// DISA STIG Severity Category
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StigSeverity {
    /// High severity (CAT I) - Vulnerability directly allows unauthorized root/admin access or credential dumping.
    Cat1,
    /// Medium severity (CAT II) - Vulnerability compromises defense-in-depth or circumvents security controls.
    Cat2,
    /// Low severity (CAT III) - Vulnerability degrades system auditability or introduces minor attack surface.
    Cat3,
}

impl StigSeverity {
    /// Multiplier weight for STIG compliance score calculation.
    pub fn weight_multiplier(&self) -> f32 {
        match self {
            StigSeverity::Cat1 => 3.0,
            StigSeverity::Cat2 => 2.0,
            StigSeverity::Cat3 => 1.0,
        }
    }
}

/// A structured DISA STIG compliance benchmark finding.
#[derive(Debug, Clone, PartialEq)]
pub struct StigFinding {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub severity: StigSeverity,
    pub passed: bool,
    pub details: String,
    pub scored: bool,
}

impl StigFinding {
    pub fn new(
        rule_id: &'static str,
        title: &'static str,
        severity: StigSeverity,
        passed: bool,
        details: String,
        scored: bool,
    ) -> Self {
        Self {
            rule_id,
            title,
            severity,
            passed,
            details,
            scored,
        }
    }
}

/// Calculates aggregate STIG score (0.0 to 1.0) and whether the suite was applicable on this host.
pub fn calculate_stig_score(findings: &[StigFinding]) -> (f32, bool) {
    let active_findings: Vec<&StigFinding> = findings.iter().filter(|f| f.scored).collect();
    if active_findings.is_empty() {
        return (0.0, false);
    }

    let mut total_possible_weight = 0.0f32;
    let mut earned_weight = 0.0f32;

    for finding in &active_findings {
        let weight = finding.severity.weight_multiplier();
        total_possible_weight += weight;
        if finding.passed {
            earned_weight += weight;
        }
    }

    if total_possible_weight <= 0.0 {
        (0.0, false)
    } else {
        let score = (earned_weight / total_possible_weight).clamp(0.0, 1.0);
        (score, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stig_severity_weights() {
        assert_eq!(StigSeverity::Cat1.weight_multiplier(), 3.0);
        assert_eq!(StigSeverity::Cat2.weight_multiplier(), 2.0);
        assert_eq!(StigSeverity::Cat3.weight_multiplier(), 1.0);
    }

    #[test]
    fn test_calculate_stig_score_all_passed() {
        let findings = vec![
            StigFinding::new(
                "WN11-CC-000075",
                "Credential Guard",
                StigSeverity::Cat1,
                true,
                "OK".into(),
                true,
            ),
            StigFinding::new(
                "WN11-CC-000080",
                "CET Shadow Stacks",
                StigSeverity::Cat2,
                true,
                "OK".into(),
                true,
            ),
        ];
        let (score, scored) = calculate_stig_score(&findings);
        assert!(scored);
        assert!((score - 1.0).abs() < f32::EPSILON);
    }

    #[test]
    fn test_calculate_stig_score_cat1_failure() {
        let findings = vec![
            StigFinding::new(
                "WN11-CC-000075",
                "Credential Guard",
                StigSeverity::Cat1,
                false,
                "Failed".into(),
                true,
            ), // weight 3.0, 0 earned
            StigFinding::new(
                "WN11-CC-000080",
                "CET Shadow Stacks",
                StigSeverity::Cat2,
                true,
                "OK".into(),
                true,
            ), // weight 2.0, 2 earned
        ];
        let (score, scored) = calculate_stig_score(&findings);
        assert!(scored);
        // earned: 2.0 / total: 5.0 = 0.40
        assert!((score - 0.40).abs() < 0.01);
    }

    #[test]
    fn test_calculate_stig_score_unscored_host() {
        let findings = vec![StigFinding::new(
            "WN11-CC-000075",
            "Credential Guard",
            StigSeverity::Cat1,
            false,
            "N/A".into(),
            false,
        )];
        let (score, scored) = calculate_stig_score(&findings);
        assert!(!scored);
        assert_eq!(score, 0.0);
    }
}
