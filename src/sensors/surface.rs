//! # Attack Surface & Exposure Sensor
//!
//! This module implements the `SurfaceSensor`, responsible for auditing the Windows host's
//! attack surface. In alignment with the portable, zero-install design, it utilizes non-invasive WMI
//! queries to gather security posture data without leaving a heavy footprint or requiring
//! complex installations.
//!
//! ### Zero-Footprint Rationale
//! Local administrators and UAC stay on WMI and the registry. Listening TCP ports are
//! read with `GetExtendedTcpTable` (IP Helper). WMI `MSFT_NetTCPConnection` remains a
//! fallback when the IP Helper call is unavailable.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
#[cfg(windows)]
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use crate::utils::wmi_helper::WmiConnection;
use async_trait::async_trait;

/// A sensor dedicated to evaluating the attack surface of the Windows host.
///
/// The `SurfaceSensor` audits critical security configurations including:
/// - Local Administrator group membership.
/// - User Account Control (UAC) status.
/// - Active network listening ports.
#[derive(Default)]
pub struct SurfaceSensor;

impl SurfaceSensor {
    /// Creates a new instance of the `SurfaceSensor`.
    pub fn new() -> Self {
        Self
    }
}

/// True only when a `Name="..."` token is exactly `Administrators`.
pub(crate) fn group_is_local_administrators(group_component: &str) -> bool {
    quoted_name_tokens(group_component).contains(&"Administrators")
}

fn quoted_name_tokens(value: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = value;
    let marker = "Name=\"";
    while let Some(start) = rest.find(marker) {
        let after = &rest[start + marker.len()..];
        let Some(end) = after.find('"') else {
            break;
        };
        names.push(&after[..end]);
        rest = &after[end + 1..];
    }
    names
}

/// Account names from local Administrators rows.
/// `Err` means rows came back and none of them yielded a name.
pub(crate) fn local_admin_accounts(
    rows: &[std::collections::HashMap<String, String>],
) -> Result<Vec<String>, ()> {
    let mut names = Vec::new();
    let mut saw_admin_row = false;
    for row in rows {
        let group = row.get("GroupComponent").map(String::as_str).unwrap_or("");
        if !group_is_local_administrators(group) {
            continue;
        }
        saw_admin_row = true;
        let Some(part) = row.get("PartComponent") else {
            continue;
        };
        if let Some(name) = quoted_name_tokens(part).last()
            && !name.is_empty()
        {
            names.push(name.to_string());
        }
    }
    if saw_admin_row && names.is_empty() {
        return Err(());
    }
    names.sort();
    names.dedup();
    Ok(names)
}

fn admin_findings(members: Result<Vec<String>, ()>) -> (Vec<String>, f32) {
    match members {
        Ok(names) => {
            let mut findings = vec![format!(
                "👥 Privileged Users: {} accounts in Local Admins",
                names.len()
            )];
            let mut risk = 0.0;
            if !names.is_empty() {
                findings.push(format!("   ↳ {}", names.join(", ")));
            }
            if names.len() > 3 {
                findings.push(
                    "   ⚠️ Warning: High number of Local Administrators detected.".to_string(),
                );
                risk += 0.3;
            }
            (findings, risk)
        }
        Err(()) => (
            vec![
                "⚠️ Local Administrators: rows returned but account names did not parse"
                    .to_string(),
            ],
            0.0,
        ),
    }
}

fn port_findings(ports: &[u16]) -> (Vec<String>, f32) {
    let mut findings = vec![format!(
        "🌐 Network: {} active listening ports detected.",
        ports.len()
    )];
    if !ports.is_empty() {
        let rendered: Vec<String> = ports.iter().map(|port| port.to_string()).collect();
        findings.push(format!("   ↳ Ports: {}", rendered.join(", ")));
    }
    let risk = if ports.len() > 10 {
        findings.push(
            "   ⚠️ High Exposure: Many services are listening for network traffic.".to_string(),
        );
        0.2
    } else {
        0.0
    };
    (findings, risk)
}

#[async_trait]
impl Sensor for SurfaceSensor {
    /// Returns the human-readable name of the sensor.
    fn name(&self) -> &'static str {
        "Attack Surface & Exposure"
    }

    /// Returns a brief description of the sensor's auditing capabilities.
    fn description(&self) -> &'static str {
        "Audits listening ports, UAC configuration, and Local Admin membership."
    }

    /// Executes the attack surface scan asynchronously.
    ///
    /// Risk is added only for a weakness this scan actually observed.
    /// A scan that collected nothing scores 0. An unread control is not a clean host.
    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            let mut findings = Vec::new();
            let mut risk_points: f32 = 0.0;
            let mut observed: u32 = 0;

            // 1. Audit Local Administrators. The group token must be exactly Administrators.
            if let Ok(wmi) = WmiConnection::new("ROOT\\CIMV2") {
                let user_query = "SELECT GroupComponent, PartComponent FROM Win32_GroupUser";

                if let Ok(users) = wmi.query(user_query) {
                    let members = local_admin_accounts(&users);
                    let (lines, risk) = admin_findings(members);
                    observed += 1;
                    risk_points += risk;
                    findings.extend(lines);
                }
            }

            // 2. Check User Account Control (UAC) Status
            // Query direct Registry API (zero-footprint, avoids WMI proxy issues)
            #[cfg(windows)]
            {
                match read_hklm_dword(
                    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                    "EnableLUA",
                ) {
                    DwordRead::Value(1) => {
                        observed += 1;
                        findings.push("✅ UAC: Enabled (Limits automated privilege escalation)".to_string());
                    }
                    DwordRead::Value(0) => {
                        observed += 1;
                        findings.push("🚨 UAC: DISABLED (Extreme Risk - One-click compromise possible)".to_string());
                        risk_points += 0.5;
                    }
                    DwordRead::Value(_) => {
                        observed += 1;
                        findings.push("⚠️ UAC: EnableLUA was read and is neither enabled nor explicitly off".to_string());
                    }
                    DwordRead::Missing => {
                        observed += 1;
                        findings.push("⚠️ UAC: EnableLUA is not set; not verified".to_string());
                    }
                    DwordRead::AccessDenied | DwordRead::WrongType | DwordRead::Unsupported => {
                        findings.push("⚠️ UAC: not read".to_string());
                    }
                }
            }

            // 3. Identify active TCP listeners.
            // Prefer IP Helper. Fall back to StandardCimv2 only when that call fails.
            let listener_ports = match listening_tcp_ports() {
                Ok(ports) => Some(ports),
                Err(_) => listening_tcp_ports_wmi(),
            };
            if let Some(ports) = listener_ports {
                observed += 1;
                let (lines, risk) = port_findings(&ports);
                risk_points += risk;
                findings.extend(lines);
            }

            // No completed check is an unknown surface, not a clean one.
            let (summary, status_weight) = if observed == 0 {
                (
                    "Surface scan incomplete. Ensure the 'MSFT_NetTCPConnection' class is accessible.".to_string(),
                    0.0,
                )
            } else {
                (findings.join("\n"), (1.0_f32 - risk_points).max(0.0))
            };

            SensorResult {
                category: SensorCategory::Surface,
                summary,
                status_weight,
                scored: true,
            }
        }).await.unwrap_or_else(|_| {
            SensorResult::new(SensorCategory::Surface, "Internal engine error: Task aborted during surface scan.")
        })
    }
}

/// Union of IPv4 and IPv6 listener ports. The exposure rule uses this list.
pub(crate) fn merge_listener_ports(ipv4: Vec<u16>, ipv6: Vec<u16>) -> Vec<u16> {
    let mut ports = ipv4;
    ports.extend(ipv6);
    ports.sort_unstable();
    ports.dedup();
    ports
}

#[cfg(windows)]
fn ports_from_owner_table(
    buf: &[u8],
    row_size: usize,
    port_offset: usize,
) -> Result<Vec<u16>, String> {
    if buf.len() < 4 {
        return Err("TCP table header truncated".to_string());
    }
    let count = u32::from_ne_bytes(buf[..4].try_into().unwrap()) as usize;
    let needed = 4 + count * row_size;
    if buf.len() < needed {
        return Err("TCP table smaller than declared row count".to_string());
    }
    let mut ports = Vec::with_capacity(count);
    for index in 0..count {
        let start = 4 + index * row_size + port_offset;
        let raw = u32::from_ne_bytes(buf[start..start + 4].try_into().unwrap());
        let port = tcp_port_from_table_field(raw);
        if port != 0 {
            ports.push(port);
        }
    }
    Ok(ports)
}

/// Low 16 bits of `dwLocalPort` are a network-order TCP port. The high half is unused.
#[cfg(any(windows, test))]
fn tcp_port_from_table_field(dw_local_port: u32) -> u16 {
    u16::from_be((dw_local_port & 0xFFFF) as u16)
}

/// Listening TCP ports from the IPv4 and IPv6 owner tables, merged.
#[cfg(windows)]
fn listening_tcp_ports() -> Result<Vec<u16>, String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    };

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;

    let v4 = listener_table(AF_INET, std::mem::size_of::<MIB_TCPROW_OWNER_PID>(), 8);
    let v6 = listener_table(AF_INET6, std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>(), 20);
    match (v4, v6) {
        (Err(ipv4), Err(ipv6)) => Err(format!("{ipv4}; {ipv6}")),
        (Ok(ipv4), Ok(ipv6)) => Ok(merge_listener_ports(ipv4, ipv6)),
        (Ok(ipv4), Err(_)) => Ok(merge_listener_ports(ipv4, Vec::new())),
        (Err(_), Ok(ipv6)) => Ok(merge_listener_ports(Vec::new(), ipv6)),
    }
}

#[cfg(windows)]
fn listener_table(family: u32, row_size: usize, port_offset: usize) -> Result<Vec<u16>, String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, TCP_TABLE_OWNER_PID_LISTENER,
    };

    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    unsafe {
        let mut size = 0u32;
        let probe = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            family,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if probe != ERROR_INSUFFICIENT_BUFFER && probe != NO_ERROR {
            return Err(format!("GetExtendedTcpTable size probe failed: {probe}"));
        }
        if size == 0 {
            return Ok(Vec::new());
        }

        let mut buf = vec![0u8; size as usize];
        let status = GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            family,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if status != NO_ERROR {
            return Err(format!("GetExtendedTcpTable failed: {status}"));
        }
        ports_from_owner_table(&buf, row_size, port_offset)
    }
}

#[cfg(not(windows))]
pub(crate) fn parse_proc_net_tcp_listeners(content: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in content.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let _sl = cols.next();
        let Some(local_addr) = cols.next() else {
            continue;
        };
        let _rem_addr = cols.next();
        let Some(state) = cols.next() else {
            continue;
        };
        // State 0A = TCP_LISTEN in Linux /proc/net/tcp{,6}
        if !state.eq_ignore_ascii_case("0A") {
            continue;
        }
        if let Some((_, hex_port)) = local_addr.rsplit_once(':')
            && let Ok(port) = u16::from_str_radix(hex_port, 16)
            && port != 0
        {
            ports.push(port);
        }
    }
    ports
}

#[cfg(not(windows))]
fn listening_tcp_ports() -> Result<Vec<u16>, String> {
    let v4 = std::fs::read_to_string("/proc/net/tcp").map(|c| parse_proc_net_tcp_listeners(&c));
    let v6 = std::fs::read_to_string("/proc/net/tcp6").map(|c| parse_proc_net_tcp_listeners(&c));
    match (v4, v6) {
        (Ok(a), Ok(b)) => Ok(merge_listener_ports(a, b)),
        (Ok(a), Err(_)) => Ok(merge_listener_ports(a, Vec::new())),
        (Err(_), Ok(b)) => Ok(merge_listener_ports(Vec::new(), b)),
        (Err(e), Err(_)) => Err(format!("Unable to read /proc/net/tcp{{,6}}: {e}")),
    }
}

fn listening_tcp_ports_wmi() -> Option<Vec<u16>> {
    let wmi = WmiConnection::new("ROOT\\StandardCimv2").ok()?;
    let listeners = wmi
        .query("SELECT LocalPort FROM MSFT_NetTCPConnection WHERE State = 2")
        .ok()?;
    Some(ports_from_rows(&listeners))
}

fn ports_from_rows(listeners: &[std::collections::HashMap<String, String>]) -> Vec<u16> {
    let mut ports: Vec<u16> = listeners
        .iter()
        .filter_map(|res| res.get("LocalPort")?.parse::<u16>().ok())
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_surface_sensor_scan_no_data() {
        let sensor = SurfaceSensor::new();
        let result = sensor.scan().await;

        assert_eq!(result.category, SensorCategory::Surface);
        #[cfg(target_os = "linux")]
        {
            assert!(
                result.summary.contains("active listening ports detected")
                    || result.summary.contains("Surface scan incomplete")
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn test_parse_proc_net_tcp_listeners() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12346 1
   2: 0100007F:C350 0100007F:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 12347 1
";
        let ports = parse_proc_net_tcp_listeners(sample);
        assert_eq!(ports, vec![22, 8080]);
    }

    #[test]
    fn local_admins_ignore_longer_group_names_and_duplicate_rows() {
        use std::collections::HashMap;
        let row = |group: &str, part: &str| {
            let mut map = HashMap::new();
            map.insert("GroupComponent".to_string(), group.to_string());
            map.insert("PartComponent".to_string(), part.to_string());
            map
        };
        let rows = vec![
            row(
                r#"\\HOST\root\cimv2:Win32_Group.Domain="HOST",Name="Administrators""#,
                r#"\\HOST\root\cimv2:Win32_UserAccount.Domain="HOST",Name="Alice""#,
            ),
            row(
                r#"\\HOST\root\cimv2:Win32_Group.Domain="HOST",Name="Administrators""#,
                r#"\\HOST\root\cimv2:Win32_UserAccount.Domain="HOST",Name="Alice""#,
            ),
            row(
                r#"\\HOST\root\cimv2:Win32_Group.Domain="HOST",Name="Hyper-V Administrators""#,
                r#"\\HOST\root\cimv2:Win32_UserAccount.Domain="HOST",Name="Bob""#,
            ),
        ];
        let names = local_admin_accounts(&rows).unwrap();
        assert_eq!(names, vec!["Alice".to_string()]);
        assert!(!group_is_local_administrators(
            r#"Name="Hyper-V Administrators""#
        ));

        let unparsed = vec![row(r#"Name="Administrators""#, "not-a-binding")];
        assert!(local_admin_accounts(&unparsed).is_err());
    }

    #[test]
    fn ipv4_and_ipv6_listeners_merge_before_the_exposure_rule() {
        let merged = merge_listener_ports(vec![443, 80], vec![443, 8443]);
        assert_eq!(merged, vec![80, 443, 8443]);
        assert!(merged.len() < 10);

        let mut wide = merge_listener_ports((1..=8).collect(), (9..=12).collect());
        assert!(wide.len() > 10);
        wide.sort();
        assert_eq!(wide.len(), 12);
        let (quiet, quiet_risk) = port_findings(&[80, 443]);
        assert!(quiet[1].contains("80, 443"));
        assert_eq!(quiet_risk, 0.0);
        let (loud, loud_risk) = port_findings(&(1..=12).collect::<Vec<_>>());
        assert!(loud.iter().any(|line| line.contains("High Exposure")));
        assert_eq!(loud_risk, 0.2);
        let (none, _) = port_findings(&[]);
        assert_eq!(none.len(), 1);

        let (few, few_risk) = admin_findings(Ok(vec!["Alice".to_string()]));
        assert!(few[1].contains("Alice"));
        assert_eq!(few_risk, 0.0);
        let crowded = (0..4).map(|index| format!("User{index}")).collect();
        let (many, many_risk) = admin_findings(Ok(crowded));
        assert!(many.iter().any(|line| line.contains("High number")));
        assert_eq!(many_risk, 0.3);
        assert!(admin_findings(Err(())).0[0].contains("did not parse"));

        let mut good = std::collections::HashMap::new();
        good.insert("LocalPort".to_string(), "443".to_string());
        let mut again = std::collections::HashMap::new();
        again.insert("LocalPort".to_string(), "443".to_string());
        let mut bad = std::collections::HashMap::new();
        bad.insert("LocalPort".to_string(), "nope".to_string());
        assert_eq!(ports_from_rows(&[good, again, bad]), vec![443]);
        assert!(quoted_name_tokens("Name=\"Alice").is_empty());
    }

    #[test]
    fn test_tcp_port_network_order() {
        // dwLocalPort keeps the port in the low 16 bits, network byte order.
        assert_eq!(tcp_port_from_table_field(0x5000), 80);
        assert_eq!(tcp_port_from_table_field(0xBB01), 443);
        assert_eq!(tcp_port_from_table_field(0), 0);
    }
}
