use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceControl {
    pub framework: String,
    pub control_id: String,
    pub control_name: String,
    pub status: String, // "PASS" | "WARNING" | "FAIL"
    pub findings_count: usize,
    pub evidence_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub generated_at: String,
    pub target: String,
    pub overall_status: String,
    pub grade: String,
    pub risk_score: u8,
    pub controls: Vec<ComplianceControl>,
}

pub struct ComplianceSummaryInput<'a> {
    pub target: &'a str,
    pub taint_count: usize,
    pub deadlock_count: usize,
    pub slopsquatting_count: usize,
    pub vacuous_test_count: usize,
    pub secret_count: usize,
    pub hot_path_count: usize,
    pub cve_count: usize,
    pub breaking_semver_count: usize,
}

pub fn evaluate_compliance(input: &ComplianceSummaryInput<'_>) -> ComplianceReport {
    let cra_vuln_findings = input.cve_count + input.taint_count;
    let cra_supply_findings = input.slopsquatting_count + input.cve_count;
    let nis2_sec_findings = input.taint_count + input.secret_count + input.hot_path_count;
    let nis2_resilience_findings = input.vacuous_test_count + input.deadlock_count;
    let dora_ops_findings = input.deadlock_count + input.hot_path_count;
    let dora_test_findings = input.vacuous_test_count + input.breaking_semver_count;

    let controls = vec![
        ComplianceControl {
            framework: "EU CRA".to_string(),
            control_id: "Annex I §1(2)(a)".to_string(),
            control_name: "Delivery Without Known Exploitable Vulnerabilities".to_string(),
            status: if cra_vuln_findings == 0 {
                "PASS"
            } else {
                "FAIL"
            }
            .to_string(),
            findings_count: cra_vuln_findings,
            evidence_summary: if cra_vuln_findings == 0 {
                "Zero reachable CVEs or unsanitized taint sinks detected in reviewed changes."
                    .to_string()
            } else {
                format!(
                    "{} taint flow(s) and {} reachable CVE finding(s) require remediation.",
                    input.taint_count, input.cve_count
                )
            },
        },
        ComplianceControl {
            framework: "EU CRA".to_string(),
            control_id: "Annex I §1(2)(f)".to_string(),
            control_name: "Supply-Chain Integrity & Anti-Slopsquatting Guard".to_string(),
            status: if cra_supply_findings == 0 {
                "PASS"
            } else {
                "FAIL"
            }
            .to_string(),
            findings_count: cra_supply_findings,
            evidence_summary: if cra_supply_findings == 0 {
                "All newly introduced packages verified against typosquatting and registry hallucinations.".to_string()
            } else {
                format!(
                    "Detected {} suspicious/hallucinated dependency declaration(s) and {} CVE issue(s).",
                    input.slopsquatting_count, input.cve_count
                )
            },
        },
        ComplianceControl {
            framework: "NIS2".to_string(),
            control_id: "Art. 21(2)(e)".to_string(),
            control_name: "Security in Network & Information Systems Acquisition/Development"
                .to_string(),
            status: if input.taint_count + input.secret_count > 0 {
                "FAIL"
            } else if input.hot_path_count > 0 {
                "WARNING"
            } else {
                "PASS"
            }
            .to_string(),
            findings_count: nis2_sec_findings,
            evidence_summary: if nis2_sec_findings == 0 {
                "No hardcoded credentials, injection sinks, or hot-path exhaustion hazards."
                    .to_string()
            } else {
                format!(
                    "Taint={}, Secrets={}, Hot-Path/Scale={} flagged during static AST audit.",
                    input.taint_count, input.secret_count, input.hot_path_count
                )
            },
        },
        ComplianceControl {
            framework: "NIS2".to_string(),
            control_id: "Art. 21(2)(f)".to_string(),
            control_name: "Cybersecurity Risk Management & Test Effectiveness".to_string(),
            status: if input.deadlock_count > 0 {
                "FAIL"
            } else if input.vacuous_test_count > 0 {
                "WARNING"
            } else {
                "PASS"
            }
            .to_string(),
            findings_count: nis2_resilience_findings,
            evidence_summary: if nis2_resilience_findings == 0 {
                "Concurrency guards clean and no vacuous test assertions detected.".to_string()
            } else {
                format!(
                    "{} concurrency hazard(s) and {} vacuous test assertion(s) detected.",
                    input.deadlock_count, input.vacuous_test_count
                )
            },
        },
        ComplianceControl {
            framework: "DORA".to_string(),
            control_id: "Art. 9 & Art. 10".to_string(),
            control_name: "ICT Operational Resilience & Concurrency Reliability".to_string(),
            status: if input.deadlock_count > 0 {
                "FAIL"
            } else if input.hot_path_count > 0 {
                "WARNING"
            } else {
                "PASS"
            }
            .to_string(),
            findings_count: dora_ops_findings,
            evidence_summary: if dora_ops_findings == 0 {
                "Zero lock-order inversions, sync-mutex-across-.await hazards, or loop OOM risks."
                    .to_string()
            } else {
                format!(
                    "Detected {} async/deadlock hazard(s) and {} hot-path performance warning(s).",
                    input.deadlock_count, input.hot_path_count
                )
            },
        },
        ComplianceControl {
            framework: "DORA".to_string(),
            control_id: "Art. 25".to_string(),
            control_name: "Digital Operational Resilience Testing & Contract Stability".to_string(),
            status: if input.vacuous_test_count > 0 || input.breaking_semver_count > 0 {
                "WARNING"
            } else {
                "PASS"
            }
            .to_string(),
            findings_count: dora_test_findings,
            evidence_summary: if dora_test_findings == 0 {
                "Tests validate real behavior and public API contracts preserve SemVer compatibility.".to_string()
            } else {
                format!(
                    "{} vacuous test(s) and {} breaking API change(s) flagged.",
                    input.vacuous_test_count, input.breaking_semver_count
                )
            },
        },
    ];

    let critical_weight =
        (input.taint_count + input.secret_count + input.slopsquatting_count + input.cve_count) * 3;
    let medium_weight = input.deadlock_count * 2
        + input.vacuous_test_count
        + input.hot_path_count
        + input.breaking_semver_count;
    let risk_score = (critical_weight + medium_weight).min(10) as u8;

    let any_fail = controls.iter().any(|c| c.status == "FAIL");
    let any_warn = controls.iter().any(|c| c.status == "WARNING");

    let overall_status = if any_fail {
        "NON_COMPLIANT".to_string()
    } else if any_warn {
        "NEEDS_REVIEW".to_string()
    } else {
        "COMPLIANT".to_string()
    };

    let grade = match risk_score {
        0 => "A+",
        1..=2 => "A",
        3..=4 => "B",
        5..=7 => "C",
        _ => "D",
    }
    .to_string();

    ComplianceReport {
        generated_at: chrono::Utc::now().to_rfc3339(),
        target: input.target.to_string(),
        overall_status,
        grade,
        risk_score,
        controls,
    }
}

pub fn render_compliance_html(report: &ComplianceReport) -> String {
    let mut rows = String::new();
    for c in &report.controls {
        let badge_cls = match c.status.as_str() {
            "PASS" => "background:#064e3b;color:#34d399;border:1px solid #10b981;",
            "WARNING" => "background:#451a03;color:#fbbf24;border:1px solid #f59e0b;",
            _ => "background:#4c0519;color:#fb7185;border:1px solid #f43f5e;",
        };
        rows.push_str(&format!(
            "<tr><td><strong>{}</strong><br><small>{}</small></td><td>{}</td><td><span style=\"padding:3px 8px;border-radius:999px;font-size:11px;font-weight:700;{}\">{}</span></td><td style=\"text-align:center;\">{}</td><td>{}</td></tr>",
            c.framework, c.control_id, c.control_name, badge_cls, c.status, c.findings_count, c.evidence_summary
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Altanix EU Compliance Report (CRA / NIS2 / DORA) — {target}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#020617; color:#e2e8f0; margin:0; padding:32px; }}
  .wrap {{ max-width:960px; margin:0 auto; background:#0f172a; border:1px solid #1e293b; border-radius:16px; padding:28px; }}
  h1 {{ margin:0 0 6px; font-size:22px; color:#fff; }}
  .meta {{ color:#94a3b8; font-size:12px; margin-bottom:20px; }}
  .kpi {{ display:flex; gap:16px; margin-bottom:24px; flex-wrap:wrap; }}
  .card {{ background:#020617; border:1px solid #1e293b; border-radius:12px; padding:12px 18px; min-width:160px; }}
  .card .lbl {{ font-size:11px; color:#94a3b8; text-transform:uppercase; }}
  .card .val {{ font-size:22px; font-weight:800; color:#22d3ee; margin-top:4px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:12px 10px; border-bottom:1px solid #1e293b; vertical-align:top; }}
  th {{ color:#94a3b8; font-size:11px; text-transform:uppercase; }}
  .btn {{ background:#06b6d4; color:#020617; border:none; border-radius:8px; padding:8px 14px; font-weight:700; cursor:pointer; float:right; }}
  @media print {{ body {{ background:#fff; color:#0f172a; }} .wrap {{ border:none; background:#fff; }} .btn {{ display:none; }} }}
</style>
</head>
<body>
<div class="wrap">
  <button class="btn" onclick="window.print()">Print / Save PDF</button>
  <h1>Altanix EU Regulatory Evidence Report (CRA / NIS2 / DORA)</h1>
  <div class="meta">Target: <strong>{target}</strong> | Generated: {generated_at}</div>
  <div class="kpi">
    <div class="card"><div class="lbl">Compliance Status</div><div class="val">{status}</div></div>
    <div class="card"><div class="lbl">Security Grade</div><div class="val">{grade}</div></div>
    <div class="card"><div class="lbl">Risk Score</div><div class="val">{risk}/10</div></div>
  </div>
  <table>
    <thead><tr><th>Control</th><th>Requirement</th><th>Status</th><th>Findings</th><th>Verification Evidence</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>
</body>
</html>"#,
        target = report.target,
        generated_at = report.generated_at,
        status = report.overall_status,
        grade = report.grade,
        risk = report.risk_score,
        rows = rows,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_eu_compliance_mapping_cra_nis2_dora() {
        let clean = evaluate_compliance(&ComplianceSummaryInput {
            target: "acme/core",
            taint_count: 0,
            deadlock_count: 0,
            slopsquatting_count: 0,
            vacuous_test_count: 0,
            secret_count: 0,
            hot_path_count: 0,
            cve_count: 0,
            breaking_semver_count: 0,
        });
        assert_eq!(clean.overall_status, "COMPLIANT");
        assert_eq!(clean.grade, "A+");
        assert_eq!(clean.controls.len(), 6);
        assert!(clean.controls.iter().all(|c| c.status == "PASS"));

        let dirty = evaluate_compliance(&ComplianceSummaryInput {
            target: "acme/risky",
            taint_count: 1,
            deadlock_count: 1,
            slopsquatting_count: 1,
            vacuous_test_count: 1,
            secret_count: 0,
            hot_path_count: 0,
            cve_count: 0,
            breaking_semver_count: 0,
        });
        assert_eq!(dirty.overall_status, "NON_COMPLIANT");
        assert!(dirty.risk_score >= 8);
        let html = render_compliance_html(&dirty);
        assert!(html.contains("EU CRA") && html.contains("NIS2") && html.contains("DORA"));
    }
}
