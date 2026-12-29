use crate::models::{AuditRun, FindingStatus, ModuleExecutionStatus, Severity};
use std::fmt::Write;

/// Escapes all HTML-special characters to prevent XSS from crafted system values
/// (hostnames, process names, desktop autostart entries, etc.).
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn severity_badge_class(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "badge-danger",
        Severity::Medium => "badge-warn",
        Severity::Low => "badge-info",
        Severity::Informational => "badge-neutral",
    }
}

fn status_badge_class(status: FindingStatus) -> &'static str {
    match status {
        FindingStatus::Fail => "badge-danger",
        FindingStatus::Warn => "badge-warn",
        FindingStatus::Pass => "badge-pass",
        FindingStatus::Inconclusive => "badge-accent",
    }
}

fn module_status_badge_class(status: ModuleExecutionStatus) -> &'static str {
    match status {
        ModuleExecutionStatus::Completed => "badge-pass",
        ModuleExecutionStatus::Partial => "badge-warn",
        ModuleExecutionStatus::Unavailable => "badge-neutral",
        ModuleExecutionStatus::Error => "badge-danger",
    }
}

/// Generates a completely self-contained, offline, print-friendly HTML report
/// with zero external assets, scripts, or CDN links.
pub fn render_html_report(audit: &AuditRun) -> String {
    let exported_at = chrono::Utc::now().to_rfc3339();
    let score_display = audit
        .score
        .score
        .map(|s| format!("{s} / {}", audit.score.max_score))
        .unwrap_or_else(|| "N/A".to_string());

    let mut html = String::with_capacity(16 * 1024);

    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>BYAKKO SENTINEL — Security Audit Report ({host})</title>
<style>
  :root {{
    --bg: #0b0f14;
    --surface: #121a24;
    --elevated: #0e141b;
    --border: #1f2d3d;
    --text: #e6edf3;
    --muted: #94a3b8;
    --subtle: #64748b;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 32px 24px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Ubuntu, Cantarell, sans-serif;
    line-height: 1.5;
    font-size: 14px;
  }}
  .container {{ max-width: 1040px; margin: 0 auto; }}
  header {{
    border-bottom: 1px solid var(--border);
    padding-bottom: 20px;
    margin-bottom: 24px;
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    flex-wrap: wrap;
    gap: 16px;
  }}
  .brand {{ font-size: 12px; letter-spacing: 0.16em; font-weight: 700; color: #60a5fa; }}
  h1 {{ margin: 6px 0 0; font-size: 24px; font-weight: 600; }}
  .meta {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: var(--muted); text-align: right; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
    margin-bottom: 16px;
  }}
  .kpi-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
  .kpi-value {{ font-size: 26px; font-weight: 600; margin-top: 6px; font-variant-numeric: tabular-nums; }}
  .kv-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  .kv-table td {{ padding: 6px 8px; border-bottom: 1px solid var(--border); }}
  .kv-table td:first-child {{ color: var(--muted); width: 220px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
  .module-header {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 10px; }}
  .module-title {{ font-size: 16px; font-weight: 600; margin: 0; }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 5px;
    font-size: 11px;
    font-weight: 600;
    border: 1px solid transparent;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }}
  .badge-danger {{ background: rgba(239,68,68,0.14); color: #f87171; border-color: rgba(239,68,68,0.3); }}
  .badge-warn {{ background: rgba(245,158,11,0.14); color: #fbbf24; border-color: rgba(245,158,11,0.3); }}
  .badge-info {{ background: rgba(59,130,246,0.14); color: #60a5fa; border-color: rgba(59,130,246,0.3); }}
  .badge-pass {{ background: rgba(16,185,129,0.14); color: #34d399; border-color: rgba(16,185,129,0.3); }}
  .badge-accent {{ background: rgba(99,102,241,0.14); color: #a5b4fc; border-color: rgba(99,102,241,0.3); }}
  .badge-neutral {{ background: #17212e; color: #94a3b8; border-color: #263548; }}
  .finding {{
    background: var(--elevated);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px;
    margin-top: 12px;
  }}
  .finding-title {{ font-size: 14px; font-weight: 600; margin: 8px 0 4px; }}
  .finding-desc {{ color: var(--muted); margin: 0 0 10px; font-size: 13px; }}
  .two-col {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; margin-bottom: 10px; }}
  .box {{ background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-size: 12px; }}
  .box-label {{ font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--subtle); margin-bottom: 4px; font-weight: 600; }}
  pre {{
    margin: 6px 0 0;
    padding: 10px;
    background: #070a0e;
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-word;
    font-size: 11.5px;
    color: #cbd5e1;
  }}
  .limitations {{
    background: rgba(245,158,11,0.08);
    border: 1px solid rgba(245,158,11,0.28);
    border-radius: 6px;
    padding: 10px 12px;
    font-size: 12px;
    color: #fde68a;
    margin: 8px 0;
  }}
  footer {{ margin-top: 32px; padding-top: 16px; border-top: 1px solid var(--border); font-size: 12px; color: var(--subtle); }}
  @media print {{
    body {{ background: #ffffff; color: #111827; padding: 0; }}
    .card, .finding, .box {{ background: #ffffff; border-color: #d1d5db; break-inside: avoid; }}
    pre {{ background: #f8fafc; color: #1e293b; border-color: #cbd5e1; }}
    .finding-desc, .meta, .kpi-label, .kv-table td:first-child {{ color: #4b5563; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <div class="brand">BYAKKO SENTINEL · UNDERSTAND. DETECT. PROTECT.</div>
      <h1>Local Security Audit Report</h1>
    </div>
    <div class="meta">
      <div>Audit ID: {audit_id}</div>
      <div>Completed: {completed_at}</div>
      <div>Exported: {exported_at}</div>
    </div>
  </header>

  <section class="grid">
    <div class="card">
      <div class="kpi-label">Security Score</div>
      <div class="kpi-value">{score_display}</div>
    </div>
    <div class="card">
      <div class="kpi-label">Check Coverage</div>
      <div class="kpi-value">{coverage}%</div>
    </div>
    <div class="card">
      <div class="kpi-label">Critical / High</div>
      <div class="kpi-value">{crit_high}</div>
    </div>
    <div class="card">
      <div class="kpi-label">Medium / Low</div>
      <div class="kpi-value">{med_low}</div>
    </div>
    <div class="card">
      <div class="kpi-label">Passed / Inconclusive</div>
      <div class="kpi-value">{passed} / {inconclusive}</div>
    </div>
  </section>

  <section class="card">
    <h2 class="module-title" style="margin-bottom: 10px;">Host Environment</h2>
    <table class="kv-table">
      <tr><td>Operating System</td><td>{os_name} ({os_version})</td></tr>
      <tr><td>Kernel</td><td class="mono">{kernel}</td></tr>
      <tr><td>Architecture</td><td class="mono">{arch}</td></tr>
      <tr><td>Hostname</td><td class="mono">{host}</td></tr>
      <tr><td>Execution Context</td><td class="mono">{user} ({priv})</td></tr>
      <tr><td>Audit Duration</td><td class="mono">{duration_ms} ms</td></tr>
      <tr><td>Application Version</td><td class="mono">Byakko Sentinel v{app_version}</td></tr>
    </table>
  </section>
"#,
        host = escape_html(&audit.system_info.hostname),
        audit_id = escape_html(&audit.id),
        completed_at = escape_html(&audit.completed_at),
        exported_at = escape_html(&exported_at),
        score_display = escape_html(&score_display),
        coverage = audit.score.coverage_percent,
        crit_high = audit.score.critical_count + audit.score.high_count,
        med_low = audit.score.medium_count + audit.score.low_count,
        passed = audit.score.passed_count,
        inconclusive = audit.score.inconclusive_count,
        os_name = escape_html(&audit.system_info.os_name),
        os_version = escape_html(&audit.system_info.os_version),
        kernel = escape_html(&audit.system_info.kernel_version),
        arch = escape_html(&audit.system_info.architecture),
        user = escape_html(&audit.system_info.current_user),
        priv = if audit.system_info.is_privileged {
            "elevated privileges"
        } else {
            "standard user (read-only)"
        },
        duration_ms = audit.duration_ms,
        app_version = escape_html(&audit.app_version),
    );

    for module in &audit.modules {
        let _ = write!(
            html,
            r#"  <section class="card">
    <div class="module-header">
      <h2 class="module-title">{mod_name}</h2>
      <div>
        <span class="badge {mod_cls}">{mod_status:?}</span>
        <span class="mono" style="margin-left: 8px; color: #64748b;">{duration} ms</span>
      </div>
    </div>
    <p class="finding-desc">{summary}</p>
"#,
            mod_name = escape_html(module.module.as_str()),
            mod_cls = module_status_badge_class(module.status),
            mod_status = module.status,
            duration = module.duration_ms,
            summary = escape_html(&module.summary),
        );

        if !module.limitations.is_empty() {
            html.push_str(r#"    <div class="limitations"><strong>Scope limitations:</strong><ul style="margin:6px 0 0 18px;padding:0;">"#);
            for lim in &module.limitations {
                let _ = write!(html, "<li>{}</li>", escape_html(lim));
            }
            html.push_str("</ul></div>\n");
        }

        for f in &module.findings {
            let elev_badge = if f.requires_elevation {
                r#" <span class="badge badge-accent">Elevation needed for full check</span>"#
            } else {
                ""
            };
            let _ = write!(
                html,
                r#"    <article class="finding">
      <div>
        <span class="badge {sev_cls}">{sev:?}</span>
        <span class="badge {st_cls}">{st:?}</span>{elev}
        <span class="mono" style="margin-left: 8px; color: #64748b;">{rule_id} · {component}</span>
      </div>
      <div class="finding-title">{title}</div>
      <p class="finding-desc">{desc}</p>
      <div class="two-col">
        <div class="box">
          <div class="box-label">Potential Impact</div>
          <div>{impact}</div>
        </div>
        <div class="box">
          <div class="box-label">Recommended Action</div>
          <div>{action}</div>
        </div>
      </div>
      <div class="box-label">Technical Evidence</div>
      <pre>{evidence}</pre>
    </article>
"#,
                sev_cls = severity_badge_class(f.severity),
                sev = f.severity,
                st_cls = status_badge_class(f.status),
                st = f.status,
                elev = elev_badge,
                rule_id = escape_html(&f.rule_id),
                component = escape_html(&f.component),
                title = escape_html(&f.title),
                desc = escape_html(&f.description),
                impact = escape_html(&f.potential_impact),
                action = escape_html(&f.recommended_action),
                evidence = escape_html(&f.technical_evidence),
            );
        }

        html.push_str("  </section>\n");
    }

    html.push_str(
        r#"  <footer>
    Generated locally by BYAKKO SENTINEL. All checks were performed strictly read-only without external network transmission.
  </footer>
</div>
</body>
</html>
"#,
    );

    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Finding, ModuleId, ModuleResult, ScoreBreakdown, SystemInfo};
    use serde_json::json;

    #[test]
    fn escapes_html_and_prevents_xss_in_evidence_and_hostname() {
        let payload = r#"<script>alert("xss")</script> & 'quoted'"#;
        let audit = AuditRun {
            id: "audit-html-1".to_string(),
            started_at: "2026-12-22T12:00:00Z".to_string(),
            completed_at: "2026-12-22T12:00:01Z".to_string(),
            duration_ms: 100,
            app_version: "0.1.0".to_string(),
            system_info: SystemInfo {
                os_family: "linux".to_string(),
                os_name: "Ubuntu 26.04.1 LTS".to_string(),
                os_version: "26.04".to_string(),
                kernel_version: "7.0.0".to_string(),
                architecture: "x86_64".to_string(),
                hostname: payload.to_string(),
                current_user: "tester".to_string(),
                is_privileged: false,
                supported_for_audit: true,
            },
            score: ScoreBreakdown {
                score: Some(75),
                max_score: 100,
                coverage_percent: 100,
                critical_count: 0,
                high_count: 1,
                medium_count: 0,
                low_count: 0,
                info_count: 0,
                passed_count: 0,
                inconclusive_count: 0,
                accepted_count: 0,
            },
            modules: vec![ModuleResult {
                module: ModuleId::Startup,
                status: ModuleExecutionStatus::Completed,
                duration_ms: 5,
                summary: "Checked startup".to_string(),
                limitations: vec![],
                findings: vec![Finding {
                    id: "f-xss".to_string(),
                    rule_id: "STARTUP_TEST".to_string(),
                    module: ModuleId::Startup,
                    severity: Severity::Low,
                    status: FindingStatus::Warn,
                    title: "Entry with script".to_string(),
                    description: "Desc".to_string(),
                    technical_evidence: payload.to_string(),
                    potential_impact: "Impact".to_string(),
                    recommended_action: "Action".to_string(),
                    component: "autostart".to_string(),
                    requires_elevation: false,
                    params: json!({}),
                }],
            }],
        };

        let html = render_html_report(&audit);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
        assert!(html.contains("&#x27;quoted&#x27;"));
        assert!(html.contains("BYAKKO SENTINEL"));
    }
}
