use byakko_sentinel_lib::engine::runner::AuditRunner;
use byakko_sentinel_lib::platform::default_platform_provider;
use byakko_sentinel_lib::storage::Database;
use tempfile::TempDir;

#[cfg(target_os = "linux")]
#[test]
fn runs_real_readonly_linux_audit_and_persists_to_sqlite() {
    let runner = AuditRunner::new(default_platform_provider());
    let audit = runner.run_audit(None);

    // Must execute all 7 MVP audit modules on Linux
    assert_eq!(audit.modules.len(), 7);
    assert!(audit.score.score.is_some());
    assert!(audit.score.coverage_percent > 0);
    assert!(!audit.system_info.os_name.is_empty());
    assert!(!audit.system_info.kernel_version.is_empty());

    // Every finding must carry real technical evidence and non-empty fields
    let total_findings: usize = audit.modules.iter().map(|m| m.findings.len()).sum();
    assert!(total_findings >= 7, "expected at least one finding per module");

    for module in &audit.modules {
        for f in &module.findings {
            assert!(!f.rule_id.is_empty());
            assert!(!f.title.is_empty());
            assert!(!f.technical_evidence.is_empty());
            assert!(!f.recommended_action.is_empty());
            assert!(!f.component.is_empty());
        }
    }

    // Persist to temporary SQLite and verify lossless round-trip
    let dir = TempDir::new().expect("temp dir");
    let db = Database::open(dir.path().join("sentinel.db")).expect("open db");
    db.save_audit_run(&audit).expect("save audit");

    let reloaded = db
        .get_audit_run(&audit.id)
        .expect("load audit")
        .expect("audit should exist");

    assert_eq!(reloaded.id, audit.id);
    assert_eq!(reloaded.score.score, audit.score.score);
    assert_eq!(reloaded.modules.len(), audit.modules.len());

    let reloaded_findings: usize = reloaded.modules.iter().map(|m| m.findings.len()).sum();
    assert_eq!(reloaded_findings, total_findings);

    // Print concise summary when run with --nocapture for manual verification
    println!(
        "Real Linux audit complete: score={:?}/100, coverage={}%, findings={} (crit={}, high={}, med={}, low={}, pass={}, inconclusive={})",
        audit.score.score,
        audit.score.coverage_percent,
        total_findings,
        audit.score.critical_count,
        audit.score.high_count,
        audit.score.medium_count,
        audit.score.low_count,
        audit.score.passed_count,
        audit.score.inconclusive_count,
    );
    for module in &audit.modules {
        println!(
            "  [{:?}] status={:?} duration={}ms -> {}",
            module.module, module.status, module.duration_ms, module.summary
        );
        for f in &module.findings {
            println!("      - [{:?}/{:?}] {} ({})", f.severity, f.status, f.title, f.rule_id);
        }
    }
}
