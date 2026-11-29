from pathlib import Path
import tempfile
import json

from vulnsage.models import Observation, utc_now
from vulnsage.correlate import correlate
from vulnsage.risk import prioritise
from vulnsage.scope import normalise_target, ScopeError
from vulnsage.history import compare_snapshots
from vulnsage.integrity import AuditLedger, compute_sha256
from vulnsage.review import record_review, apply_reviews_to_report, VALID_STATUSES
from vulnsage.reporting import build_report, export_printable_html_report, build_executive_summary
from vulnsage.threat_intel import ThreatIntelEngine

def obs(source="nmap", vuln_id="CVE-2024-1234", service="tcp/443/https", port="443", title="Example issue"):
    return Observation(
        asset="192.0.2.5",
        title=title,
        source=source,
        evidence="sample evidence text",
        observed_at="2026-01-01T00:00:00Z",
        vuln_id=vuln_id,
        service=service,
        port=port,
        cvss=8.0,
        confidence=0.70
    )

# A. Smarter Correlation Tests (Phase 1)
def test_correlation_same_cve_strong_match():
    a = obs("nmap", vuln_id="CVE-2024-1234")
    b = obs("openvas", vuln_id="CVE-2024-1234")
    groups = correlate([a, b])
    assert len(groups) == 1
    assert groups[0]["relationship"] == "strong_match"
    assert groups[0]["source_count"] == 2
    assert len(groups[0]["evidence"]) == 2

def test_correlation_compatible_vulnerability_possible_match():
    a = obs("nmap", vuln_id="", service="tcp/80/http", port="80", title="nginx web server version disclosure")
    b = obs("whatweb", vuln_id="", service="tcp/80/http", port="80", title="nginx server header disclosure")
    groups = correlate([a, b])
    assert len(groups) == 1
    assert groups[0]["relationship"] == "possible_match"
    assert groups[0]["triage"] == "possible-match-review"

def test_correlation_same_service_only_kept_separate():
    a = obs("nmap", vuln_id="CVE-2024-1111", service="tcp/22/ssh", port="22", title="SSH Weak Cipher Supported")
    b = obs("openvas", vuln_id="CVE-2024-2222", service="tcp/22/ssh", port="22", title="SSH Password Auth Permitted")
    groups = correlate([a, b])
    assert len(groups) == 2

def test_correlation_conflicting_scanner_results_flagged():
    a = obs("scanner_a", service="tcp/3306/mysql", port="3306", title="MySQL Root Authentication Bypass")
    a.cvss = 9.8
    a.details = {"product": "mysql", "scanner_conflict": "Scanner A found unauthenticated access"}

    b = obs("scanner_b", service="tcp/3306/mysql", port="3306", title="MySQL Access Denied")
    b.cvss = 1.0
    b.details = {"product": "mariadb"}

    groups = correlate([a, b])
    assert len(groups) == 1
    assert groups[0]["conflict_flag"] is True
    assert groups[0]["triage"] == "flag_for_analyst_review"

def test_finding_fingerprint_deterministic():
    o1 = obs(source="nmap", vuln_id="CVE-2024-9999", port="443")
    o2 = obs(source="openvas", vuln_id="CVE-2024-9999", port="443")
    # Both describe the same underlying flaw on the same asset/service, so fingerprints must match
    assert len(o1.fingerprint) == 64
    assert o1.fingerprint == o2.fingerprint

# B. Risk Prioritisation Tests (6-factor breakdown)
def test_risk_prioritisation_6_factor_breakdown():
    res = prioritise(
        cvss=9.8,
        epss=0.91,
        kev=True,
        exposed=True,
        confidence=0.95,
        asset_criticality="critical",
        source_count=2
    )
    assert res["level"] == "critical"
    assert res["score"] >= 85
    factor_names = [f["factor"] for f in res["factors"]]
    assert "CVSS" in factor_names
    assert "EPSS" in factor_names
    assert "KEV" in factor_names
    assert "Exposure" in factor_names
    assert "Asset Criticality" in factor_names
    assert "Evidence Quality" in factor_names

def test_risk_prioritisation_asset_criticality_impact():
    crit = prioritise(cvss=5.0, epss=0.1, kev=False, exposed=False, confidence=0.7, asset_criticality="critical")
    low = prioritise(cvss=5.0, epss=0.1, kev=False, exposed=False, confidence=0.7, asset_criticality="low")
    assert crit["score"] > low["score"]

# C. Evidence Integrity & Chain-of-Custody Tests
def test_evidence_sha256_and_integrity_verification():
    o = obs()
    assert len(o.evidence_sha256) == 64
    assert o.verify_integrity() is True
    o.evidence = "tampered text!"
    assert o.verify_integrity() is False

def test_audit_ledger_chain_verification(tmp_path):
    ledger_file = tmp_path / "test_ledger.jsonl"
    ledger = AuditLedger(ledger_file)
    ledger.append_event("TEST_EVENT_1", "actor_a", {"key": "val1"})
    ledger.append_event("TEST_EVENT_2", "actor_b", {"key": "val2"})

    ver = ledger.verify_chain()
    assert ver["valid"] is True
    assert ver["total_blocks"] == 3

def test_audit_ledger_detects_tampering(tmp_path):
    ledger_file = tmp_path / "tamper_ledger.jsonl"
    ledger = AuditLedger(ledger_file)
    ledger.append_event("EVENT_1", "actor_a", {"secret": 123})
    ledger.append_event("EVENT_2", "actor_b", {"secret": 456})

    lines = ledger_file.read_text(encoding="utf-8").splitlines()
    corrupted_data = json.loads(lines[1])
    corrupted_data["data"]["secret"] = 999
    lines[1] = json.dumps(corrupted_data, sort_keys=True)
    ledger_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ver = ledger.verify_chain()
    assert ver["valid"] is False

# D. Analyst Verification Workflow Tests
def test_analyst_review_workflow(tmp_path):
    gid = "192.0.2.5|vuln|CVE-2024-1234"
    record = record_review(
        group_id=gid,
        status="confirmed",
        analyst="Analyst-Sarah",
        notes="Confirmed exploit PoC in lab",
        reports_dir=tmp_path
    )
    assert record["status"] == "confirmed"
    assert record["display_status"] == "Confirmed"

    update = record_review(
        group_id=gid,
        status="remediated",
        analyst="DevOps-Bob",
        notes="Patched to v2.0",
        reports_dir=tmp_path
    )
    assert update["status"] == "remediated"
    assert len(update["history"]) == 1

def test_analyst_review_invalid_status_rejection(tmp_path):
    try:
        record_review(
            group_id="test",
            status="invalid_status",
            analyst="Dave",
            reports_dir=tmp_path
        )
        assert False, "Should have raised ValueError"
    except ValueError:
        assert True

# E. Threat Intelligence Integration (Phase 2)
def test_threat_intel_cve_enrichment(tmp_path):
    engine = ThreatIntelEngine(tmp_path / "cache.json")
    intel = engine.query_cve("CVE-2024-9999")
    assert intel["cvss_v3"] == 9.8
    assert intel["kev"]["listed"] is True
    assert intel["epss_score"] > 0.90
    assert len(intel["remediation"]) >= 1

# F. Assessment Intelligence & Risk Trends (Phase 3)
def test_history_risk_trend_analysis(tmp_path):
    prev_file = tmp_path / "old_report.json"
    prev_file.write_text(json.dumps({
        "findings": [{"group_id": "resolved_flaw", "risk": {"score": 80.0}}]
    }))
    current_groups = [{"group_id": "new_flaw", "risk": {"score": 40.0}}]
    hist = compare_snapshots(str(prev_file), current_groups)
    assert "resolved_flaw" in hist["resolved"]
    assert "new_flaw" in hist["new"]
    assert hist["trend_analysis"]["trend_direction"] == "decreasing"  # 80 -> 40 points
    assert hist["trend_analysis"]["remediation_rate_pct"] == 100.0

# G. Professional Reporting & Executive Summary (Phase 4)
def test_executive_summary_and_html_export(tmp_path):
    findings = [{
        "title": "Critical RCE",
        "asset": "10.0.0.1",
        "vuln_id": "CVE-2024-9999",
        "risk": {"score": 92.0, "level": "critical"},
        "threat_intel": {"kev": {"listed": True}, "remediation": ["Patch immediately."]}
    }]
    history = {"trend_analysis": {"trend_direction": "stable"}}
    scope = {"targets": ["10.0.0.1"]}
    exec_sum = build_executive_summary(findings, history, scope)
    assert exec_sum["critical_vulnerabilities"] == 1
    assert exec_sum["actively_exploited_kev"] == 1
    assert "Critical" in exec_sum["overall_posture"]

    # Test HTML export
    rep = {"generated_at": utc_now(), "schema_version": "2.1", "executive_summary": exec_sum, "findings": findings, "scope": scope, "integrity": {}}
    html_path = tmp_path / "report.html"
    export_printable_html_report(rep, html_path)
    assert html_path.exists()
    assert "VulnSage Assessment & Intelligence Report" in html_path.read_text(encoding="utf-8")

# H. End-to-End Importer & Evaluation Benchmark
def test_import_scan_reports_end_to_end(tmp_path):
    from vulnsage.importer import import_scan_reports
    repo_root = Path(__file__).resolve().parent.parent
    nmap_path = repo_root / "examples" / "sample_nmap.xml"
    openvas_path = repo_root / "examples" / "sample_openvas.xml"
    rep = import_scan_reports(
        nmap_path=str(nmap_path),
        openvas_path=str(openvas_path),
        output_dir=tmp_path
    )
    assert len(rep["findings"]) > 0
    assert (tmp_path / "latest_report.json").exists()
    assert (tmp_path / "latest_report.html").exists()

def test_evaluation_benchmark_metrics():
    from vulnsage.evaluation import evaluate_assessment
    sample_rep = {
        "findings": [
            {
                "asset": "192.168.56.101",
                "port": "21",
                "vuln_id": "CVE-2011-2523",
                "title": "vsftpd 2.3.4 Backdoor Execution",
                "evidence": [{"source": "nmap"}, {"source": "openvas"}]
            }
        ]
    }
    gt = {
        "benchmark_target": "Test Lab",
        "genuine_vulnerabilities": [{"asset": "192.168.56.101", "port": "21", "vuln_id": "CVE-2011-2523", "title": "vsftpd 2.3.4 Backdoor Execution"}]
    }
    res = evaluate_assessment(sample_rep, gt)
    assert res["precision"] == 1.0
    assert res["recall"] == 1.0
    assert res["f1_score"] == 1.0
    assert res["zero_vulnerabilities_masked"] is True

if __name__ == "__main__":
    t = Path(tempfile.mkdtemp())
    print("Running VulnSage Roadmap Test Suite (Phases 1-4)...")
    test_correlation_same_cve_strong_match()
    test_correlation_compatible_vulnerability_possible_match()
    test_correlation_same_service_only_kept_separate()
    test_correlation_conflicting_scanner_results_flagged()
    test_finding_fingerprint_deterministic()
    test_risk_prioritisation_6_factor_breakdown()
    test_risk_prioritisation_asset_criticality_impact()
    test_evidence_sha256_and_integrity_verification()
    test_audit_ledger_chain_verification(t)
    test_audit_ledger_detects_tampering(t)
    test_analyst_review_workflow(t)
    test_analyst_review_invalid_status_rejection(t)
    test_threat_intel_cve_enrichment(t)
    test_history_risk_trend_analysis(t)
    test_executive_summary_and_html_export(t)
    test_import_scan_reports_end_to_end(t)
    test_evaluation_benchmark_metrics()
    print("\n[SUCCESS] ALL 17 ROADMAP TESTS PASSED! Multi-scanner import & evaluation verified.")
