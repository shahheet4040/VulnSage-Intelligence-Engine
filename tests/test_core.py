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
from vulnsage.reporting import build_report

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

# A. Smarter Correlation Tests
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
    # Two totally distinct vulnerabilities on the same service must NOT be merged
    a = obs("nmap", vuln_id="CVE-2024-1111", service="tcp/22/ssh", port="22", title="SSH Weak Cipher Supported")
    b = obs("openvas", vuln_id="CVE-2024-2222", service="tcp/22/ssh", port="22", title="SSH Password Auth Permitted")
    groups = correlate([a, b])
    assert len(groups) == 2  # Kept separate!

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
    # Verify factor breakdown exists and contains all required factors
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
    # If evidence text is tampered with:
    o.evidence = "tampered text!"
    assert o.verify_integrity() is False

def test_audit_ledger_chain_verification(tmp_path):
    ledger_file = tmp_path / "test_ledger.jsonl"
    ledger = AuditLedger(ledger_file)
    ledger.append_event("TEST_EVENT_1", "actor_a", {"key": "val1"})
    ledger.append_event("TEST_EVENT_2", "actor_b", {"key": "val2"})

    ver = ledger.verify_chain()
    assert ver["valid"] is True
    assert ver["total_blocks"] == 3  # Genesis + 2 events

def test_audit_ledger_detects_tampering(tmp_path):
    ledger_file = tmp_path / "tamper_ledger.jsonl"
    ledger = AuditLedger(ledger_file)
    ledger.append_event("EVENT_1", "actor_a", {"secret": 123})
    ledger.append_event("EVENT_2", "actor_b", {"secret": 456})

    # Tamper with the ledger file directly
    lines = ledger_file.read_text(encoding="utf-8").splitlines()
    corrupted_data = json.loads(lines[1])
    corrupted_data["data"]["secret"] = 999  # Unauthorized modification!
    lines[1] = json.dumps(corrupted_data, sort_keys=True)
    ledger_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ver = ledger.verify_chain()
    assert ver["valid"] is False
    assert "Payload altered" in ver["error"] or "Block hash invalid" in ver["error"]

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
    assert record["analyst"] == "Analyst-Sarah"

    # Test status change history
    update = record_review(
        group_id=gid,
        status="remediated",
        analyst="DevOps-Bob",
        notes="Patched to v2.0",
        reports_dir=tmp_path
    )
    assert update["status"] == "remediated"
    assert len(update["history"]) == 1
    assert update["history"][0]["status"] == "confirmed"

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

def test_scope_validation():
    try:
        normalise_target("*.example.com")
        assert False
    except ScopeError:
        assert True

if __name__ == "__main__":
    t = Path(tempfile.mkdtemp())
    print("Running VulnSage Comprehensive Test Suite...")
    test_correlation_same_cve_strong_match()
    test_correlation_compatible_vulnerability_possible_match()
    test_correlation_same_service_only_kept_separate()
    test_correlation_conflicting_scanner_results_flagged()
    test_risk_prioritisation_6_factor_breakdown()
    test_risk_prioritisation_asset_criticality_impact()
    test_evidence_sha256_and_integrity_verification()
    test_audit_ledger_chain_verification(t)
    test_audit_ledger_detects_tampering(t)
    test_analyst_review_workflow(t)
    test_scope_validation()
    print("\n[SUCCESS] ALL 11 TESTS PASSED! Correlation, Risk, Integrity & Analyst Review verified.")
