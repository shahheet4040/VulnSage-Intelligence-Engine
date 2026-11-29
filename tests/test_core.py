from vulnsage.models import Observation
from vulnsage.correlate import correlate
from vulnsage.risk import prioritise
from vulnsage.scope import normalise_target, ScopeError
from vulnsage.history import compare_snapshots
from vulnsage.adapters.nmap import parse_nmap_xml
from vulnsage.cli import doctor
import json
from pathlib import Path

def obs(source="nmap", vuln_id="CVE-2024-1234"):
    return Observation("192.0.2.5", "Example issue", source, "sample evidence", "2026-01-01T00:00:00Z",
                       vuln_id=vuln_id, cvss=8.0, confidence=.7)

def test_correlation_merges_same_asset_and_cve():
    groups = correlate([obs("nmap"), obs("openvas")])
    assert len(groups) == 1
    assert groups[0]["source_count"] == 2

def test_correlation_does_not_merge_different_assets():
    a, b = obs(), obs()
    b.asset = "192.0.2.6"
    assert len(correlate([a, b])) == 2

def test_risk_explains_priority():
    result = prioritise(9.0, .8, True, True, .9)
    assert result["level"] == "critical"
    assert any("KEV" in x for x in result["reasons"])

def test_scope_rejects_wildcard():
    try:
        normalise_target("*.example.com")
        assert False
    except ScopeError:
        assert True

def test_history_states(tmp_path):
    previous = tmp_path / "old.json"
    previous.write_text(json.dumps({"findings":[{"group_id":"same"},{"group_id":"gone"}]}))
    result = compare_snapshots(str(previous), [{"group_id":"same"},{"group_id":"new"}])
    assert result == {"new":["new"], "persistent":["same"], "resolved":["gone"]}

def test_self_healing_corrupted_snapshot(tmp_path):
    corrupt = tmp_path / "corrupted_latest.json"
    corrupt.write_text("{ this is malformed json !!!", encoding="utf-8")
    result = compare_snapshots(str(corrupt), [{"group_id":"new_item"}])
    assert result["new"] == ["new_item"]
    # Verify that the corrupted file was automatically quarantined
    backups = list(tmp_path.glob("*.corrupt_*"))
    assert len(backups) == 1

def test_nmap_damaged_xml_resilient_recovery(tmp_path):
    damaged = tmp_path / "truncated_nmap.xml"
    # An incomplete XML payload missing closing </nmaprun> tags
    damaged.write_text(
        '<nmaprun><host><address addr="10.0.0.1"/>'
        '<ports><port protocol="tcp" portid="443"><state state="open"/>'
        '<service name="https" product="nginx" version="1.24"/></port>'
        '<!-- truncated suddenly',
        encoding="utf-8"
    )
    recovered = parse_nmap_xml(str(damaged))
    assert len(recovered) == 1
    assert recovered[0].asset == "10.0.0.1"
    assert "443" in recovered[0].service

def test_doctor_health_check(tmp_path):
    exit_code = doctor(reports_dir=str(tmp_path / "reports"), auto_repair=True)
    assert exit_code == 0

if __name__ == "__main__":
    import tempfile
    t = Path(tempfile.mkdtemp())
    test_correlation_merges_same_asset_and_cve()
    test_correlation_does_not_merge_different_assets()
    test_risk_explains_priority()
    test_scope_rejects_wildcard()
    test_history_states(t)
    test_self_healing_corrupted_snapshot(t)
    test_nmap_damaged_xml_resilient_recovery(t)
    test_doctor_health_check(t)
    print("\n[PASS] All 8 unit and self-repair tests passed successfully!")
