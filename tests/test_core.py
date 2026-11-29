from vulnsage.models import Observation
from vulnsage.correlate import correlate
from vulnsage.risk import prioritise
from vulnsage.scope import normalise_target, ScopeError
from vulnsage.history import compare_snapshots
import json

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
    previous.write_text(json.dumps({"groups":[{"group_id":"same"},{"group_id":"gone"}]}))
    result = compare_snapshots(str(previous), [{"group_id":"same"},{"group_id":"new"}])
    assert result == {"new":["new"], "persistent":["same"], "resolved":["gone"]}

if __name__ == "__main__":
    from pathlib import Path
    import tempfile
    test_correlation_merges_same_asset_and_cve()
    test_correlation_does_not_merge_different_assets()
    test_risk_explains_priority()
    test_scope_rejects_wildcard()
    test_history_states(Path(tempfile.mkdtemp()))
    print("All tests passed successfully!")
