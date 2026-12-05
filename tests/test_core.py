from pathlib import Path
import tempfile
import json

from vulnsage.models import Observation, utc_now, normalize_cve, normalize_cpe, normalize_cwe
from vulnsage.correlate import correlate
from vulnsage.risk import prioritise, determine_ssvc_decision
from vulnsage.scope import normalise_target, ScopeError
from vulnsage.history import compare_snapshots
from vulnsage.integrity import AuditLedger, compute_sha256, compute_merkle_root
from vulnsage.review import record_review, apply_reviews_to_report, VALID_STATUSES
from vulnsage.reporting import build_report, export_printable_html_report, build_executive_summary
from vulnsage.threat_intel import ThreatIntelEngine
from vulnsage.asset_identity import AssetIdentity
from vulnsage.vex import export_openvex, export_csaf_vex, export_defectdojo_findings
from vulnsage.sensitivity import run_weight_sensitivity_test, benchmark_prioritisation_strategies
from vulnsage.evaluation import evaluate_assessment, run_baseline_comparison, simulate_naive_port_merge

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
    assert len(o1.fingerprint) == 64
    assert o1.fingerprint == o2.fingerprint

# B. Risk Prioritisation Tests (SSVC, KEV Floor, LEV, CVSS v4)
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
    assert res["ssvc_action"] == "Act"

def test_kev_priority_floor_prevents_discounting():
    # Single scanner reporting KEV flaw with low confidence multiplier
    res = prioritise(
        cvss=7.0,
        epss=0.2,
        kev=True,
        exposed=False,
        confidence=0.1,  # multiplier = 0.73
        asset_criticality="low",
        source_count=1
    )
    assert res["score"] >= 70.0  # Floor enforced
    assert res["kev_floor_applied"] is True
    assert res["ssvc_action"] in ("Act", "Attend")

def test_lev_and_cvss_v4_support():
    res = prioritise(
        cvss=8.0,
        epss=0.1,
        lev=0.75,  # LEV exceeds EPSS
        kev=False,
        exposed=True,
        cvss_version="4.0"
    )
    assert res["composite_exploit"] == 0.75
    assert res["cvss_version"] == "4.0"
    assert "CVSS v4" in res["cvss_v4_note"]

# C. Asset Identity Resolution Tests
def test_asset_identity_survives_ip_churn():
    host_a = AssetIdentity(
        primary_ip="192.168.1.100",
        hostnames=["srv-app.local"],
        mac_addresses=["00:11:22:33:44:55"],
        cert_fingerprints=["sha256:abc123cert"]
    )
    # DHCP reassigns host to new IP .150
    host_b = AssetIdentity(
        primary_ip="192.168.1.150",
        hostnames=["srv-app.local"],
        mac_addresses=["00:11:22:33:44:55"],
        cert_fingerprints=["sha256:abc123cert"]
    )
    assert host_a.stable_id == host_b.stable_id
    assert host_a.match_confidence(host_b) >= 0.90

# D. Cryptographic Ledger & Merkle Root Tests (RFC 8785)
def test_audit_ledger_rfc8785_and_merkle(tmp_path):
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    ledger.append_event("SCAN_START", "system", {"target": "10.0.0.1"})
    ledger.append_event("SCAN_COMPLETE", "system", {"findings": 5})

    v = ledger.verify_chain()
    assert v["valid"] is True
    assert v["total_blocks"] == 3
    assert len(v["merkle_root"]) == 64

def test_audit_ledger_detects_tampering(tmp_path):
    ledger_file = tmp_path / "ledger.jsonl"
    ledger = AuditLedger(ledger_file)
    ledger.append_event("VULN_LOGGED", "system", {"cve": "CVE-2024-1111"})

    lines = ledger_file.read_text(encoding="utf-8").splitlines()
    tampered_block = json.loads(lines[1])
    tampered_block["data"]["cve"] = "CVE-HACKED-2099"
    lines[1] = json.dumps(tampered_block)
    ledger_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    tampered_ledger = AuditLedger(ledger_file)
    v = tampered_ledger.verify_chain()
    assert v["valid"] is False
    assert v["tampered_index"] == 1

# E. VEX and DefectDojo Interoperability Tests
def test_openvex_and_defectdojo_export():
    sample_rep = {
        "generated_at": "2026-11-29T12:00:00Z",
        "findings": [
            {
                "asset": "192.168.56.101",
                "port": "21",
                "vuln_id": "CVE-2011-2523",
                "title": "vsftpd 2.3.4 Backdoor",
                "analyst_status": "confirmed",
                "risk": {"level": "critical", "score": 95, "ssvc_action": "Act"}
            },
            {
                "asset": "192.168.56.101",
                "port": "80",
                "vuln_id": "CVE-2021-41773",
                "title": "Apache Path Traversal",
                "analyst_status": "false_positive",
                "analyst_review": {"notes": "Compensating WAF rule active; inline mitigation in place."},
                "risk": {"level": "low", "score": 20, "ssvc_action": "Track"}
            }
        ]
    }
    vex = export_openvex(sample_rep)
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert len(vex["statements"]) == 2
    assert vex["statements"][0]["status"] == "affected"
    assert vex["statements"][1]["status"] == "not_affected"
    assert "justification" in vex["statements"][1]

    dd = export_defectdojo_findings(sample_rep)
    assert len(dd) == 2
    assert dd[0]["cve"] == "CVE-2011-2523"
    assert dd[0]["verified"] is True

# F. Baseline Masking Comparison & Adversarial Tests
def test_baseline_masking_comparison_adversarial():
    # 2 distinct vulnerabilities on the same port 21
    obs1 = Observation(asset="192.168.56.101", port="21", title="vsftpd 2.3.4 Backdoor", vuln_id="CVE-2011-2523", source="nmap", evidence="rce", observed_at=utc_now())
    obs2 = Observation(asset="192.168.56.101", port="21", title="Anonymous FTP Allowed", vuln_id="", source="openvas", evidence="config", observed_at=utc_now())

    gt_genuine = [
        {"asset": "192.168.56.101", "port": "21", "vuln_id": "CVE-2011-2523", "title": "vsftpd 2.3.4 Backdoor"},
        {"asset": "192.168.56.101", "port": "21", "vuln_id": "", "title": "Anonymous FTP Allowed"}
    ]

    res = run_baseline_comparison([obs1, obs2], gt_genuine)
    assert "naive_port_service_merge" in res["baselines"]
    assert "vulnsage_confidence_correlation" in res["baselines"]
    # VulnSage separates them, preserving both flaws
    assert res["baselines"]["vulnsage_confidence_correlation"]["masking_rate"] == "0.0%"

# G. Weight-Sensitivity Test
def test_weight_sensitivity_stability():
    findings = [
        {"title": "Flaw A", "cvss": 9.8, "epss": 0.9, "kev": True, "exposed": True, "asset_criticality": "critical"},
        {"title": "Flaw B", "cvss": 4.0, "epss": 0.05, "kev": False, "exposed": False, "asset_criticality": "low"}
    ]
    res = run_weight_sensitivity_test(findings, iterations=20)
    assert res["status"] == "success"
    assert res["mean_spearman_rho"] >= 0.80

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
    assert res["vulnsage_masking_rate"] == "0.0%"

def test_experiments_e1_through_e4_pipeline():
    from vulnsage.experiments.runner import run_all_experiments
    results = run_all_experiments()
    assert "experiments" in results
    
    # E1 check
    e1 = results["experiments"]["E1_masking_benchmark"]
    assert len(e1["strategies"]) == 4
    vulnsage_strat = next(s for s in e1["strategies"] if s["strategy"] == "vulnsage_correlation")
    assert vulnsage_strat["masked_count"] == 0

    # E2 check (Circularity protection verified)
    e2 = results["experiments"]["E2_prospective_prioritisation"]
    assert "Passed" in e2["circularity_protection"]
    assert e2["vulnsage_brier_calibration_score"] <= 0.25

    # E3 check (Kendall Tau >= 0.85)
    e3 = results["experiments"]["E3_sensitivity_ablation"]
    assert e3["mean_kendall_tau"] >= 0.85

    # E4 check (External anchor achieves 100% detection rate)
    e4 = results["experiments"]["E4_integrity_redteam"]
    assert e4["detection_rate_with_external_anchor"] == "100.0%"

def test_uploaded_pdf_and_web_probe_parsing(tmp_path):
    from vulnsage.adapters.pdf_report import parse_security_text, parse_json_report_bytes
    from vulnsage.importer import import_uploaded_report
    from vulnsage.web_probe import parse_target_components

    comp = parse_target_components("https://app.example.com:8443/login")
    assert comp["host"] == "app.example.com"
    assert comp["port"] == "8443"
    assert comp["scheme"] == "https"

    sample_text = (
        "Target: https://app.example.com\n"
        "Finding 1: CVE-2021-41773 Apache Path Traversal CVSS: 9.8 CWE-22 Critical\n"
        "Finding 2: Cross-Site Scripting (XSS) on /search High CWE-79\n"
    )
    obs_list = parse_security_text(sample_text, filename="pentest_report.pdf")
    assert len(obs_list) == 2
    assert obs_list[0].vuln_id == "CVE-2021-41773"
    assert obs_list[0].asset == "app.example.com"
    assert obs_list[1].cwe_id == "CWE-79"

    # Also test real PDF bytes if PyMuPDF is installed
    try:
        import fitz
        doc = fitz.open()
        page = doc.new_page()
        page.insert_text((72, 72), sample_text)
        pdf_bytes = doc.tobytes()
        doc.close()

        upload_out = tmp_path / "pdf_upload"
        res = import_uploaded_report(pdf_bytes, "pentest_report.pdf", output_dir=upload_out)
        assert res["detected_format"] == "pdf"
        assert res["findings_count"] == 2
        assert (upload_out / "latest_report.json").exists()
    except ImportError:
        pass

    json_bytes = json.dumps([{"asset": "api.example.com", "title": "Broken Auth", "severity": "High", "cwe": "CWE-287"}]).encode("utf-8")
    j_obs = parse_json_report_bytes(json_bytes, filename="api.json")
    assert len(j_obs) == 1
    assert j_obs[0].cwe_id == "CWE-287"

def test_attack_paths_copilot_and_remediation_diff(tmp_path):
    from vulnsage.attack_paths import build_attack_paths
    from vulnsage.copilot import build_verification_copilot
    from vulnsage.remediation_diff import build_remediation_certificate, render_certificate_html

    # 1. Build a baseline report with 3 findings on 10.0.0.5 (port + CSP weakness + CVE RCE)
    f_port = Observation(asset="10.0.0.5", title="Open service: http", source="nmap", evidence="80/tcp open", observed_at=utc_now(), port="80", service="tcp/80/http", cvss=0.0)
    f_csp = Observation(asset="10.0.0.5", title="Missing Content-Security-Policy Header", source="zap", evidence="No CSP", observed_at=utc_now(), port="80", service="tcp/80/http", cvss=4.3, cwe_id="CWE-693", exposed=True)
    f_rce = Observation(asset="10.0.0.5", title="Apache Path Traversal & RCE", source="openvas", evidence="Apache 2.4.49", observed_at=utc_now(), vuln_id="CVE-2021-41773", port="80", service="tcp/80/http", cvss=9.8, kev=True, exposed=True)

    g_before = correlate([f_port, f_csp, f_rce])
    rep_before = build_report(g_before, compare_snapshots(None, g_before), {"authorised_by": "QA", "purpose": "Before patch", "targets": ["10.0.0.5"], "asset_criticality": {"10.0.0.5": "high"}}, reports_dir=tmp_path)
    before_path = tmp_path / "before.json"
    before_path.write_text(json.dumps(rep_before), encoding="utf-8")

    # Verify Attack-Path Chaining linked all 3 stages + impact
    assert len(rep_before["attack_paths"]) == 1
    chain = rep_before["attack_paths"][0]
    stages = {n["stage"] for n in chain["nodes"]}
    assert {"entry_surface", "weakness", "exploit", "impact"} <= stages
    assert len(chain["edges"]) >= 3

    # Verify Conflict Resolution Copilot on a conflicting finding
    conflict_finding = {
        "asset": "10.0.0.5",
        "port": "3306",
        "service": "tcp/3306/mysql",
        "title": "MySQL Root Authentication Bypass",
        "relationship": "conflicting_results",
        "conflict_flag": True,
        "risk": {"score": 82.0, "ssvc_action": "Attend"},
        "evidence": [
            {"source": "scanner_a", "title": "MySQL Open", "cvss": 9.8, "evidence": "Unauthenticated"},
            {"source": "scanner_b", "title": "MySQL Protected", "cvss": 1.0, "evidence": "Access denied"},
        ],
    }
    cop = build_verification_copilot(conflict_finding)
    assert cop["mode"] == "conflict_resolution"
    assert cop["needs_attention"] is True
    assert len(cop["conflicting_observations"]) == 2
    assert any("mysql" in c["command"].lower() for c in cop["commands"])

    # 2. Simulate post-patch scan where CVE-2021-41773 is fixed
    g_after = correlate([f_port, f_csp])
    hist_after = compare_snapshots(str(before_path), g_after)
    rep_after = build_report(g_after, hist_after, {"authorised_by": "QA", "purpose": "After patch", "targets": ["10.0.0.5"], "asset_criticality": {"10.0.0.5": "high"}}, reports_dir=tmp_path)

    cert = rep_after["remediation_certificate"]
    assert cert["resolved_count"] == 1
    assert "CVE-2021-41773" in cert["resolved_cves"]
    assert cert["risk_reduction_pct"] > 50.0
    assert len(cert["certificate_sha256"]) == 64
    assert "Risk Reduction Certificate" in render_certificate_html(cert)

    # Verify OpenVEX automatically marks resolved CVE as "fixed"
    vex_after = export_openvex(rep_after)
    fixed_stmts = [s for s in vex_after["statements"] if s["vulnerability"]["name"] == "CVE-2021-41773"]
    assert len(fixed_stmts) == 1
    assert fixed_stmts[0]["status"] == "fixed"


def test_sqlite_multi_app_workspaces(tmp_path):
    from vulnsage.storage import WorkspaceStore
    from vulnsage.importer import import_uploaded_report

    ws_dir = tmp_path / "ws_test"
    store = WorkspaceStore(ws_dir / "vulnsage.db")
    ws_list = store.list_workspaces()
    assert any(w["id"] == "default" for w in ws_list)

    app_a = store.create_workspace("Payments API", target_url="https://pay.example.com", criticality="critical")
    app_b = store.create_workspace("Marketing Site", target_url="https://www.example.com", criticality="low")
    assert app_a["id"] == "payments-api"
    assert app_b["id"] == "marketing-site"

    # Upload scan 1 for App A
    res_a1 = import_uploaded_report(
        json.dumps([
            {"asset": "pay.example.com", "title": "Auth Bypass", "cve": "CVE-2021-41773", "severity": "Critical"},
            {"asset": "pay.example.com", "title": "Missing HSTS", "severity": "Medium"},
        ]).encode("utf-8"),
        "pay_scan1.json",
        output_dir=ws_dir,
        workspace_id=app_a["id"],
    )
    assert res_a1["findings_count"] == 2

    # Upload scan for App B (must NOT resolve App A's findings!)
    res_b1 = import_uploaded_report(
        json.dumps([{"asset": "www.example.com", "title": "Missing CSP", "severity": "Low"}]).encode("utf-8"),
        "mkt_scan1.json",
        output_dir=ws_dir,
        workspace_id=app_b["id"],
    )
    assert res_b1["report"]["summary"]["resolved"] == 0

    # Upload scan 2 for App A with CVE-2021-41773 fixed -> must show 1 resolved in App A only
    res_a2 = import_uploaded_report(
        json.dumps([{"asset": "pay.example.com", "title": "Missing HSTS", "severity": "Medium"}]).encode("utf-8"),
        "pay_scan2.json",
        output_dir=ws_dir,
        workspace_id=app_a["id"],
    )
    assert res_a2["report"]["summary"]["resolved"] == 1
    assert "CVE-2021-41773" in res_a2["report"]["remediation_certificate"]["resolved_cves"]

    hist_a = store.list_history(app_a["id"])
    assert len(hist_a) == 2


def test_enterprise_adapters_gate_ed25519_and_agents(tmp_path):
    from vulnsage.importer import import_uploaded_report
    from vulnsage.storage import WorkspaceStore
    from vulnsage.gate import evaluate_policy_gate
    from vulnsage.agents_hub import get_agent_registry, run_agent_pipeline
    import vulnsage.runner as runner

    out_dir = tmp_path / "ent"

    # 1. SARIF (CodeQL/Semgrep)
    sarif_doc = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Semgrep", "rules": [{"id": "py.sql-inj", "properties": {"tags": ["CWE-89"], "security-severity": "8.8"}}]}},
            "results": [{"ruleId": "py.sql-inj", "level": "error", "message": {"text": "SQL Injection in query"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 42}}}]}],
        }],
    }
    res_sarif = import_uploaded_report(json.dumps(sarif_doc).encode("utf-8"), "code.sarif", output_dir=out_dir, workspace_id="appsec")
    assert res_sarif["detected_format"] == "sarif"
    assert res_sarif["findings_count"] == 1

    # 2. Trivy JSON
    trivy_doc = {
        "ArtifactName": "myapp:latest",
        "Results": [{"Target": "myapp:latest", "Vulnerabilities": [{"VulnerabilityID": "CVE-2014-0160", "PkgName": "openssl", "InstalledVersion": "1.0.1f", "FixedVersion": "1.0.1g", "Severity": "HIGH", "CweIDs": ["CWE-125"]}]}],
    }
    res_trivy = import_uploaded_report(json.dumps(trivy_doc).encode("utf-8"), "trivy.json", output_dir=out_dir, workspace_id="container")
    assert res_trivy["detected_format"] == "trivy-json"
    assert res_trivy["findings_count"] == 1

    # 3. CycloneDX SBOM
    cdx_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"name": "billing-svc"}},
        "vulnerabilities": [{"id": "CVE-2021-41773", "ratings": [{"score": 9.8, "severity": "critical"}], "cwes": [22]}],
    }
    res_cdx = import_uploaded_report(json.dumps(cdx_doc).encode("utf-8"), "sbom.json", output_dir=out_dir, workspace_id="sbom")
    assert res_cdx["detected_format"] == "sbom-json"
    assert res_cdx["findings_count"] == 1

    # 4. Burp XML + Nessus XML
    burp_xml = b"<issues><issue><name>XSS Reflected</name><host>shop.local</host><path>/search</path><severity>High</severity><confidence>Certain</confidence><issueDetail>CWE-79 reflected input</issueDetail></issue></issues>"
    res_burp = import_uploaded_report(burp_xml, "burp.xml", output_dir=out_dir, workspace_id="burp")
    assert res_burp["detected_format"] == "burp-xml"

    nessus_xml = b'<NessusClientData_v2><Report><ReportHost name="10.0.0.9"><ReportItem port="443" svc_name="https" protocol="tcp" severity="3" pluginID="1234" pluginName="OpenSSL Issue"><cve>CVE-2014-0160</cve><cvss3_base_score>7.5</cvss3_base_score><synopsis>TLS flaw</synopsis></ReportItem></ReportHost></Report></NessusClientData_v2>'
    res_nes = import_uploaded_report(nessus_xml, "scan.nessus", output_dir=out_dir, workspace_id="nessus")
    assert res_nes["detected_format"] == "nessus-xml"

    # 5. SQLite EPSS history & NIST LEV
    store = WorkspaceStore(out_dir / "vulnsage.db")
    store.record_epss_observation("CVE-2025-0001", 0.2, observed_date="2026-11-01")
    store.record_epss_observation("CVE-2025-0001", 0.3, observed_date="2026-11-02")
    lev = store.compute_nist_lev("CVE-2025-0001")
    assert abs(lev - 0.44) < 0.001

    # 6. CI/CD Policy Gate (blocks SSVC Act, allows false_positive exemption)
    sample_rep = {
        "findings": [
            {"group_id": "g1", "title": "Critical RCE", "asset": "app", "analyst_status": "unreviewed", "risk": {"score": 92.0, "ssvc_action": "Act"}},
        ]
    }
    g_fail = evaluate_policy_gate(sample_rep)
    assert g_fail["passed"] is False and g_fail["exit_code"] == 1
    sample_rep["findings"][0]["analyst_status"] = "false_positive"
    g_pass = evaluate_policy_gate(sample_rep)
    assert g_pass["passed"] is True and g_pass["exit_code"] == 0

    # 7. Ed25519 Ledger verification
    chain_v = AuditLedger(out_dir / "audit_ledger.jsonl").verify_chain()
    assert chain_v["valid"] is True
    assert chain_v["ed25519_enabled"] is True

    # 8. Red/Blue Agent Registry & Pipeline (mock nmap off for fast test)
    orig_avail = runner.tool_available
    runner.tool_available = lambda _: False
    try:
        reg = get_agent_registry()
        assert any(a["team"] == "RED" for a in reg) and any(a["team"] == "BLUE" for a in reg)
        pipe = run_agent_pipeline("http://127.0.0.1:59998", workspace_id="agent-test", reports_dir=out_dir, confirmed=True)
        assert pipe["status"] == "success"
        assert len(pipe["trace"]) >= 4
    finally:
        runner.tool_available = orig_avail


def test_builtin_zero_install_scanners():
    import socket
    from unittest.mock import patch
    from vulnsage.runner import diagnose_tools
    from vulnsage.web_probe import scan_common_ports_python, discover_asset_surface_python

    diag = diagnose_tools()
    assert diag["vulnsage-tcp-scanner"]["available"] is True
    assert diag["vulnsage-web-probe"]["available"] is True
    assert diag["vulnsage-dns-discovery"]["available"] is True

    class _FakeSock:
        def __init__(self, banner: bytes = b""):
            self._banner = banner
        def settimeout(self, _t): pass
        def recv(self, _n): return self._banner
        def __enter__(self): return self
        def __exit__(self, *args): pass

    def _fake_connect(addr, timeout=0.6):
        host, port = addr
        if port == 22:
            return _FakeSock(b"SSH-2.0-OpenSSH_8.9p1")
        raise ConnectionRefusedError("closed")

    with patch("vulnsage.web_probe.socket.create_connection", side_effect=_fake_connect):
        obs_ports = scan_common_ports_python("127.0.0.1", ports=[22, 80], timeout=0.4)
        assert len(obs_ports) == 1
        assert obs_ports[0].port == "22"
        assert "OpenSSH_8.9p1" in obs_ports[0].evidence
        assert obs_ports[0].source == "vulnsage-tcp-scanner"

    dns_obs = discover_asset_surface_python("localhost")
    assert len(dns_obs) == 1
    assert dns_obs[0].source == "vulnsage-dns-discovery"


def test_nextgen_ai_vapt_cloud_siem_and_rbac(tmp_path):
    from unittest.mock import patch
    from vulnsage.adaptive_vapt import map_finding_to_mitre, run_adaptive_followups, synthesize_ai_vapt_brief
    from vulnsage.adapters.cloud_iac import parse_cloud_iac_bytes
    from vulnsage.importer import import_uploaded_report
    from vulnsage.siem_soar import export_siem_ecs_events, export_siem_cef_lines
    from vulnsage.storage import WorkspaceStore
    from vulnsage.auth import create_api_key, verify_api_token

    # 1. Cloud-Native IaC & IAM Scanner
    k8s_yaml = b"apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: app\n    image: myapp:latest\n    securityContext:\n      privileged: true\n"
    iac_obs = parse_cloud_iac_bytes(k8s_yaml, filename="pod.yaml", default_asset="prod-k8s")
    assert any("Privileged" in o.title for o in iac_obs)

    iam_json = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}).encode("utf-8")
    res_iam = import_uploaded_report(iam_json, "iam_policy.json", output_dir=tmp_path / "cloud", workspace_id="cloud-aws")
    assert res_iam["detected_format"] == "cloud-iam-json"
    assert res_iam["findings_count"] >= 1

    # 2. MITRE ATT&CK Mapping + AI Brief + SIEM ECS/CEF
    rep = res_iam["report"]
    mitre = map_finding_to_mitre(rep["findings"][0])
    assert any(m["technique_id"] == "T1078" for m in mitre)
    brief = synthesize_ai_vapt_brief(rep)
    assert len(brief["narrative"]) > 30
    ecs = export_siem_ecs_events(rep)
    cef = export_siem_cef_lines(rep)
    assert len(ecs) == len(rep["findings"])
    assert cef[0].startswith("CEF:0|VulnSage|")

    # 3. Adaptive Followups with mocked HTTP .env exposure
    class _MockResp:
        def __init__(self, status=200, body=b"DB_PASS=secret123", headers=None):
            self.status = status
            self._body = body
            self.headers = self
            self._hdrs = headers or {}
        def get_all(self, name): return self._hdrs.get(name, [])
        def read(self, n=-1): return self._body[:n] if n > 0 else self._body
        def __enter__(self): return self
        def __exit__(self, *a): pass

    def _mock_urlopen(req, timeout=2.5):
        if req.full_url.endswith("/.env"):
            return _MockResp(200, b"DB_PASS=secret123")
        if req.full_url.endswith("/"):
            return _MockResp(200, b"ok", {"Set-Cookie": ["sid=abc"]})
        raise Exception("404")

    init_obs = [Observation(asset="app.local", title="Open service: http", source="vulnsage-tcp-scanner", evidence="80 open", observed_at=utc_now(), port="80", service="tcp/80/http")]
    with patch("vulnsage.adaptive_vapt.urllib.request.urlopen", side_effect=_mock_urlopen):
        adp_obs, decisions = run_adaptive_followups("http://app.local", init_obs)
        assert any(".env" in o.title for o in adp_obs)
        assert any("Cookie" in o.title for o in adp_obs)
        assert len(decisions) == 1

    # 4. Continuous Schedules & Enterprise RBAC API Keys
    db_file = tmp_path / "cloud" / "vulnsage.db"
    store = WorkspaceStore(db_file)
    sched = store.add_schedule("cloud-aws", "https://app.local", interval_minutes=30)
    assert sched["interval_minutes"] == 30
    assert len(store.list_schedules()) >= 1

    created_key = create_api_key(db_file, label="CI Gate", role="analyst")
    verified = verify_api_token(db_file, created_key["api_key"])
    assert verified is not None and verified["role"] == "analyst"


if __name__ == "__main__":
    t = Path(tempfile.mkdtemp())
    print("Running VulnSage Hardened Test Suite...")
    test_correlation_same_cve_strong_match()
    test_correlation_compatible_vulnerability_possible_match()
    test_correlation_same_service_only_kept_separate()
    test_correlation_conflicting_scanner_results_flagged()
    test_finding_fingerprint_deterministic()
    test_risk_prioritisation_6_factor_breakdown()
    test_kev_priority_floor_prevents_discounting()
    test_lev_and_cvss_v4_support()
    test_asset_identity_survives_ip_churn()
    test_audit_ledger_rfc8785_and_merkle(t)
    test_audit_ledger_detects_tampering(t)
    test_openvex_and_defectdojo_export()
    test_baseline_masking_comparison_adversarial()
    test_weight_sensitivity_stability()
    test_import_scan_reports_end_to_end(t)
    test_evaluation_benchmark_metrics()
    test_experiments_e1_through_e4_pipeline()
    test_uploaded_pdf_and_web_probe_parsing(t)
    test_attack_paths_copilot_and_remediation_diff(t)
    test_sqlite_multi_app_workspaces(t)
    test_enterprise_adapters_gate_ed25519_and_agents(t)
    test_builtin_zero_install_scanners()
    test_nextgen_ai_vapt_cloud_siem_and_rbac(t)
    print("\n[SUCCESS] ALL TEST SUITES PASSED CLEANLY!")
