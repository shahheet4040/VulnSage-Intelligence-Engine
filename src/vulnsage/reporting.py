import json
from pathlib import Path
from datetime import datetime, timezone
from typing import Any
from .risk import prioritise
from .review import apply_reviews_to_report
from .integrity import AuditLedger
from .threat_intel import ThreatIntelEngine
from .attack_paths import build_attack_paths
from .copilot import build_verification_copilot
from .remediation_diff import build_remediation_certificate
from .adaptive_vapt import map_finding_to_mitre, synthesize_ai_vapt_brief

def build_executive_summary(findings: list[dict[str, Any]], history: dict[str, Any], scope: dict[str, Any]) -> dict[str, Any]:
    """Phase 4 Executive Summary for C-suite and security leadership."""
    crit_count = sum(1 for f in findings if f.get("risk", {}).get("level") == "critical")
    high_count = sum(1 for f in findings if f.get("risk", {}).get("level") == "high")
    kev_count = sum(1 for f in findings if f.get("threat_intel", {}).get("kev", {}).get("listed") or any(e.get("kev") for e in f.get("evidence", [])))
    total_findings = len(findings)

    # Posture rating
    if crit_count > 0 or kev_count > 0:
        posture = "Critical - Immediate Intervention Required"
        posture_badge = "CRITICAL_EXPOSURE"
    elif high_count > 0:
        posture = "Elevated - Action Recommended"
        posture_badge = "ELEVATED_RISK"
    elif total_findings > 0:
        posture = "Moderate - Standard Patch Cycle"
        posture_badge = "MODERATE"
    else:
        posture = "Secure - Baseline Maintained"
        posture_badge = "HEALTHY"

    # Action recommendations
    recommendations = []
    if kev_count > 0:
        recommendations.append(f"Remediate {kev_count} CISA KEV actively-exploited vulnerability(ies) within 24 hours.")
    if crit_count > 0:
        recommendations.append(f"Prioritise patching for {crit_count} critical exposure(s) (CVSS >= 9.0 or elevated EPSS).")
    recommendations.append("Enforce least-privilege network segmentation on discovered public ports.")
    recommendations.append("Verify evidence chain of custody before closing remediation tickets.")

    return {
        "overall_posture": posture,
        "posture_badge": posture_badge,
        "total_targets_assessed": len(scope.get("targets", [])),
        "total_correlated_findings": total_findings,
        "critical_vulnerabilities": crit_count,
        "high_vulnerabilities": high_count,
        "actively_exploited_kev": kev_count,
        "remediation_velocity": history.get("trend_analysis", {}),
        "strategic_recommendations": recommendations
    }

def export_printable_html_report(report: dict[str, Any], output_path: Path | str) -> Path:
    """Generate a clean, printable HTML report with print-to-PDF styles."""
    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)

    exec_sum = report.get("executive_summary", {})
    findings = report.get("findings", [])
    scope = report.get("scope", {})
    integrity = report.get("integrity", {})

    findings_html = ""
    for idx, f in enumerate(findings, 1):
        risk = f.get("risk", {})
        threat = f.get("threat_intel", {})
        remeds = threat.get("remediation", ["Apply vendor updates."])

        findings_html += f"""
        <div class="finding-block">
          <div class="finding-title">
            <span class="pill badge-{risk.get('level', 'low')}">{risk.get('score', 0)}/100 {risk.get('level', '').upper()}</span>
            #{idx} {f.get('title')}
          </div>
          <table class="meta-table">
            <tr>
              <td><strong>Target Asset:</strong> {f.get('asset')}</td>
              <td><strong>CVE / Identifier:</strong> {f.get('vuln_id') or 'N/A'}</td>
              <td><strong>Relationship:</strong> {f.get('relationship')}</td>
            </tr>
            <tr>
              <td><strong>Triage Status:</strong> {f.get('analyst_display', 'Unreviewed')}</td>
              <td><strong>Sources:</strong> {', '.join(f.get('sources', []))}</td>
              <td><strong>Evidence Quality:</strong> {int(f.get('confidence_indicator', 0.5)*100)}%</td>
            </tr>
          </table>
          <div class="section-sub">Remediation Guidance</div>
          <ul class="remed-list">
            {''.join(f'<li>{r}</li>' for r in remeds)}
          </ul>
        </div>
        """

    html = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>VulnSage Assessment Report - {scope.get('authorised_by', 'Security')}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 40px; color: #1e293b; line-height: 1.5; }}
    h1, h2, h3 {{ color: #0f172a; margin-top: 0; }}
    .header {{ border-bottom: 2px solid #06b6d4; padding-bottom: 16px; margin-bottom: 24px; }}
    .meta-box {{ background: #f8fafc; border: 1px solid #e2e8f0; padding: 16px; border-radius: 8px; margin-bottom: 24px; }}
    .pill {{ display: inline-block; padding: 3px 8px; border-radius: 4px; font-weight: bold; font-size: 11px; }}
    .badge-critical {{ background: #fee2e2; color: #991b1b; }}
    .badge-high {{ background: #ffedd5; color: #9a3412; }}
    .badge-medium {{ background: #fef3c7; color: #92400e; }}
    .badge-low {{ background: #dcfce7; color: #166534; }}
    .finding-block {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px; margin-bottom: 16px; page-break-inside: avoid; }}
    .finding-title {{ font-size: 16px; font-weight: bold; margin-bottom: 10px; }}
    .meta-table {{ width: 100%; font-size: 12px; margin-bottom: 10px; border-collapse: collapse; }}
    .meta-table td {{ padding: 4px 8px; border-bottom: 1px solid #f1f5f9; }}
    .section-sub {{ font-size: 12px; font-weight: bold; text-transform: uppercase; color: #64748b; margin-top: 8px; }}
    .remed-list {{ margin: 4px 0 0 20px; font-size: 13px; color: #334155; }}
    @media print {{ body {{ margin: 20px; }} .finding-block {{ page-break-inside: avoid; }} }}
  </style>
</head>
<body>
  <div class="header">
    <h1>VulnSage Assessment & Intelligence Report</h1>
    <p>Generated on {report.get('generated_at')} | Schema v{report.get('schema_version')}</p>
  </div>

  <div class="meta-box">
    <h3>Executive Summary</h3>
    <p><strong>Security Posture:</strong> {exec_sum.get('overall_posture')}</p>
    <p><strong>Targets Assessed:</strong> {', '.join(scope.get('targets', []))}</p>
    <p><strong>Total Findings:</strong> {exec_sum.get('total_correlated_findings')} ({exec_sum.get('critical_vulnerabilities')} Critical, {exec_sum.get('high_vulnerabilities')} High, {exec_sum.get('actively_exploited_kev')} Active KEV Exploits)</p>
    <h4>Strategic Action Items:</h4>
    <ul>
      {''.join(f'<li>{a}</li>' for a in exec_sum.get('strategic_recommendations', []))}
    </ul>
  </div>

  <h2>Technical Findings & Remediation</h2>
  {findings_html}

  <div style="margin-top: 32px; padding: 14px; background: #f1f5f9; border-radius: 6px; font-size: 11px; color: #64748b;">
    <strong>Chain of Custody Statement:</strong> Total observations verified: {integrity.get('total_observations', 0)} |
    Tamper check: {'PASSED' if integrity.get('chain_of_custody_verified') else 'DISCREPANCY DETECTED'} |
    Append-only ledger enforced.
  </div>
</body>
</html>
"""
    p.write_text(html, encoding="utf-8")
    return p

def build_report(
    groups: list[dict[str, Any]],
    history: dict[str, Any],
    scope: dict[str, Any],
    reports_dir: Path | str = "reports"
) -> dict[str, Any]:
    findings = []
    total_observations = 0
    tampered_observations = 0

    target_criticality_map = scope.get("asset_criticality", {})
    threat_engine = ThreatIntelEngine(Path(reports_dir) / "threat_intel_cache.json")

    # Step 1: Enrich groups with threat intelligence first
    enriched_groups = threat_engine.enrich_findings(groups)

    for group in enriched_groups:
        evidence = group.get("evidence", [])
        total_observations += len(evidence)

        for ev in evidence:
            if not ev.get("integrity_verified", True):
                tampered_observations += 1

        intel = group.get("threat_intel", {})
        cvss = max([x.get("cvss", 0) for x in evidence] + [intel.get("cvss_v3", 0)], default=0.0)
        epss = max([x.get("epss", 0) for x in evidence] + [intel.get("epss_score", 0)], default=0.0)
        lev = max([x.get("lev", 0) for x in evidence] + [intel.get("lev_score", 0)], default=0.0)
        kev = any(x.get("kev", False) for x in evidence) or intel.get("kev", {}).get("listed", False)
        exposed = any(x.get("exposed", False) for x in evidence)

        asset = group.get("asset", "")
        asset_crit = target_criticality_map.get(
            asset,
            next((x.get("asset_criticality") for x in evidence if x.get("asset_criticality")), "medium")
        )

        risk = prioritise(
            cvss=cvss,
            epss=epss,
            lev=lev,
            kev=kev,
            exposed=exposed,
            confidence=group.get("confidence_indicator", 0.5),
            asset_criticality=asset_crit,
            source_count=group.get("source_count", 1)
        )
        findings.append({**group, "risk": risk, "asset_criticality": asset_crit})

    findings.sort(key=lambda x: x["risk"]["score"], reverse=True)

    # Refresh trend_analysis using newly computed risk scores
    trend = history.get("trend_analysis")
    if isinstance(trend, dict):
        cur_risk_sum = round(sum(float(f.get("risk", {}).get("score", 0.0)) for f in findings), 1)
        prev_risk_sum = float(trend.get("previous_total_risk", 0.0))
        risk_delta = round(cur_risk_sum - prev_risk_sum, 1)
        trend["current_total_risk"] = cur_risk_sum
        trend["risk_delta"] = risk_delta
        trend["trend_direction"] = "increasing" if risk_delta > 5.0 else "decreasing" if risk_delta < -5.0 else "stable"

    # Build Phase 4 Executive Summary
    exec_summary = build_executive_summary(findings, history, scope)

    # Build Attack-Path Chaining Context Graphs
    attack_paths = build_attack_paths(findings)

    report = {
        "product": "VulnSage",
        "schema_version": "2.2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": {
            "authorised_by": scope.get("authorised_by", ""),
            "purpose": scope.get("purpose", ""),
            "targets": scope.get("targets", [])
        },
        "executive_summary": exec_summary,
        "integrity": {
            "total_observations": total_observations,
            "tampered_observations": tampered_observations,
            "chain_of_custody_verified": tampered_observations == 0
        },
        "summary": {
            "findings": len(findings),
            "new": len(history.get("new", [])),
            "persistent": len(history.get("persistent", [])),
            "resolved": len(history.get("resolved", [])),
            "attack_chains": len(attack_paths)
        },
        "history": history,
        "attack_paths": attack_paths,
        "findings": findings
    }

    report = apply_reviews_to_report(report, reports_dir=reports_dir)

    # Attach Conflict Resolution Copilot & MITRE ATT&CK mapping after review state is applied
    for f in report.get("findings", []):
        f["verification_copilot"] = build_verification_copilot(f)
        f["mitre_attack"] = map_finding_to_mitre(f)

    report["ai_vapt_brief"] = synthesize_ai_vapt_brief(report)

    # Build Before vs. After Risk Reduction Certificate tied to AuditLedger
    try:
        ledger_info = AuditLedger(Path(reports_dir) / "audit_ledger.jsonl").verify_chain()
    except Exception:
        ledger_info = {}
    report["remediation_certificate"] = build_remediation_certificate(report, ledger_status=ledger_info)
    return report

def write_report(report: dict[str, Any], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Generate print-ready HTML export alongside JSON
    html_export = p.with_suffix(".html")
    export_printable_html_report(report, html_export)

    # Record event in append-only cryptographic audit ledger
    try:
        ledger = AuditLedger(p.parent / "audit_ledger.jsonl")
        ledger.append_event(
            event_type="REPORT_GENERATED",
            actor="vulnsage-engine",
            data={
                "report_file": p.name,
                "html_export": html_export.name,
                "findings_count": report.get("summary", {}).get("findings", 0),
                "generated_at": report.get("generated_at")
            }
        )
        cert = report.get("remediation_certificate")
        if cert and cert.get("resolved_count", 0) > 0 and p.name == "latest_report.json":
            ledger.append_event(
                event_type="REMEDIATION_CERTIFICATE_ISSUED",
                actor="vulnsage-engine",
                data={
                    "certificate_id": cert.get("certificate_id"),
                    "certificate_sha256": cert.get("certificate_sha256"),
                    "resolved_count": cert.get("resolved_count"),
                    "risk_reduction_pct": cert.get("risk_reduction_pct"),
                }
            )
    except Exception:
        pass
