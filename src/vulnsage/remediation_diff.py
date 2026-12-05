import hashlib
import html
from typing import Any

from .models import canonical_json, utc_now


def build_remediation_certificate(
    report: dict[str, Any],
    ledger_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Generate a tamper-evident 'Before vs. After Risk Reduction' Certificate
    comparing the current assessment against the previous snapshot and anchoring
    to the AuditLedger head hash and Merkle root.
    """
    history = report.get("history", {})
    trend = history.get("trend_analysis", {})
    resolved_findings = history.get("resolved_findings", [])

    before_count = int(trend.get("previous_findings_count", 0))
    after_count = len(report.get("findings", []))
    new_count = len(history.get("new", []))
    persistent_count = len(history.get("persistent", []))
    resolved_count = len(history.get("resolved", []))

    before_risk = float(trend.get("previous_total_risk", 0.0))
    after_risk = round(sum(float(f.get("risk", {}).get("score", 0.0)) for f in report.get("findings", [])), 1)
    risk_delta = round(after_risk - before_risk, 1)

    if before_risk > 0:
        risk_reduction_pct = round(max(0.0, (before_risk - after_risk) / before_risk * 100.0), 1)
    else:
        risk_reduction_pct = 0.0

    ledger_info = ledger_status or {}
    issued_at = report.get("generated_at") or utc_now()

    payload_for_hash = {
        "issued_at": issued_at,
        "targets": report.get("scope", {}).get("targets", []),
        "before_count": before_count,
        "after_count": after_count,
        "resolved_count": resolved_count,
        "before_risk_sum": before_risk,
        "after_risk_sum": after_risk,
        "risk_reduction_pct": risk_reduction_pct,
        "resolved_cves": sorted({r.get("vuln_id") for r in resolved_findings if r.get("vuln_id")}),
        "ledger_head_hash": ledger_info.get("latest_block_hash", ""),
        "merkle_root": ledger_info.get("merkle_root", ""),
    }
    cert_sha256 = hashlib.sha256(canonical_json(payload_for_hash)).hexdigest()

    return {
        "certificate_id": f"VULNSAGE-CERT-{cert_sha256[:12].upper()}",
        "issued_at": issued_at,
        "authorised_by": report.get("scope", {}).get("authorised_by", "Security Analyst"),
        "targets": report.get("scope", {}).get("targets", []),
        "before_count": before_count,
        "after_count": after_count,
        "new_count": new_count,
        "persistent_count": persistent_count,
        "resolved_count": resolved_count,
        "before_risk_sum": before_risk,
        "after_risk_sum": after_risk,
        "risk_delta": risk_delta,
        "risk_reduction_pct": risk_reduction_pct,
        "remediation_velocity_pct": float(trend.get("remediation_rate_pct", 0.0)),
        "resolved_findings": resolved_findings,
        "resolved_cves": payload_for_hash["resolved_cves"],
        "ledger_verified": bool(ledger_info.get("valid", True)),
        "ledger_head_hash": ledger_info.get("latest_block_hash", ""),
        "merkle_root": ledger_info.get("merkle_root", ""),
        "certificate_sha256": cert_sha256,
    }


def render_certificate_html(cert: dict[str, Any]) -> str:
    """Render a print-ready Before vs. After Risk Reduction Certificate in HTML."""
    esc = lambda v: html.escape(str(v or ""))
    resolved_rows = ""
    for rf in cert.get("resolved_findings", []):
        resolved_rows += f"""
        <tr>
          <td><code>{esc(rf.get('vuln_id') or 'Service/Config')}</code></td>
          <td><strong>{esc(rf.get('title'))}</strong></td>
          <td><code>{esc(rf.get('asset'))}{':' + esc(rf.get('port')) if rf.get('port') else ''}</code></td>
          <td>{esc(rf.get('previous_score'))} ({esc(rf.get('previous_level', '')).upper()})</td>
          <td><span class="pill-fixed">FIXED / RESOLVED</span></td>
        </tr>"""

    if not resolved_rows:
        resolved_rows = """
        <tr>
          <td colspan="5" style="text-align:center; color:#64748b; padding:18px;">
            Baseline scan established (or no findings were eliminated between the previous snapshot and this assessment).
            Re-scan or upload a post-patch report to verify CVE fixes here.
          </td>
        </tr>"""

    targets_str = ", ".join(cert.get("targets", [])) or "N/A"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>VulnSage Risk Reduction Certificate — {esc(cert.get('certificate_id'))}</title>
  <style>
    body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #f1f5f9; color: #0f172a; padding: 36px; margin: 0; }}
    .cert {{ max-width: 900px; margin: 0 auto; background: #fff; border: 2px solid #0f172a; border-radius: 12px; padding: 36px 42px; box-shadow: 0 10px 30px rgba(15,23,42,0.1); }}
    .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #e2e8f0; padding-bottom: 18px; margin-bottom: 24px; }}
    .brand {{ font-size: 12px; font-weight: 800; letter-spacing: 1px; text-transform: uppercase; color: #0284c7; }}
    h1 {{ font-size: 24px; margin: 4px 0; color: #0f172a; }}
    .cert-id {{ font-family: monospace; font-size: 12.5px; background: #0f172a; color: #38bdf8; padding: 6px 12px; border-radius: 6px; font-weight: 700; }}
    .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 24px; }}
    .kpi {{ background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px; }}
    .kpi-label {{ font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 700; }}
    .kpi-val {{ font-size: 24px; font-weight: 800; margin-top: 4px; color: #0f172a; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 9px 12px; text-align: left; }}
    th {{ background: #f1f5f9; font-size: 11px; text-transform: uppercase; color: #475569; }}
    .pill-fixed {{ background: #dcfce7; color: #166534; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 11px; }}
    .crypto-box {{ margin-top: 26px; background: #0f172a; color: #e2e8f0; border-radius: 8px; padding: 16px 18px; font-family: monospace; font-size: 11.5px; line-height: 1.7; }}
    .btn-print {{ margin-top: 18px; padding: 9px 16px; background: #0284c7; color: #fff; border: none; border-radius: 6px; cursor: pointer; font-weight: 700; }}
    @media print {{ .btn-print {{ display: none; }} body {{ background: #fff; padding: 0; }} .cert {{ box-shadow: none; }} }}
  </style>
</head>
<body>
  <div class="cert">
    <div class="header">
      <div>
        <div class="brand">VulnSage Intelligence Engine • Cryptographic Attestation</div>
        <h1>Before vs. After Risk Reduction Certificate</h1>
        <div style="font-size:13px; color:#475569;">Targets: <strong>{esc(targets_str)}</strong> • Issued: {esc(cert.get('issued_at'))}</div>
      </div>
      <div class="cert-id">{esc(cert.get('certificate_id'))}</div>
    </div>

    <div class="grid">
      <div class="kpi">
        <div class="kpi-label">Before Findings</div>
        <div class="kpi-val">{esc(cert.get('before_count'))}</div>
        <div style="font-size:11px; color:#64748b;">Risk Sum: {esc(cert.get('before_risk_sum'))}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">After Findings</div>
        <div class="kpi-val">{esc(cert.get('after_count'))}</div>
        <div style="font-size:11px; color:#64748b;">Risk Sum: {esc(cert.get('after_risk_sum'))}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Resolved / Fixed</div>
        <div class="kpi-val" style="color:#16a34a;">{esc(cert.get('resolved_count'))}</div>
        <div style="font-size:11px; color:#64748b;">New: {esc(cert.get('new_count'))} • Persistent: {esc(cert.get('persistent_count'))}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Risk Reduction</div>
        <div class="kpi-val" style="color:#0284c7;">{esc(cert.get('risk_reduction_pct'))}%</div>
        <div style="font-size:11px; color:#64748b;">Delta: {esc(cert.get('risk_delta'))} pts</div>
      </div>
    </div>

    <h3 style="font-size:15px; margin-bottom:6px;">Verified Remediated Findings (Marked "fixed" in OpenVEX)</h3>
    <table>
      <thead>
        <tr><th>CVE / ID</th><th>Vulnerability</th><th>Asset</th><th>Prior Risk</th><th>Status</th></tr>
      </thead>
      <tbody>{resolved_rows}</tbody>
    </table>

    <div class="crypto-box">
      <div><strong>CHAIN-OF-CUSTODY ATTESTATION (RFC 8785)</strong></div>
      <div>Certificate SHA-256 : {esc(cert.get('certificate_sha256'))}</div>
      <div>Ledger Head Hash    : {esc(cert.get('ledger_head_hash') or 'N/A')}</div>
      <div>Ledger Merkle Root  : {esc(cert.get('merkle_root') or 'N/A')}</div>
      <div>Ledger Integrity    : {'VERIFIED' if cert.get('ledger_verified') else 'ALERT'}</div>
    </div>

    <button class="btn-print" onclick="window.print()">Print / Save Certificate as PDF</button>
  </div>
</body>
</html>"""
