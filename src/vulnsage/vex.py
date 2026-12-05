from datetime import datetime, timezone
from typing import Any
import json
from .models import utc_now, VEX_STATUS_MAP, VEXStatus, AnalystStatus

def _map_justification(notes: str) -> str:
    """Derive OpenVEX justification from analyst notes."""
    n = notes.lower()
    if "mitigat" in n or "firewall" in n or "waf" in n or "compensat" in n:
        return "inline_mitigations_already_exist"
    if "not present" in n or "missing" in n:
        return "component_not_present"
    if "banner" in n or "false" in n:
        return "vulnerable_code_not_in_execute_path"
    return "inline_mitigations_already_exist"

def export_openvex(report: dict[str, Any], author: str = "VulnSage Assessment Platform") -> dict[str, Any]:
    """
    Generate an OpenVEX compliant document (https://openvex.dev/).
    Provides machine-readable Exploitability eXchange data for container and enterprise scanning pipelines.
    """
    ts = utc_now()
    doc_id = f"https://vulnsage.local/vex/{report.get('generated_at', ts)[:10]}-{ts[-6:]}"
    
    statements = []
    active_cve_keys: set[tuple[str, str]] = set()
    for finding in report.get("findings", []):
        cve_id = finding.get("vuln_id") or finding.get("threat_intel", {}).get("cve_id")
        if not cve_id:
            continue

        asset_key = str(finding.get("asset", ""))
        active_cve_keys.add((cve_id.upper(), asset_key))

        raw_status = finding.get("analyst_status", "unreviewed")
        vex_status: VEXStatus = VEX_STATUS_MAP.get(raw_status, "under_investigation")
        review = finding.get("analyst_review") or {}
        notes = review.get("notes", "")

        statement: dict[str, Any] = {
            "vulnerability": {
                "name": cve_id
            },
            "products": [
                f"pkg:generic/{finding.get('asset')}@{finding.get('port') or 'any'}"
            ],
            "status": vex_status,
            "timestamp": review.get("timestamp_utc", ts)
        }

        if vex_status == "not_affected":
            statement["justification"] = _map_justification(notes)
            statement["impact_statement"] = notes if notes else "Marked false positive or non-exploitable by security analyst."
        elif vex_status == "affected":
            statement["action_statement"] = notes if notes else "Apply recommended vendor remediation."
        elif vex_status == "fixed":
            statement["action_statement"] = notes if notes else "Verified remediated by security analyst."
        elif vex_status == "under_investigation":
            statement["status_notes"] = notes if notes else "Pending security analyst manual review."

        statements.append(statement)

    # Automatically mark resolved CVEs from snapshot remediation diffing as "fixed"
    for resolved in report.get("history", {}).get("resolved_findings", []):
        res_cve = (resolved.get("vuln_id") or "").strip().upper()
        res_asset = str(resolved.get("asset", ""))
        if not res_cve or (res_cve, res_asset) in active_cve_keys:
            continue
        statements.append({
            "vulnerability": {"name": res_cve},
            "products": [f"pkg:generic/{res_asset}@{resolved.get('port') or 'any'}"],
            "status": "fixed",
            "timestamp": report.get("generated_at", ts),
            "action_statement": "Automatically verified fixed in post-patch scan diff (eliminated from active findings).",
            "status_notes": f"Remediation diff verified against previous snapshot (prior risk score: {resolved.get('previous_score', 0.0)})."
        })

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": doc_id,
        "author": author,
        "role": "Security Intelligence and Assessment Engine",
        "timestamp": ts,
        "version": 1,
        "tooling": "VulnSage v0.2.2",
        "statements": statements
    }

def export_csaf_vex(report: dict[str, Any], publisher: str = "VulnSage Platform") -> dict[str, Any]:
    """Export minimal OASIS CSAF 2.0 VEX profile document."""
    ts = utc_now()
    vulns = []
    for finding in report.get("findings", []):
        cve = finding.get("vuln_id")
        if not cve:
            continue
        raw_status = finding.get("analyst_status", "unreviewed")
        vex_status = VEX_STATUS_MAP.get(raw_status, "under_investigation")
        vulns.append({
            "cve": cve,
            "title": finding.get("title"),
            "product_status": {
                "known_affected" if vex_status == "affected" else "fixed" if vex_status == "fixed" else "known_not_affected": [
                    f"CSAFPID-{finding.get('asset')}-{finding.get('port')}"
                ]
            }
        })

    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": "VulnSage Security Assessment VEX",
            "tracking": {
                "current_release_date": ts,
                "id": f"VULNSAGE-VEX-{ts[:10]}",
                "initial_release_date": ts,
                "status": "final",
                "version": "1"
            },
            "publisher": {
                "category": "vendor",
                "name": publisher,
                "namespace": "https://vulnsage.local"
            }
        },
        "vulnerabilities": vulns
    }

def export_defectdojo_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Export findings in DefectDojo generic finding import format."""
    import re
    dd_findings = []
    for f in report.get("findings", []):
        risk = f.get("risk", {})
        cwe_raw = str(f.get("threat_intel", {}).get("cwe_id", "0"))
        cwe_m = re.search(r"CWE-(\d+)", cwe_raw, re.IGNORECASE) or re.search(r"\b(\d+)\b", cwe_raw)
        cwe_int = int(cwe_m.group(1)) if cwe_m else 0

        dd_findings.append({
            "title": f.get("title"),
            "description": f"Asset: {f.get('asset')}:{f.get('port')}\nRelationship: {f.get('relationship')}\nSSVC: {risk.get('ssvc_action')}",
            "severity": risk.get("level", "medium").capitalize(),
            "cve": f.get("vuln_id"),
            "cwe": cwe_int,
            "mitigation": "\n".join(f.get("threat_intel", {}).get("remediation", ["Apply security patches."])),
            "active": True,
            "verified": f.get("analyst_status") == "confirmed",
            "false_p": f.get("analyst_status") == "false_positive",
            "duplicate": False,
            "references": f"VulnSage Fingerprint: {f.get('fingerprint')}"
        })
    return dd_findings
