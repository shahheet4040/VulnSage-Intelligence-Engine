import json
import urllib.request
from typing import Any

from .adaptive_vapt import map_finding_to_mitre
from .models import utc_now


def export_siem_ecs_events(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Format VulnSage findings in Elastic Common Schema (ECS) / Wazuh JSON for SIEM ingestion."""
    ts = report.get("generated_at") or utc_now()
    events: list[dict[str, Any]] = []

    for f in report.get("findings", []):
        risk = f.get("risk", {})
        mitre = f.get("mitre_attack") or map_finding_to_mitre(f)
        sev_map = {"critical": 100, "high": 75, "medium": 50, "low": 25}
        events.append({
            "@timestamp": ts,
            "ecs": {"version": "8.11"},
            "event": {
                "kind": "alert",
                "category": ["vulnerability"],
                "severity": sev_map.get(risk.get("level", "low"), 25),
                "risk_score": risk.get("score", 0.0),
            },
            "host": {"name": f.get("asset", ""), "ip": f.get("asset", "")},
            "destination": {"port": f.get("port", "")},
            "vulnerability": {
                "id": f.get("vuln_id", ""),
                "description": f.get("title", ""),
                "severity": risk.get("level", "low").upper(),
                "scanner": {"vendor": "VulnSage", "sources": f.get("sources", [])},
            },
            "threat": {
                "framework": "MITRE ATT&CK",
                "tactic": {"name": [m["tactic"] for m in mitre]},
                "technique": {"id": [m["technique_id"] for m in mitre]},
            },
            "vulnsage": {
                "group_id": f.get("group_id", ""),
                "ssvc_action": risk.get("ssvc_action", "Track"),
                "analyst_status": f.get("analyst_status", "unreviewed"),
                "fingerprint": f.get("fingerprint", ""),
            },
        })
    return events


def export_siem_cef_lines(report: dict[str, Any]) -> list[str]:
    """Format VulnSage findings in ArcSight Common Event Format (CEF) for Splunk/QRadar/Sentinel."""
    lines: list[str] = []
    sev_num = {"critical": 10, "high": 8, "medium": 5, "low": 2}
    for f in report.get("findings", []):
        risk = f.get("risk", {})
        lvl = risk.get("level", "low")
        sig_id = (f.get("vuln_id") or f.get("group_id") or "VS-OBS").replace("|", "_")
        name = (f.get("title") or "Finding").replace("|", " ").replace("=", ":")[:90]
        ext = (
            f"dst={f.get('asset', '')} dpt={f.get('port', '')} "
            f"cs1Label=SSVC cs1={risk.get('ssvc_action', 'Track')} "
            f"cn1Label=RiskScore cn1={risk.get('score', 0)} "
            f"cs2Label=Relationship cs2={f.get('relationship', '')}"
        )
        lines.append(f"CEF:0|VulnSage|IntelligenceEngine|0.3|{sig_id}|{name}|{sev_num.get(lvl, 2)}|{ext}")
    return lines


def dispatch_soar_webhook(
    webhook_url: str,
    report: dict[str, Any],
    min_score: float = 65.0,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """
    Push high-priority findings & attack chains to a SOAR/ChatOps webhook (Slack, Teams, Tines, Shuffle, Splunk HEC).
    """
    url = (webhook_url or "").strip()
    if not url.startswith(("http://", "https://")):
        raise ValueError("Webhook URL must start with http:// or https://")

    urgent = [f for f in report.get("findings", []) if float(f.get("risk", {}).get("score", 0.0)) >= min_score]
    chains = report.get("attack_paths", [])
    payload = {
        "text": (
            f"[VulnSage Next-Gen VAPT] {len(urgent)} priority finding(s) >= {min_score} pts | "
            f"{len(chains)} Attack Chain(s) | Workspace: {report.get('workspace_name', 'Default')}"
        ),
        "source": "vulnsage-soar-dispatcher",
        "generated_at": report.get("generated_at", utc_now()),
        "workspace_id": report.get("workspace_id", "default"),
        "urgent_findings": [
            {
                "title": f.get("title"),
                "asset": f.get("asset"),
                "vuln_id": f.get("vuln_id"),
                "score": f.get("risk", {}).get("score"),
                "ssvc_action": f.get("risk", {}).get("ssvc_action"),
            }
            for f in urgent[:10]
        ],
        "attack_chains": [{"asset": c["asset"], "score": c["chain_score"], "narrative": c["narrative"]} for c in chains[:5]],
    }

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "VulnSage-SOAR/0.3"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return {
            "status": "dispatched",
            "http_status": resp.status,
            "urgent_count": len(urgent),
            "chains_sent": len(chains),
        }
