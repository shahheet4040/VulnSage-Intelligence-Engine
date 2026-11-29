import json
from pathlib import Path
from datetime import datetime, timezone
from .risk import prioritise

def build_report(groups: list[dict], history: dict, scope: dict) -> dict:
    findings = []
    for group in groups:
        evidence = group["evidence"]
        cvss = max((x.get("cvss", 0) for x in evidence), default=0)
        epss = max((x.get("epss", 0) for x in evidence), default=0)
        kev = any(x.get("kev", False) for x in evidence)
        exposed = any(x.get("exposed", False) for x in evidence)
        risk = prioritise(cvss, epss, kev, exposed, group["confidence_indicator"])
        findings.append({**group, "risk": risk})
    findings.sort(key=lambda x: x["risk"]["score"], reverse=True)
    return {
        "product": "VulnSage",
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": {"authorised_by": scope["authorised_by"], "purpose": scope["purpose"], "targets": scope["targets"]},
        "summary": {"findings": len(findings), "new": len(history["new"]),
                    "persistent": len(history["persistent"]), "resolved": len(history["resolved"])},
        "history": history,
        "findings": findings
    }

def write_report(report: dict, path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(report, indent=2), encoding="utf-8")
