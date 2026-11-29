import json
from pathlib import Path
from datetime import datetime, timezone
from typing import Any
from .risk import prioritise
from .review import apply_reviews_to_report
from .integrity import AuditLedger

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

    for group in groups:
        evidence = group.get("evidence", [])
        total_observations += len(evidence)

        # Check evidence integrity
        for ev in evidence:
            if not ev.get("integrity_verified", True):
                tampered_observations += 1

        cvss = max((x.get("cvss", 0) for x in evidence), default=0.0)
        epss = max((x.get("epss", 0) for x in evidence), default=0.0)
        kev = any(x.get("kev", False) for x in evidence)
        exposed = any(x.get("exposed", False) for x in evidence)

        # Asset criticality check: check scope map or default to evidence / "medium"
        asset = group.get("asset", "")
        asset_crit = target_criticality_map.get(
            asset,
            next((x.get("asset_criticality") for x in evidence if x.get("asset_criticality")), "medium")
        )

        risk = prioritise(
            cvss=cvss,
            epss=epss,
            kev=kev,
            exposed=exposed,
            confidence=group.get("confidence_indicator", 0.5),
            asset_criticality=asset_crit,
            source_count=group.get("source_count", 1)
        )
        findings.append({**group, "risk": risk, "asset_criticality": asset_crit})

    findings.sort(key=lambda x: x["risk"]["score"], reverse=True)

    report = {
        "product": "VulnSage",
        "schema_version": "2.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": {
            "authorised_by": scope.get("authorised_by", ""),
            "purpose": scope.get("purpose", ""),
            "targets": scope.get("targets", [])
        },
        "integrity": {
            "total_observations": total_observations,
            "tampered_observations": tampered_observations,
            "chain_of_custody_verified": tampered_observations == 0
        },
        "summary": {
            "findings": len(findings),
            "new": len(history.get("new", [])),
            "persistent": len(history.get("persistent", [])),
            "resolved": len(history.get("resolved", []))
        },
        "history": history,
        "findings": findings
    }

    # Attach any existing analyst verifications
    report = apply_reviews_to_report(report, reports_dir=reports_dir)
    return report

def write_report(report: dict[str, Any], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Record event in append-only cryptographic audit ledger
    try:
        ledger = AuditLedger(p.parent / "audit_ledger.jsonl")
        ledger.append_event(
            event_type="REPORT_GENERATED",
            actor="vulnsage-engine",
            data={
                "report_file": p.name,
                "findings_count": report.get("summary", {}).get("findings", 0),
                "generated_at": report.get("generated_at")
            }
        )
    except Exception:
        pass
