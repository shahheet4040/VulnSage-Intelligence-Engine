import json
import logging
from pathlib import Path
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger("vulnsage.history")

def compare_snapshots(
    previous_path: str | None,
    current_groups: list[dict[str, Any]],
    previous_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Phase 3 Assessment Intelligence:
    - Multi-scan comparison
    - Remediation velocity tracking (resolved findings)
    - Longevity of persistent risks
    - Overall risk trend analysis
    """
    current_map = {g["group_id"]: g for g in current_groups}
    current_ids = set(current_map.keys())

    previous_map = {}
    previous_risk_sum = 0.0

    loaded_prev = previous_data
    if loaded_prev is None and previous_path:
        p = Path(previous_path)
        if p.exists():
            try:
                raw_text = p.read_text(encoding="utf-8", errors="replace")
                loaded_prev = json.loads(raw_text)
            except (json.JSONDecodeError, OSError) as exc:
                timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                backup_path = p.with_suffix(f".corrupt_{timestamp}.json")
                try:
                    p.rename(backup_path)
                    logger.warning(
                        f"Previous snapshot at {p} was corrupted ({exc}). "
                        f"Quarantined to {backup_path}. Initialised fresh baseline."
                    )
                except OSError:
                    pass

    if isinstance(loaded_prev, dict):
        items = loaded_prev.get("findings") or loaded_prev.get("groups") or []
        for item in items:
            if isinstance(item, dict) and "group_id" in item:
                gid = item["group_id"]
                previous_map[gid] = item
                r_score = item.get("risk", {}).get("score", 0.0)
                previous_risk_sum += r_score

    previous_ids = set(previous_map.keys())

    new_ids = sorted(current_ids - previous_ids)
    persistent_ids = sorted(current_ids & previous_ids)
    resolved_ids = sorted(previous_ids - current_ids)

    # Risk trend analysis
    current_risk_sum = sum(g.get("risk", {}).get("score", 0.0) for g in current_groups)
    risk_delta = round(current_risk_sum - previous_risk_sum, 1)

    if risk_delta > 5.0:
        trend = "increasing"
    elif risk_delta < -5.0:
        trend = "decreasing"
    else:
        trend = "stable"

    # Remediation rate: % of previously detected findings that were eliminated
    total_prev = len(previous_ids)
    remediation_pct = round((len(resolved_ids) / total_prev * 100), 1) if total_prev > 0 else 0.0

    resolved_findings = []
    for rid in resolved_ids:
        prev_item = previous_map.get(rid, {})
        resolved_findings.append({
            "group_id": rid,
            "asset": prev_item.get("asset", ""),
            "port": prev_item.get("port", ""),
            "vuln_id": prev_item.get("vuln_id", ""),
            "title": prev_item.get("title", "Resolved Finding"),
            "previous_score": float(prev_item.get("risk", {}).get("score", 0.0)),
            "previous_level": prev_item.get("risk", {}).get("level", "low"),
            "sources": prev_item.get("sources", []),
        })

    return {
        "new": new_ids,
        "persistent": persistent_ids,
        "resolved": resolved_ids,
        "resolved_findings": resolved_findings,
        "trend_analysis": {
            "current_total_risk": round(current_risk_sum, 1),
            "previous_total_risk": round(previous_risk_sum, 1),
            "risk_delta": risk_delta,
            "trend_direction": trend,
            "remediation_rate_pct": remediation_pct,
            "previous_findings_count": total_prev,
            "current_findings_count": len(current_ids)
        }
    }
