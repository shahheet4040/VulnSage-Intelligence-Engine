import json
import logging
from pathlib import Path
from typing import Any
from .models import utc_now
from .integrity import AuditLedger

logger = logging.getLogger("vulnsage.review")

VALID_STATUSES = {
    "confirmed": "Confirmed",
    "false_positive": "False Positive",
    "needs_investigation": "Needs Investigation",
    "accepted_risk": "Accepted Risk",
    "remediated": "Remediated"
}

def get_reviews_path(reports_dir: Path | str = "reports") -> Path:
    p = Path(reports_dir)
    p.mkdir(parents=True, exist_ok=True)
    return p / "analyst_reviews.json"

def load_reviews(reports_dir: Path | str = "reports") -> dict[str, dict[str, Any]]:
    path = get_reviews_path(reports_dir)
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning(f"Failed to load analyst reviews from {path}: {exc}")
        return {}

def record_review(
    group_id: str,
    status: str,
    analyst: str,
    notes: str = "",
    reports_dir: Path | str = "reports"
) -> dict[str, Any]:
    """
    Record an analyst triage decision for a correlated finding.
    Logs decision to the tamper-evident audit ledger and updates persistent review store.
    """
    norm_status = status.lower().strip().replace(" ", "_")
    if norm_status not in VALID_STATUSES:
        raise ValueError(
            f"Invalid status '{status}'. Must be one of: {', '.join(sorted(VALID_STATUSES.keys()))}"
        )

    if not analyst or not analyst.strip():
        raise ValueError("Analyst name or identifier is required for audit trail.")

    reviews = load_reviews(reports_dir)
    ts = utc_now()
    existing = reviews.get(group_id, {})
    history = existing.get("history", [])

    if existing.get("status"):
        # Save previous review into history
        history.append({
            "status": existing.get("status"),
            "display_status": existing.get("display_status"),
            "analyst": existing.get("analyst"),
            "timestamp_utc": existing.get("timestamp_utc"),
            "notes": existing.get("notes", "")
        })

    record = {
        "group_id": group_id,
        "status": norm_status,
        "display_status": VALID_STATUSES[norm_status],
        "analyst": analyst.strip(),
        "timestamp_utc": ts,
        "notes": notes.strip(),
        "history": history
    }

    reviews[group_id] = record
    get_reviews_path(reports_dir).write_text(json.dumps(reviews, indent=2), encoding="utf-8")

    # Record into append-only cryptographic audit ledger
    try:
        ledger = AuditLedger(Path(reports_dir) / "audit_ledger.jsonl")
        ledger.append_event(
            event_type="ANALYST_VERIFICATION",
            actor=f"analyst:{analyst.strip()}",
            data={
                "group_id": group_id,
                "status": norm_status,
                "notes": notes.strip(),
                "timestamp_utc": ts
            }
        )
    except Exception as exc:
        logger.error(f"Failed to log review to audit ledger: {exc}")

    return record

def apply_reviews_to_report(report: dict[str, Any], reports_dir: Path | str = "reports") -> dict[str, Any]:
    """Merge analyst verification decisions into findings."""
    reviews = load_reviews(reports_dir)
    for finding in report.get("findings", []):
        gid = finding.get("group_id")
        if gid and gid in reviews:
            rev = reviews[gid]
            finding["analyst_review"] = rev
            finding["analyst_status"] = rev.get("status", "unreviewed")
            finding["analyst_display"] = rev.get("display_status", "Unreviewed")
        else:
            finding["analyst_review"] = None
            finding["analyst_status"] = "unreviewed"
            finding["analyst_display"] = "Unreviewed"
    return report
