import json
import logging
from pathlib import Path
from datetime import datetime, timezone

logger = logging.getLogger("vulnsage.history")

def compare_snapshots(previous_path: str | None, current_groups: list[dict]) -> dict:
    current = {g["group_id"] for g in current_groups}
    previous = set()
    if previous_path:
        p = Path(previous_path)
        if p.exists():
            try:
                raw_text = p.read_text(encoding="utf-8", errors="replace")
                previous_data = json.loads(raw_text)
                # Supports both "findings" (reporting schema v1.0) and legacy "groups"
                items = previous_data.get("findings") or previous_data.get("groups") or []
                previous = {item.get("group_id") for item in items if isinstance(item, dict) and "group_id" in item}
            except (json.JSONDecodeError, OSError) as exc:
                # Self-healing: quarantine corrupted snapshot and proceed gracefully
                timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                backup_path = p.with_suffix(f".corrupt_{timestamp}.json")
                try:
                    p.rename(backup_path)
                    logger.warning(
                        f"Previous snapshot at {p} was corrupted ({exc}). "
                        f"Quarantined to {backup_path}. Initialised fresh baseline."
                    )
                except OSError:
                    logger.warning(f"Unable to quarantine corrupted snapshot at {p}: {exc}")
                previous = set()

    return {
        "new": sorted(current - previous),
        "persistent": sorted(current & previous),
        "resolved": sorted(previous - current)
    }
