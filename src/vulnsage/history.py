import json
from pathlib import Path

def compare_snapshots(previous_path: str | None, current_groups: list[dict]) -> dict:
    current = {g["group_id"] for g in current_groups}
    previous = set()
    if previous_path and Path(previous_path).exists():
        previous_data = json.loads(Path(previous_path).read_text(encoding="utf-8"))
        previous = {g["group_id"] for g in previous_data.get("groups", [])}
    return {
        "new": sorted(current - previous),
        "persistent": sorted(current & previous),
        "resolved": sorted(previous - current)
    }
