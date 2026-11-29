from pathlib import Path
from ..models import Observation, utc_now

def parse_line_output(path: str, source: str, asset: str) -> list[Observation]:
    rows = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        rows.append(Observation(
            asset=asset, title=f"{source} observation", source=source,
            evidence=value, observed_at=utc_now(), confidence=0.45
        ))
    return rows
