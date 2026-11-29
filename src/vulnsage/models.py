from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Any
import hashlib
import json

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

@dataclass
class Observation:
    asset: str
    title: str
    source: str
    evidence: str
    observed_at: str
    vuln_id: str = ""
    service: str = ""
    cvss: float = 0.0
    epss: float = 0.0
    kev: bool = False
    exposed: bool = False
    confidence: float = 0.35
    details: dict[str, Any] | None = None

    @property
    def evidence_sha256(self) -> str:
        return hashlib.sha256(self.evidence.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["evidence_sha256"] = self.evidence_sha256
        return result

def stable_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))
