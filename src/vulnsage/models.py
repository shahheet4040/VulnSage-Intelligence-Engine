from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any, Literal
import hashlib
import json

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

AnalystStatus = Literal[
    "unreviewed",
    "confirmed",
    "false_positive",
    "needs_investigation",
    "accepted_risk",
    "remediated"
]

@dataclass
class AnalystReview:
    group_id: str
    status: AnalystStatus
    analyst: str
    timestamp_utc: str
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

@dataclass
class Observation:
    asset: str
    title: str
    source: str
    evidence: str
    observed_at: str
    vuln_id: str = ""
    service: str = ""
    port: str = ""
    protocol: str = "tcp"
    tool_version: str = "unknown"
    raw_size_bytes: int = 0
    cvss: float = 0.0
    epss: float = 0.0
    kev: bool = False
    exposed: bool = False
    asset_criticality: str = "medium"  # critical, high, medium, low
    confidence: float = 0.35
    details: dict[str, Any] | None = None
    stored_digest: str = ""

    def __post_init__(self):
        if not self.raw_size_bytes and self.evidence:
            self.raw_size_bytes = len(self.evidence.encode("utf-8"))
        if not self.stored_digest:
            self.stored_digest = hashlib.sha256(self.evidence.encode("utf-8")).hexdigest()

    @property
    def evidence_sha256(self) -> str:
        return hashlib.sha256(self.evidence.encode("utf-8")).hexdigest()

    @property
    def fingerprint(self) -> str:
        """Deterministic fingerprint uniquely identifying this finding across scans."""
        clean_title = "".join(c for c in self.title.lower() if c.isalnum() or c.isspace()).strip()
        key = f"{self.asset.strip().lower()}|{self.port.strip()}|{self.protocol.strip().lower()}|{self.service.strip().lower()}|{self.vuln_id.strip().upper()}|{clean_title}"
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    def verify_integrity(self) -> bool:
        """Verify that current raw evidence matches its original cryptographic digest."""
        computed = hashlib.sha256(self.evidence.encode("utf-8")).hexdigest()
        return computed == self.stored_digest

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["evidence_sha256"] = self.evidence_sha256
        result["fingerprint"] = self.fingerprint
        result["integrity_verified"] = self.verify_integrity()
        return result

def stable_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))
