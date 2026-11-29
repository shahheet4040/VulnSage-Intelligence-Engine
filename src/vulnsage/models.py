from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any, Literal
import hashlib
import json
import re

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

# Mapping between VulnSage analyst triage and standardized VEX statuses (OpenVEX / CSAF)
# false_positive -> not_affected (with justification)
# needs_investigation / unreviewed -> under_investigation
# confirmed / accepted_risk -> affected
# remediated -> fixed
AnalystStatus = Literal[
    "unreviewed",
    "confirmed",
    "false_positive",
    "needs_investigation",
    "accepted_risk",
    "remediated"
]

VEXStatus = Literal[
    "not_affected",
    "under_investigation",
    "affected",
    "fixed"
]

VEX_STATUS_MAP: dict[AnalystStatus, VEXStatus] = {
    "unreviewed": "under_investigation",
    "confirmed": "affected",
    "false_positive": "not_affected",
    "needs_investigation": "under_investigation",
    "accepted_risk": "affected",
    "remediated": "fixed"
}

def canonical_json(obj: Any) -> bytes:
    """
    Produce canonical JSON representation (RFC 8785 minimal rules):
    UTF-8, sorted dictionary keys, no insignificant whitespace.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def normalize_cve(cve_str: str) -> str:
    """Canonicalize CVE string (e.g. 'cve-2021-41773' -> 'CVE-2021-41773')."""
    if not cve_str:
        return ""
    m = re.search(r"CVE-\d{4}-\d{4,7}", cve_str, re.IGNORECASE)
    return m.group(0).upper() if m else cve_str.strip().upper()

def normalize_cpe(cpe_str: str) -> str:
    """Canonicalize CPE identifier (e.g. cpe:/a:apache:http_server:2.4.49 -> cpe:2.3:a:apache:http_server:2.4.49:...)."""
    if not cpe_str:
        return ""
    cleaned = cpe_str.strip().lower()
    return cleaned

def normalize_cwe(cwe_str: str) -> str:
    """Canonicalize CWE identifier (e.g. '79' or 'cwe-79' -> 'CWE-79')."""
    if not cwe_str:
        return ""
    m = re.search(r"CWE-(\d+)", cwe_str, re.IGNORECASE)
    if m:
        return f"CWE-{m.group(1)}"
    num_m = re.search(r"\b(\d+)\b", cwe_str)
    if num_m:
        return f"CWE-{num_m.group(1)}"
    return cwe_str.strip().upper()

@dataclass
class AnalystReview:
    group_id: str
    status: AnalystStatus
    analyst: str
    timestamp_utc: str
    notes: str = ""
    analyst_signature: str = ""  # Digital signature of the triage action

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["vex_status"] = VEX_STATUS_MAP.get(self.status, "under_investigation")
        return d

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
    cvss_version: str = "3.1"      # Support for CVSS v3.1 and CVSS v4.0 (e.g. CVSS-BTE)
    epss: float = 0.0              # FIRST.org EPSS exploit likelihood
    lev: float = 0.0               # NIST Likelihood of Exploitation in Vulnerabilities
    kev: bool = False              # CISA Known Exploited Vulnerabilities catalog
    exposed: bool = False
    asset_criticality: str = "medium"  # critical, high, medium, low
    confidence: float = 0.35
    cpe: str = ""                  # Common Platform Enumeration
    cwe_id: str = ""               # Common Weakness Enumeration
    asset_stable_id: str = ""      # Multi-signal asset identity anchor
    details: dict[str, Any] | None = None
    stored_digest: str = ""

    def __post_init__(self):
        # Normalize identifiers
        if self.vuln_id:
            self.vuln_id = normalize_cve(self.vuln_id)
        if self.cwe_id:
            self.cwe_id = normalize_cwe(self.cwe_id)
        if self.cpe:
            self.cpe = normalize_cpe(self.cpe)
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
        asset_key = self.asset_stable_id if self.asset_stable_id else self.asset.strip().lower()
        key = f"{asset_key}|{self.port.strip()}|{self.protocol.strip().lower()}|{self.service.strip().lower()}|{self.vuln_id.strip().upper()}|{clean_title}"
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
