from dataclasses import dataclass, field
from typing import Any
import hashlib
import json
import re

@dataclass
class AssetIdentity:
    """
    Multi-signal stable asset identity resolver.
    Handles DHCP IP churn, multi-homed hosts, and NAT translation
    by fusing MAC, hostname, TLS certificate hashes, and cloud instance IDs.
    """
    primary_ip: str
    hostnames: list[str] = field(default_factory=list)
    mac_addresses: list[str] = field(default_factory=list)
    cert_fingerprints: list[str] = field(default_factory=list)
    cloud_instance_id: str = ""
    os_fingerprint: str = ""
    stable_id: str = ""

    def __post_init__(self):
        if not self.stable_id:
            self.stable_id = self.compute_stable_id()

    def compute_stable_id(self) -> str:
        """
        Calculates a deterministic anchor hash based on the most immutable signals available:
        Order of stability:
        1. Cloud instance ID (AWS i-..., Azure vm-id, GCP instance)
        2. MAC addresses (hardware layer)
        3. TLS certificate SHA-256 fingerprints
        4. FQDN / Hostname
        5. IP fallback (volatile under DHCP/NAT)
        """
        signals = []
        if self.cloud_instance_id:
            signals.append(f"cloud:{self.cloud_instance_id.strip().lower()}")
        if self.mac_addresses:
            cleaned_macs = sorted({re.sub(r"[^0-9a-fA-F]", "", m).lower() for m in self.mac_addresses if m})
            if cleaned_macs:
                signals.append(f"mac:{','.join(cleaned_macs)}")
        if self.cert_fingerprints:
            cleaned_certs = sorted({c.strip().lower() for c in self.cert_fingerprints if c})
            if cleaned_certs:
                signals.append(f"cert:{','.join(cleaned_certs)}")
        if self.hostnames:
            cleaned_hosts = sorted({h.strip().lower() for h in self.hostnames if h and h not in ("unknown", "localhost")})
            if cleaned_hosts:
                signals.append(f"host:{','.join(cleaned_hosts)}")
        
        if not signals:
            signals.append(f"ip:{self.primary_ip.strip().lower()}")

        seed = "|".join(signals)
        return hashlib.sha256(seed.encode("utf-8")).hexdigest()

    def match_confidence(self, other: "AssetIdentity") -> float:
        """Calculate overlap confidence between two observed asset identities (0.0 to 1.0)."""
        # Exact cloud instance ID match
        if self.cloud_instance_id and other.cloud_instance_id:
            if self.cloud_instance_id.lower() == other.cloud_instance_id.lower():
                return 1.0
            return 0.1

        # MAC address overlap
        common_macs = set(self.mac_addresses) & set(other.mac_addresses)
        if common_macs:
            return 0.95

        # TLS cert overlap
        common_certs = set(self.cert_fingerprints) & set(other.cert_fingerprints)
        if common_certs:
            return 0.90

        # Hostname overlap
        valid_hosts_a = {h.lower() for h in self.hostnames if h and h not in ("unknown", "localhost")}
        valid_hosts_b = {h.lower() for h in other.hostnames if h and h not in ("unknown", "localhost")}
        common_hosts = valid_hosts_a & valid_hosts_b
        if common_hosts:
            return 0.80

        # IP equality only (volatile fallback)
        if self.primary_ip and other.primary_ip and self.primary_ip.strip() == other.primary_ip.strip():
            return 0.50

        return 0.0

    def merge(self, other: "AssetIdentity") -> "AssetIdentity":
        """Merge signals from another observation of the same host."""
        all_hosts = sorted(list(set(self.hostnames + other.hostnames)))
        all_macs = sorted(list(set(self.mac_addresses + other.mac_addresses)))
        all_certs = sorted(list(set(self.cert_fingerprints + other.cert_fingerprints)))
        cloud_id = self.cloud_instance_id or other.cloud_instance_id
        os_fp = self.os_fingerprint or other.os_fingerprint
        primary_ip = self.primary_ip or other.primary_ip

        merged = AssetIdentity(
            primary_ip=primary_ip,
            hostnames=all_hosts,
            mac_addresses=all_macs,
            cert_fingerprints=all_certs,
            cloud_instance_id=cloud_id,
            os_fingerprint=os_fp
        )
        return merged

    def to_dict(self) -> dict[str, Any]:
        return {
            "stable_id": self.stable_id,
            "primary_ip": self.primary_ip,
            "hostnames": self.hostnames,
            "mac_addresses": self.mac_addresses,
            "cert_fingerprints": self.cert_fingerprints,
            "cloud_instance_id": self.cloud_instance_id,
            "os_fingerprint": self.os_fingerprint
        }
