import logging
import re
from pathlib import Path
from ..models import Observation, utc_now

logger = logging.getLogger("vulnsage.adapters.openvas")

try:
    import defusedxml.ElementTree as ET
    DEFUSED_XML_ACTIVE = True
except ImportError:
    import xml.etree.ElementTree as ET
    DEFUSED_XML_ACTIVE = False
    logger.warning("defusedxml is not installed; running standard XML mode in OpenVAS adapter.")

def parse_openvas_xml(path: str) -> list[Observation]:
    p = Path(path)
    if not p.exists() or p.stat().st_size == 0:
        logger.warning(f"OpenVAS XML file '{path}' is missing or empty. Skipping.")
        return []

    # XXE pre-flight sanity check
    if not DEFUSED_XML_ACTIVE:
        try:
            head_bytes = p.read_bytes()[:1024].lower()
            if b"<!entity" in head_bytes or (b"<!doctype" in head_bytes and b"system" in head_bytes):
                logger.error(f"Potential XXE entity detected in '{path}'! Skipping unsafe file.")
                return []
        except Exception:
            pass

    try:
        root = ET.parse(path).getroot()
    except Exception as exc:
        logger.error(f"Failed to parse OpenVAS XML '{path}': {exc}. Skipping corrupted file.")
        return []

    rows = []
    for result in root.findall(".//result"):
        host = (result.findtext("host") or "unknown").strip()
        name = (result.findtext("name") or "OpenVAS finding").strip()
        oid = (result.findtext("nvt/oid") or "").strip()
        cve_ref = (result.findtext("nvt/cve") or "").strip()
        cwe_ref = (result.findtext("nvt/cwe") or "").strip()
        severity_text = (result.findtext("severity") or "0").strip()
        port_text = (result.findtext("port") or "general/tcp").strip()
        
        # Parse port and proto
        port = ""
        proto = "tcp"
        service = "unknown"
        if "/" in port_text:
            parts = port_text.split("/")
            if len(parts) >= 2:
                port = parts[0] if parts[0].isdigit() else ""
                proto = parts[1]
        
        try:
            cvss = float(severity_text)
        except ValueError:
            cvss = 0.0

        # Extract CVE from nvt/cve or title/desc
        cve_id = ""
        if cve_ref and cve_ref.upper() != "NOCVE":
            cve_m = re.search(r"CVE-\d{4}-\d{4,7}", cve_ref, re.IGNORECASE)
            if cve_m:
                cve_id = cve_m.group(0).upper()
        
        desc = (result.findtext("description") or "").strip()
        if not cve_id:
            cve_m = re.search(r"CVE-\d{4}-\d{4,7}", name + " " + desc, re.IGNORECASE)
            if cve_m:
                cve_id = cve_m.group(0).upper()

        rows.append(Observation(
            asset=host,
            title=name,
            source="openvas",
            evidence=desc or name,
            observed_at=utc_now(),
            vuln_id=cve_id or oid,
            service=f"{proto}/{port}/{service}" if port else port_text,
            port=port,
            protocol=proto,
            cwe_id=cwe_ref,
            cvss=cvss,
            confidence=0.75,
            details={"nvt_oid": oid, "raw_port": port_text, "raw_cve": cve_ref}
        ))
    return rows
