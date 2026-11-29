import xml.etree.ElementTree as ET
import logging
from pathlib import Path
from ..models import Observation, utc_now

logger = logging.getLogger("vulnsage.adapters.openvas")

def parse_openvas_xml(path: str) -> list[Observation]:
    p = Path(path)
    if not p.exists() or p.stat().st_size == 0:
        logger.warning(f"OpenVAS XML file '{path}' is missing or empty. Skipping.")
        return []

    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError) as exc:
        logger.error(f"Failed to parse OpenVAS XML '{path}': {exc}. Skipping corrupted file.")
        return []

    rows = []
    for result in root.findall(".//result"):
        host = (result.findtext("host") or "unknown").strip()
        name = (result.findtext("name") or "OpenVAS finding").strip()
        oid = (result.findtext("nvt/oid") or "").strip()
        severity_text = (result.findtext("severity") or "0").strip()
        try:
            cvss = float(severity_text)
        except ValueError:
            cvss = 0.0
        desc = (result.findtext("description") or "").strip()
        rows.append(Observation(
            asset=host, title=name, source="openvas", evidence=desc or name,
            observed_at=utc_now(), vuln_id=oid, cvss=cvss, confidence=0.7,
            details={"nvt_oid": oid}
        ))
    return rows
