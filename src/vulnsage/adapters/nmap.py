import xml.etree.ElementTree as ET
import re
import logging
from pathlib import Path
from ..models import Observation, utc_now

logger = logging.getLogger("vulnsage.adapters.nmap")

def _recover_ports_from_raw_text(text: str, asset: str) -> list[Observation]:
    """Fallback self-repair parser: extracts open ports via regex when XML is truncated/malformed."""
    observations = []
    # Match port patterns like <port protocol="tcp" portid="80"><state state="open"
    pattern = re.compile(
        r'<port\s+[^>]*protocol="(?P<proto>[^"]+)"\s+portid="(?P<port>\d+)"[^>]*>.*?'
        r'<state\s+[^>]*state="open"[^>]*>.*?'
        r'(?:<service\s+[^>]*name="(?P<name>[^"]*)"(?:[^>]*product="(?P<prod>[^"]*)")?(?:[^>]*version="(?P<ver>[^"]*)")?)?',
        re.DOTALL | re.IGNORECASE
    )
    for m in pattern.finditer(text):
        proto = m.group("proto") or "tcp"
        port = m.group("port")
        name = m.group("name") or "unknown"
        product = m.group("prod") or ""
        version = m.group("ver") or ""
        evidence = f"TCP/{port} open; {name} {product} {version}".strip()
        observations.append(Observation(
            asset=asset, title=f"Open service: {name}",
            source="nmap", evidence=evidence, observed_at=utc_now(),
            service=f"{proto}/{port}/{name}",
            confidence=0.85, details={"port": port, "protocol": proto, "recovered_via": "regex_fallback"}
        ))
    return observations

def parse_nmap_xml(path: str) -> list[Observation]:
    p = Path(path)
    if not p.exists() or p.stat().st_size == 0:
        logger.warning(f"Nmap XML file '{path}' is missing or empty. Skipping.")
        return []

    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError) as exc:
        logger.warning(f"XML parse error in '{path}': {exc}. Attempting resilient regex recovery...")
        try:
            raw_content = p.read_text(encoding="utf-8", errors="replace")
            # Extract target IP if possible
            addr_match = re.search(r'<address\s+[^>]*addr="(?P<addr>[^"]+)"', raw_content)
            asset = addr_match.group("addr") if addr_match else p.stem.replace("nmap_", "")
            recovered = _recover_ports_from_raw_text(raw_content, asset)
            if recovered:
                logger.info(f"Self-repair successfully recovered {len(recovered)} observations from damaged XML.")
                return recovered
        except Exception as recovery_exc:
            logger.error(f"Failed to recover from damaged Nmap XML '{path}': {recovery_exc}")
        return []

    observations = []
    for host in root.findall("host"):
        addr = host.find("address")
        if addr is None:
            continue
        asset = addr.attrib.get("addr", "unknown")
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.attrib.get("state") != "open":
                continue
            service = port.find("service")
            name = service.attrib.get("name", "unknown") if service is not None else "unknown"
            product = service.attrib.get("product", "") if service is not None else ""
            version = service.attrib.get("version", "") if service is not None else ""
            evidence = f"TCP/{port.attrib.get('portid')} open; {name} {product} {version}".strip()
            observations.append(Observation(
                asset=asset, title=f"Open service: {name}",
                source="nmap", evidence=evidence, observed_at=utc_now(),
                service=f"tcp/{port.attrib.get('portid')}/{name}",
                confidence=0.9, details={"port": port.attrib.get("portid"), "protocol": port.attrib.get("protocol")}
            ))
    return observations
