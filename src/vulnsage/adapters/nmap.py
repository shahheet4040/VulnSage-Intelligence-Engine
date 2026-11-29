import xml.etree.ElementTree as ET
from ..models import Observation, utc_now

def parse_nmap_xml(path: str) -> list[Observation]:
    root = ET.parse(path).getroot()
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
