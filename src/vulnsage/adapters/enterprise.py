import json
import logging
import re
from pathlib import Path
from typing import Any

from ..models import Observation, utc_now, normalize_cve, normalize_cwe

logger = logging.getLogger("vulnsage.adapters.enterprise")

try:
    import defusedxml.ElementTree as ET
except ImportError:
    import xml.etree.ElementTree as ET

LEVEL_TO_CVSS = {
    "error": 7.5,
    "critical": 9.3,
    "high": 7.8,
    "warning": 5.3,
    "medium": 5.3,
    "note": 3.1,
    "low": 3.1,
    "info": 0.0,
    "informational": 0.0,
}


def _strip_html_tags(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text or "").strip()


def parse_sarif_bytes(
    raw_bytes: bytes,
    filename: str = "results.sarif",
    default_asset: str = "",
) -> list[Observation]:
    """Parse OASIS SARIF v2.1.0 static analysis / SAST results (CodeQL, Semgrep, Bandit)."""
    doc = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    runs = doc.get("runs", [])
    if not isinstance(runs, list):
        return []

    now = utc_now()
    observations: list[Observation] = []

    for run in runs:
        driver = run.get("tool", {}).get("driver", {})
        tool_name = (driver.get("name") or "sarif-sast").strip().lower()
        tool_ver = driver.get("semanticVersion") or driver.get("version") or "2.1.0"

        rules_map: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules", []):
            rid = rule.get("id")
            if rid:
                rules_map[rid] = rule

        for res in run.get("results", []):
            rule_id = res.get("ruleId") or "sast-rule"
            rule_meta = rules_map.get(rule_id, {})
            msg = res.get("message", {}).get("text") or rule_meta.get("shortDescription", {}).get("text") or rule_id
            level = (res.get("level") or "warning").lower()

            locs = res.get("locations", [])
            file_uri = ""
            start_line = ""
            if locs and isinstance(locs, list):
                phys = locs[0].get("physicalLocation", {})
                file_uri = phys.get("artifactLocation", {}).get("uri", "")
                start_line = str(phys.get("region", {}).get("startLine", ""))

            asset = default_asset or (file_uri.split("/")[0] if "/" in file_uri else "source-repo")
            props = rule_meta.get("properties", {})
            tags = props.get("tags", [])
            cwe_raw = next((t for t in tags if isinstance(t, str) and "cwe" in t.lower()), "")
            cve_m = re.search(r"CVE-\d{4}-\d{4,7}", f"{rule_id} {msg} {' '.join(map(str, tags))}", re.IGNORECASE)

            sec_sev = props.get("security-severity")
            try:
                cvss = float(sec_sev) if sec_sev is not None else LEVEL_TO_CVSS.get(level, 5.3)
            except (TypeError, ValueError):
                cvss = LEVEL_TO_CVSS.get(level, 5.3)

            loc_str = f"{file_uri}:{start_line}" if file_uri and start_line else (file_uri or "repository")
            observations.append(
                Observation(
                    asset=asset,
                    title=f"[{tool_name}] {rule_id}: {msg[:80]}",
                    source=tool_name,
                    evidence=f"SARIF {rule_id} at {loc_str}\n{msg}",
                    observed_at=now,
                    vuln_id=normalize_cve(cve_m.group(0)) if cve_m else "",
                    service="sast/code",
                    tool_version=f"{tool_name} {tool_ver}",
                    cvss=cvss,
                    cwe_id=normalize_cwe(cwe_raw),
                    confidence=0.85,
                    details={"file": file_uri, "line": start_line, "rule_id": rule_id, "imported_file": filename},
                )
            )
    return observations


def parse_trivy_bytes(
    raw_bytes: bytes,
    filename: str = "trivy.json",
    default_asset: str = "",
) -> list[Observation]:
    """Parse Aqua Trivy JSON scan output (container images, filesystems, repos)."""
    doc = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    artifact = default_asset or doc.get("ArtifactName") or "container-image"
    results = doc.get("Results", [])
    now = utc_now()
    observations: list[Observation] = []

    for res in results:
        target_part = res.get("Target") or artifact
        for v in res.get("Vulnerabilities") or []:
            cve_id = v.get("VulnerabilityID") or ""
            pkg = v.get("PkgName") or "package"
            inst_ver = v.get("InstalledVersion") or ""
            fix_ver = v.get("FixedVersion") or "unfixed"
            sev = (v.get("Severity") or "medium").lower()
            cvss_val = LEVEL_TO_CVSS.get(sev, 5.3)
            cvss_dict = v.get("CVSS") or {}
            for src_scores in cvss_dict.values():
                if isinstance(src_scores, dict) and src_scores.get("V3Score"):
                    cvss_val = float(src_scores["V3Score"])
                    break

            cwe_list = v.get("CweIDs") or []
            cwe_id = normalize_cwe(str(cwe_list[0])) if cwe_list else ""
            title = v.get("Title") or f"{pkg} {inst_ver} vulnerable ({cve_id})"
            ev = (
                f"Target: {target_part} | Package: {pkg}@{inst_ver} -> Fixed: {fix_ver}\n"
                f"{v.get('Description', '')[:450]}"
            )
            observations.append(
                Observation(
                    asset=artifact,
                    title=title,
                    source="trivy",
                    evidence=ev,
                    observed_at=now,
                    vuln_id=normalize_cve(cve_id) if cve_id.upper().startswith("CVE-") else "",
                    service=f"pkg/{pkg}",
                    tool_version="trivy-json",
                    cvss=cvss_val,
                    cwe_id=cwe_id,
                    cpe=v.get("PkgID", ""),
                    confidence=0.92,
                    details={"package": pkg, "installed": inst_ver, "fixed": fix_ver, "imported_file": filename},
                )
            )
    return observations


def parse_sbom_bytes(
    raw_bytes: bytes,
    filename: str = "sbom.json",
    default_asset: str = "",
) -> list[Observation]:
    """Parse CycloneDX or SPDX JSON SBOMs into Observations (vulnerabilities + component inventory)."""
    doc = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    now = utc_now()
    observations: list[Observation] = []

    if doc.get("bomFormat") == "CycloneDX" or "components" in doc:
        comp_name = (
            default_asset
            or doc.get("metadata", {}).get("component", {}).get("name")
            or "cyclonedx-app"
        )
        vulns = doc.get("vulnerabilities") or []
        for v in vulns:
            vid = v.get("id") or ""
            ratings = v.get("ratings") or []
            cvss = 5.0
            if ratings and isinstance(ratings, list):
                score = ratings[0].get("score")
                sev = str(ratings[0].get("severity") or "").lower()
                cvss = float(score) if score is not None else LEVEL_TO_CVSS.get(sev, 5.0)
            cwes = v.get("cwes") or []
            cwe_id = normalize_cwe(str(cwes[0])) if cwes else ""
            observations.append(
                Observation(
                    asset=comp_name,
                    title=f"SBOM Vulnerability {vid}",
                    source="cyclonedx-sbom",
                    evidence=v.get("description") or f"CycloneDX advisory {vid} affecting {comp_name}",
                    observed_at=now,
                    vuln_id=normalize_cve(vid) if vid.upper().startswith("CVE-") else "",
                    service="sbom/dependency",
                    tool_version=f"CycloneDX {doc.get('specVersion', '1.4')}",
                    cvss=cvss,
                    cwe_id=cwe_id,
                    confidence=0.88,
                    details={"imported_file": filename},
                )
            )
        if not vulns:
            comps = doc.get("components") or []
            observations.append(
                Observation(
                    asset=comp_name,
                    title=f"CycloneDX SBOM Inventory Indexed ({len(comps)} components)",
                    source="cyclonedx-sbom",
                    evidence=f"Indexed {len(comps)} software components from {filename}. No embedded vulnerability advisories.",
                    observed_at=now,
                    service="sbom/inventory",
                    cvss=0.0,
                    confidence=0.90,
                    details={"component_count": len(comps)},
                )
            )
    elif "spdxVersion" in doc or "packages" in doc:
        app_name = default_asset or doc.get("name") or "spdx-app"
        pkgs = doc.get("packages") or []
        observations.append(
            Observation(
                asset=app_name,
                title=f"SPDX SBOM Inventory Indexed ({len(pkgs)} packages)",
                source="spdx-sbom",
                evidence=f"SPDX {doc.get('spdxVersion', '')} inventory for {app_name}: {len(pkgs)} packages cataloged.",
                observed_at=now,
                service="sbom/inventory",
                cvss=0.0,
                confidence=0.90,
                details={"package_count": len(pkgs)},
            )
        )
    return observations


def parse_burp_xml(xml_path: str | Path, default_asset: str = "") -> list[Observation]:
    """Parse Burp Suite XML issue exports safely using defusedxml."""
    root = ET.parse(str(xml_path)).getroot()
    now = utc_now()
    observations: list[Observation] = []

    for issue in root.findall(".//issue"):
        name = (issue.findtext("name") or "Burp Web Issue").strip()
        host_el = issue.find("host")
        host = default_asset or (host_el.text.strip() if host_el is not None and host_el.text else "web-app")
        if host.startswith(("http://", "https://")):
            host = re.sub(r"^https?://", "", host).split("/")[0].split(":")[0]
        path_txt = (issue.findtext("path") or "/").strip()
        sev = (issue.findtext("severity") or "medium").strip().lower()
        conf_txt = (issue.findtext("confidence") or "firm").strip().lower()
        detail_txt = _strip_html_tags(issue.findtext("issueDetail") or issue.findtext("issueBackground") or "")
        vuln_class = issue.findtext("vulnerabilityClassifications") or ""
        cwe_m = re.search(r"CWE-(\d+)", f"{vuln_class} {detail_txt}", re.IGNORECASE)
        cve_m = re.search(r"CVE-\d{4}-\d{4,7}", f"{name} {detail_txt}", re.IGNORECASE)

        conf_val = {"certain": 0.95, "firm": 0.82, "tentative": 0.60}.get(conf_txt, 0.75)
        observations.append(
            Observation(
                asset=host,
                title=f"{name} ({path_txt})",
                source="burp-suite",
                evidence=f"Path: {path_txt} | Severity: {sev} | Confidence: {conf_txt}\n{detail_txt[:450]}",
                observed_at=now,
                vuln_id=normalize_cve(cve_m.group(0)) if cve_m else "",
                port="443",
                protocol="tcp",
                service="tcp/443/https",
                tool_version="Burp Suite XML",
                cvss=LEVEL_TO_CVSS.get(sev, 5.3),
                cwe_id=normalize_cwe(cwe_m.group(0)) if cwe_m else "",
                exposed=True,
                confidence=conf_val,
            )
        )
    return observations


def parse_nessus_xml(xml_path: str | Path, default_asset: str = "") -> list[Observation]:
    """Parse Tenable Nessus (.nessus v2 XML) exports safely using defusedxml."""
    root = ET.parse(str(xml_path)).getroot()
    now = utc_now()
    observations: list[Observation] = []

    for rhost in root.findall(".//ReportHost"):
        host_name = default_asset or (rhost.attrib.get("name") or "nessus-host").strip()
        for item in rhost.findall(".//ReportItem"):
            sev_num = int(item.attrib.get("severity", "0") or 0)
            plugin_name = item.attrib.get("pluginName") or "Nessus Finding"
            port = item.attrib.get("port") or ""
            proto = item.attrib.get("protocol") or "tcp"
            svc = item.attrib.get("svc_name") or "unknown"

            # Skip pure informational port chatter only when severity==0 and no CVE
            cves = [c.text.strip() for c in item.findall("cve") if c.text and c.text.strip()]
            if sev_num == 0 and not cves:
                continue

            cvss_txt = item.findtext("cvss3_base_score") or item.findtext("cvss_base_score")
            try:
                cvss = float(cvss_txt) if cvss_txt else {4: 9.3, 3: 7.5, 2: 5.3, 1: 3.1, 0: 0.0}.get(sev_num, 5.0)
            except ValueError:
                cvss = 5.0

            desc = (item.findtext("synopsis") or item.findtext("description") or plugin_name).strip()
            plugin_out = (item.findtext("plugin_output") or "").strip()
            ev = f"{desc}\n{plugin_out[:350]}".strip()

            vuln_id = normalize_cve(cves[0]) if cves else ""
            observations.append(
                Observation(
                    asset=host_name,
                    title=plugin_name,
                    source="nessus",
                    evidence=ev,
                    observed_at=now,
                    vuln_id=vuln_id,
                    port=port if port != "0" else "",
                    protocol=proto,
                    service=f"{proto}/{port}/{svc}" if port and port != "0" else svc,
                    tool_version=f"Nessus Plugin {item.attrib.get('pluginID', '')}",
                    cvss=cvss,
                    exposed=True,
                    confidence=0.90,
                )
            )
    return observations
