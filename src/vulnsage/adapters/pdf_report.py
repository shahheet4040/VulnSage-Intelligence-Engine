import json
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..models import Observation, utc_now, normalize_cve, normalize_cwe

logger = logging.getLogger("vulnsage.adapters.pdf_report")

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CWE_RE = re.compile(r"\bCWE-(\d{1,5})\b", re.IGNORECASE)
CVSS_RE = re.compile(r"(?:cvss(?:\s*v?[234](?:\.\d)?)?(?:\s*score)?\s*[:=]?\s*)(\d{1,2}(?:\.\d)?)", re.IGNORECASE)
SEV_RE = re.compile(r"\b(critical|high|medium|low|informational|info)\b", re.IGNORECASE)
HOST_OR_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    r"|https?://[^\s/$.?#].[^\s]*",
    re.IGNORECASE,
)
PORT_RE = re.compile(r"\b(?:port\s*[:=]?\s*|/)(\d{1,5})(?:/(tcp|udp))?\b", re.IGNORECASE)

SEVERITY_TO_CVSS = {
    "critical": 9.3,
    "high": 7.8,
    "medium": 5.3,
    "low": 3.1,
    "informational": 0.0,
    "info": 0.0,
}

COMMON_WEB_FINDING_PATTERNS = [
    ("SQL Injection", 8.8, "CWE-89"),
    ("Cross-Site Scripting", 6.1, "CWE-79"),
    ("XSS", 6.1, "CWE-79"),
    ("Cross-Site Request Forgery", 6.5, "CWE-352"),
    ("CSRF", 6.5, "CWE-352"),
    ("Server-Side Request Forgery", 8.2, "CWE-918"),
    ("SSRF", 8.2, "CWE-918"),
    ("Remote Code Execution", 9.8, "CWE-94"),
    ("Command Injection", 9.8, "CWE-78"),
    ("Path Traversal", 7.5, "CWE-22"),
    ("Directory Listing", 5.3, "CWE-548"),
    ("Missing Content-Security-Policy", 4.3, "CWE-693"),
    ("Missing Strict-Transport-Security", 5.3, "CWE-319"),
    ("Missing X-Frame-Options", 4.3, "CWE-1021"),
    ("Clickjacking", 4.3, "CWE-1021"),
    ("Weak TLS", 5.9, "CWE-326"),
    ("SSL/TLS", 5.3, "CWE-326"),
    ("Broken Authentication", 8.1, "CWE-287"),
    ("Open Redirect", 4.7, "CWE-601"),
    ("CORS Misconfiguration", 6.5, "CWE-942"),
    ("Outdated Component", 6.5, "CWE-1104"),
    ("Sensitive Data Exposure", 6.5, "CWE-200"),
]


def extract_text_from_pdf_bytes(pdf_bytes: bytes) -> str:
    """Extract readable text from PDF bytes using PyMuPDF (fitz) with pdfplumber fallback."""
    if not pdf_bytes:
        return ""

    # 1. Try PyMuPDF (fitz)
    try:
        import fitz  # PyMuPDF

        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        pages = [page.get_text("text") or "" for page in doc]
        doc.close()
        text = "\n".join(pages).strip()
        if text:
            return text
    except Exception as exc:
        logger.debug(f"PyMuPDF extraction failed, trying pdfplumber: {exc}")

    # 2. Try pdfplumber
    try:
        import io
        import pdfplumber

        with pdfplumber.open(io.BytesIO(pdf_bytes)) as pdf:
            pages = [p.extract_text() or "" for p in pdf.pages]
        text = "\n".join(pages).strip()
        if text:
            return text
    except Exception as exc:
        logger.debug(f"pdfplumber extraction skipped: {exc}")

    # 3. Try pure-Python pypdf
    try:
        import io
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(pdf_bytes))
        pages = [(page.extract_text() or "") for page in reader.pages]
        text = "\n".join(pages).strip()
        if text:
            return text
    except Exception as exc:
        logger.warning(f"PDF text extraction failed: {exc}")

    # 3. Optional OCR fallback (pytesseract + PyMuPDF + Pillow) for scanned image-only PDFs
    try:
        import io
        import fitz
        import pytesseract
        from PIL import Image

        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        ocr_pages = []
        for page in doc[:15]:  # bound OCR latency on large scans
            pix = page.get_pixmap(dpi=200)
            img = Image.open(io.BytesIO(pix.tobytes("png")))
            ocr_pages.append(pytesseract.image_to_string(img) or "")
        doc.close()
        return "\n".join(ocr_pages).strip()
    except Exception as exc:
        logger.debug(f"OCR fallback skipped/unavailable: {exc}")
        return ""


def _infer_asset_from_text(text: str, default_asset: str = "") -> str:
    if default_asset and default_asset.strip():
        return default_asset.strip()
    for match in HOST_OR_IP_RE.finditer(text[:6000]):
        val = match.group(0).strip().rstrip(".,;)")
        if val.lower().startswith(("http://", "https://")):
            parsed = urlparse(val)
            if parsed.hostname:
                return parsed.hostname
        elif val:
            return val
    return "uploaded-report-target"


def _extract_cvss_near(snippet: str) -> float:
    m = CVSS_RE.search(snippet)
    if m:
        try:
            score = float(m.group(1))
            if 0.0 <= score <= 10.0:
                return score
        except ValueError:
            pass
    sev_m = SEV_RE.search(snippet)
    if sev_m:
        return SEVERITY_TO_CVSS.get(sev_m.group(1).lower(), 5.0)
    return 0.0


def parse_security_text(
    text: str,
    source_name: str = "pdf-report",
    filename: str = "report.pdf",
    default_asset: str = "",
) -> list[Observation]:
    """
    Parse unstructured or semi-structured vulnerability report text (from PDF or TXT)
    into normalized Observation objects without dropping distinct findings.
    """
    if not text or not text.strip():
        return []

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    primary_asset = _infer_asset_from_text(text, default_asset=default_asset)
    observations: list[Observation] = []
    seen_keys: set[tuple[str, str, str]] = set()
    now = utc_now()

    # Pass 1: Extract every CVE with local context window
    for idx, line in enumerate(lines):
        cves = CVE_RE.findall(line)
        if not cves:
            continue

        start = max(0, idx - 2)
        end = min(len(lines), idx + 4)
        context = "\n".join(lines[start:end])

        cwe_m = CWE_RE.search(line) or CWE_RE.search(context)
        cwe_id = normalize_cwe(cwe_m.group(0)) if cwe_m else ""
        cvss = _extract_cvss_near(line) or _extract_cvss_near(context)
        port_m = PORT_RE.search(context)
        port = port_m.group(1) if port_m and 1 <= int(port_m.group(1)) <= 65535 else ""
        proto = (port_m.group(2) or "tcp").lower() if port_m else "tcp"
        asset = _infer_asset_from_text(context, default_asset=default_asset or primary_asset)

        for raw_cve in cves:
            cve = normalize_cve(raw_cve)
            dedup_key = (asset.lower(), cve, port)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            # Build concise title from surrounding line
            clean_title = re.sub(r"\s+", " ", line).strip()
            if len(clean_title) > 95:
                clean_title = f"{cve} ({filename})"
            elif clean_title.upper() == cve:
                clean_title = f"Vulnerability {cve} detected in {filename}"

            observations.append(
                Observation(
                    asset=asset,
                    title=clean_title,
                    source=source_name,
                    evidence=f"[{filename}] {context}",
                    observed_at=now,
                    vuln_id=cve,
                    port=port,
                    protocol=proto,
                    service=f"{proto}/{port}" if port else "report-finding",
                    tool_version=source_name,
                    cvss=cvss if cvss > 0 else 5.0,
                    cwe_id=cwe_id,
                    confidence=0.80,
                    details={"imported_file": filename, "parser": "pdf_text_cve"},
                )
            )

    # Pass 2: Extract named web/app security findings even if no CVE is listed
    for idx, line in enumerate(lines):
        if CVE_RE.search(line):
            continue
        matched_pattern = None
        for label, default_cvss, default_cwe in COMMON_WEB_FINDING_PATTERNS:
            if label.lower() in line.lower():
                matched_pattern = (label, default_cvss, default_cwe)
                break
        if not matched_pattern:
            continue

        label, default_cvss, default_cwe = matched_pattern
        start = max(0, idx - 1)
        end = min(len(lines), idx + 3)
        context = "\n".join(lines[start:end])
        asset = _infer_asset_from_text(context, default_asset=default_asset or primary_asset)
        dedup_key = (asset.lower(), label.lower(), "")
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        cvss = _extract_cvss_near(line) or _extract_cvss_near(context) or default_cvss
        cwe_m = CWE_RE.search(line) or CWE_RE.search(context)
        cwe_id = normalize_cwe(cwe_m.group(0)) if cwe_m else default_cwe

        observations.append(
            Observation(
                asset=asset,
                title=line[:110] if len(line) <= 110 else label,
                source=source_name,
                evidence=f"[{filename}] {context}",
                observed_at=now,
                vuln_id="",
                service="web/http",
                port="443" if "tls" in label.lower() or "https" in context.lower() else "",
                protocol="tcp",
                tool_version=source_name,
                cvss=cvss,
                cwe_id=cwe_id,
                exposed=True,
                confidence=0.70,
                details={"imported_file": filename, "parser": "pdf_text_pattern", "matched_category": label},
            )
        )

    # Pass 3: Fallback if report has text but no standard CVE or pattern keyword
    if not observations:
        preview = "\n".join(lines[:12])[:900]
        observations.append(
            Observation(
                asset=primary_asset,
                title=f"Imported Security Document Summary ({filename})",
                source=source_name,
                evidence=f"[{filename}] Extracted report excerpt:\n{preview}",
                observed_at=now,
                service="document-import",
                tool_version=source_name,
                cvss=0.0,
                confidence=0.50,
                details={"imported_file": filename, "parser": "pdf_summary_fallback"},
            )
        )

    return observations


def parse_pdf_report_bytes(
    pdf_bytes: bytes,
    filename: str = "report.pdf",
    default_asset: str = "",
) -> list[Observation]:
    """Parse an uploaded PDF vulnerability/pentest report into Observation objects."""
    text = extract_text_from_pdf_bytes(pdf_bytes)
    if not text:
        raise ValueError(f"Could not extract selectable text from PDF '{filename}'. If it is a scanned image PDF, OCR is required.")
    return parse_security_text(text, source_name="pdf-report", filename=filename, default_asset=default_asset)


def parse_json_report_bytes(
    raw_bytes: bytes,
    filename: str = "report.json",
    default_asset: str = "",
) -> list[Observation]:
    """Parse JSON vulnerability reports (VulnSage JSON, Nuclei JSON/JSONL, ZAP, or generic findings arrays)."""
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        raise ValueError(f"Uploaded JSON file '{filename}' is empty.")

    records: list[dict[str, Any]] = []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            records = [r for r in parsed if isinstance(r, dict)]
        elif isinstance(parsed, dict):
            if "findings" in parsed and isinstance(parsed["findings"], list):
                # VulnSage or generic findings wrapper
                for f in parsed["findings"]:
                    if isinstance(f, dict):
                        records.append(f)
            elif "site" in parsed and isinstance(parsed["site"], list):
                # OWASP ZAP JSON format
                for site in parsed["site"]:
                    site_name = site.get("@name") or site.get("@host") or default_asset or "web-app"
                    for alert in site.get("alerts", []):
                        records.append({
                            "asset": site_name,
                            "title": alert.get("name") or alert.get("alert") or "ZAP Alert",
                            "description": alert.get("desc", ""),
                            "cwe": alert.get("cweid", ""),
                            "severity": alert.get("riskdesc", "Medium").split(" ")[0],
                            "source": "owasp-zap",
                        })
            else:
                records = [parsed]
    except json.JSONDecodeError:
        # Try JSONL (e.g. Nuclei JSONL output)
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                continue

    if not records:
        return parse_security_text(text, source_name="json-report", filename=filename, default_asset=default_asset)

    now = utc_now()
    observations: list[Observation] = []
    for rec in records:
        info = rec.get("info", {}) if isinstance(rec.get("info"), dict) else {}
        asset = str(
            rec.get("asset")
            or rec.get("host")
            or rec.get("ip")
            or rec.get("matched-at")
            or rec.get("url")
            or default_asset
            or "imported-target"
        )
        if asset.startswith(("http://", "https://")):
            parsed_url = urlparse(asset)
            if parsed_url.hostname:
                asset = parsed_url.hostname

        title = str(rec.get("title") or rec.get("name") or info.get("name") or "Imported Security Finding")
        cve_raw = str(rec.get("cve") or rec.get("vuln_id") or "")
        if not cve_raw and isinstance(info.get("classification"), dict):
            cves = info["classification"].get("cve-id") or []
            if isinstance(cves, list) and cves:
                cve_raw = str(cves[0])

        sev_raw = str(rec.get("severity") or info.get("severity") or "").lower()
        cvss = rec.get("cvss")
        if cvss is None:
            cvss = SEVERITY_TO_CVSS.get(sev_raw, 5.0 if cve_raw else 3.0)

        evidence = str(
            rec.get("evidence")
            or rec.get("description")
            or info.get("description")
            or json.dumps(rec)[:600]
        )

        observations.append(
            Observation(
                asset=asset,
                title=title,
                source=str(rec.get("source") or ("nuclei" if info else "json-report")),
                evidence=evidence,
                observed_at=str(rec.get("observed_at") or rec.get("timestamp") or now),
                vuln_id=normalize_cve(cve_raw) if cve_raw else "",
                port=str(rec.get("port") or ""),
                protocol=str(rec.get("protocol") or "tcp"),
                service=str(rec.get("service") or "web/app"),
                tool_version=filename,
                cvss=float(cvss or 0.0),
                cwe_id=normalize_cwe(str(rec.get("cwe") or rec.get("cwe_id") or "")),
                exposed=bool(rec.get("exposed", True)),
                confidence=float(rec.get("confidence") or 0.80),
                details={"imported_file": filename, "parser": "json_report"},
            )
        )

    return observations
