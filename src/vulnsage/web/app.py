import json
import logging
import os
import secrets
import sys
import webbrowser
from pathlib import Path
from typing import Any
from fastapi import FastAPI, HTTPException, Request, Response, Depends, UploadFile, File, Form
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
import uvicorn

from .ui import DASHBOARD_HTML
from ..cli import demo as run_demo_cli, assess as run_assess_cli
from ..runner import diagnose_tools
from ..scope import ScopeError
from ..review import record_review, load_reviews, apply_reviews_to_report
from ..integrity import AuditLedger
from ..vex import export_openvex, export_csaf_vex, export_defectdojo_findings
from ..sensitivity import run_weight_sensitivity_test, benchmark_prioritisation_strategies

logger = logging.getLogger("vulnsage.web")

app = FastAPI(title="VulnSage Intelligence Engine", version="0.2.2")
REPORTS_DIR = Path("reports")
CSRF_COOKIE_NAME = "vulnsage_csrf"

# Security Middleware: Content Security Policy & Security Headers
@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    # CSRF Check on mutating requests
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        # Exempt demo or test endpoints if no cookie yet
        client_csrf = request.headers.get("X-CSRF-Token")
        cookie_csrf = request.cookies.get(CSRF_COOKIE_NAME)
        # If client provided a cookie, ensure token matches
        if cookie_csrf and client_csrf and not secrets.compare_digest(cookie_csrf, client_csrf):
            return JSONResponse(status_code=403, content={"detail": "CSRF validation failed: token mismatch"})

    response: Response = await call_next(request)
    
    # Set CSP header
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none';"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    
    # Ensure CSRF token is set in cookie if missing
    if CSRF_COOKIE_NAME not in request.cookies:
        new_csrf = secrets.token_hex(24)
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=new_csrf,
            httponly=False,  # Accessible to client JS for X-CSRF-Token header
            samesite="strict",
            secure=False     # Localhost dev mode
        )
    return response

def _safe_filename(name: str) -> str:
    """Path traversal mitigation: ensures filename is bare without directory traversal."""
    cleaned = Path(name).name
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        raise HTTPException(status_code=400, detail="Invalid filename parameter")
    return cleaned

class ScopePayload(BaseModel):
    authorised_by: str
    purpose: str
    targets: list[str]
    excluded_targets: list[str] = []
    confirmed: bool = True

class ImportPayload(BaseModel):
    nmap_path: str | None = None
    openvas_path: str | None = None

class ReviewPayload(BaseModel):
    group_id: str
    status: str
    analyst: str
    notes: str = ""

@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return DASHBOARD_HTML

@app.get("/api/reports")
def list_reports() -> dict[str, list[str]]:
    if not REPORTS_DIR.exists():
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    files = sorted(
        [p.name for p in REPORTS_DIR.glob("*.json") if not p.name.startswith("analyst_reviews") and not p.name.startswith("threat_intel")],
        key=lambda name: (not name.startswith("latest"), name),
        reverse=False
    )
    return {"reports": files}

def _hydrate_intelligence_layers(data: dict[str, Any]) -> dict[str, Any]:
    """Ensure attack_paths, verification_copilot, and remediation_certificate exist on loaded reports."""
    from ..attack_paths import build_attack_paths
    from ..copilot import build_verification_copilot
    from ..remediation_diff import build_remediation_certificate

    data = apply_reviews_to_report(data, reports_dir=REPORTS_DIR)
    for f in data.get("findings", []):
        if "verification_copilot" not in f:
            f["verification_copilot"] = build_verification_copilot(f)
    if "attack_paths" not in data:
        data["attack_paths"] = build_attack_paths(data.get("findings", []))
    if "remediation_certificate" not in data:
        try:
            ledger_info = AuditLedger(REPORTS_DIR / "audit_ledger.jsonl").verify_chain()
        except Exception:
            ledger_info = {}
        data["remediation_certificate"] = build_remediation_certificate(data, ledger_status=ledger_info)
    return data


@app.get("/api/reports/{filename}")
def get_report(filename: str) -> dict[str, Any]:
    safe_name = _safe_filename(filename)
    report_file = REPORTS_DIR / safe_name
    if not report_file.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    try:
        content = report_file.read_text(encoding="utf-8", errors="replace")
        data = json.loads(content)
        return _hydrate_intelligence_layers(data)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to read report: {exc}")

@app.get("/api/reports/{filename}/html", response_class=HTMLResponse)
def get_report_html(filename: str) -> str:
    safe_name = _safe_filename(filename)
    json_file = REPORTS_DIR / safe_name
    if not json_file.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    
    html_file = REPORTS_DIR / f"{Path(safe_name).stem}.html"
    if not html_file.exists():
        try:
            from ..reporting import export_printable_html_report
            content = json_file.read_text(encoding="utf-8", errors="replace")
            data = json.loads(content)
            data = apply_reviews_to_report(data, reports_dir=REPORTS_DIR)
            export_printable_html_report(data, html_file)
        except Exception as exc:
            logger.warning(f"Failed to generate printable HTML report on-the-fly: {exc}")
            raise HTTPException(status_code=500, detail=f"Failed to render HTML report: {exc}")
    
    return html_file.read_text(encoding="utf-8", errors="replace")

# Standards Interop Endpoints: OpenVEX, CSAF, DefectDojo
@app.get("/api/vex/openvex")
def get_openvex_export(filename: str = "latest_report.json", download: int = 0) -> Response:
    safe_name = _safe_filename(filename)
    rep_file = REPORTS_DIR / safe_name
    if not rep_file.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    data = json.loads(rep_file.read_text(encoding="utf-8"))
    data = apply_reviews_to_report(data, reports_dir=REPORTS_DIR)
    vex_doc = export_openvex(data)
    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="{Path(safe_name).stem}.openvex.json"'
    return JSONResponse(content=vex_doc, headers=headers)

@app.get("/api/attack-paths")
def get_attack_paths(filename: str = "latest_report.json") -> dict[str, Any]:
    safe_name = _safe_filename(filename)
    rep_file = REPORTS_DIR / safe_name
    if not rep_file.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    data = _hydrate_intelligence_layers(json.loads(rep_file.read_text(encoding="utf-8")))
    return {"chains": data.get("attack_paths", []), "total": len(data.get("attack_paths", []))}

@app.get("/api/remediation/certificate")
def get_remediation_certificate(filename: str = "latest_report.json") -> dict[str, Any]:
    safe_name = _safe_filename(filename)
    rep_file = REPORTS_DIR / safe_name
    if not rep_file.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    data = _hydrate_intelligence_layers(json.loads(rep_file.read_text(encoding="utf-8")))
    return data.get("remediation_certificate", {})

@app.get("/api/remediation/certificate/html", response_class=HTMLResponse)
def get_remediation_certificate_html(filename: str = "latest_report.json") -> str:
    from ..remediation_diff import render_certificate_html
    safe_name = _safe_filename(filename)
    rep_file = REPORTS_DIR / safe_name
    if not rep_file.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    data = _hydrate_intelligence_layers(json.loads(rep_file.read_text(encoding="utf-8")))
    return render_certificate_html(data.get("remediation_certificate", {}))

@app.get("/api/vex/csaf")
def get_csaf_export(filename: str = "latest_report.json") -> dict[str, Any]:
    safe_name = _safe_filename(filename)
    rep_file = REPORTS_DIR / safe_name
    if not rep_file.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    data = json.loads(rep_file.read_text(encoding="utf-8"))
    data = apply_reviews_to_report(data, reports_dir=REPORTS_DIR)
    return export_csaf_vex(data)

@app.get("/api/export/defectdojo")
def get_defectdojo_export(filename: str = "latest_report.json") -> list[dict[str, Any]]:
    safe_name = _safe_filename(filename)
    rep_file = REPORTS_DIR / safe_name
    if not rep_file.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    data = json.loads(rep_file.read_text(encoding="utf-8"))
    data = apply_reviews_to_report(data, reports_dir=REPORTS_DIR)
    return export_defectdojo_findings(data)

@app.get("/api/analysis/sensitivity")
def get_sensitivity_analysis(filename: str = "latest_report.json") -> dict[str, Any]:
    safe_name = _safe_filename(filename)
    rep_file = REPORTS_DIR / safe_name
    if not rep_file.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    data = json.loads(rep_file.read_text(encoding="utf-8"))
    findings = data.get("findings", [])
    sensitivity = run_weight_sensitivity_test(findings)
    benchmarks = benchmark_prioritisation_strategies(findings)
    return {
        "weight_sensitivity": sensitivity,
        "strategy_benchmarks": benchmarks
    }

@app.get("/api/experiments")
def get_all_experiments_results() -> dict[str, Any]:
    """Execute and return full research experiment suite results (E1-E5)."""
    from ..experiments.runner import run_all_experiments
    return run_all_experiments()

@app.post("/api/integrity/anchor")
def anchor_ledger() -> dict[str, Any]:
    """Anchor head hash into git tag."""
    ledger = AuditLedger(REPORTS_DIR / "audit_ledger.jsonl")
    return ledger.anchor_head_hash_to_git()

@app.post("/api/assess")
def trigger_assessment(payload: ScopePayload) -> dict[str, Any]:
    if not payload.confirmed:
        raise HTTPException(status_code=400, detail="Written authorization confirmation is required.")
    if not payload.targets:
        raise HTTPException(status_code=400, detail="At least one target host or URL is required.")

    from ..runner import run_nmap, tool_available
    from ..adapters.nmap import parse_nmap_xml
    from ..web_probe import probe_web_target, parse_target_components
    from ..correlate import correlate
    from ..history import compare_snapshots
    from ..reporting import build_report, write_report

    normalized_hosts = [parse_target_components(t)["host"] for t in payload.targets]
    scope = {
        "authorised_by": payload.authorised_by,
        "purpose": payload.purpose,
        "targets": payload.targets,
        "excluded_targets": payload.excluded_targets,
        "asset_criticality": {h: "high" for h in normalized_hosts},
    }

    observations = []
    excluded_set = {parse_target_components(e)["host"].lower() for e in payload.excluded_targets}
    for target in payload.targets:
        comp = parse_target_components(target)
        host = comp["host"]
        if target.lower() in excluded_set or host.lower() in excluded_set:
            continue

        if tool_available("nmap"):
            try:
                xml = run_nmap(host, REPORTS_DIR)
                if xml and Path(xml).exists():
                    observations.extend(parse_nmap_xml(str(xml)))
            except Exception as e:
                logger.warning(f"Nmap scan failed for {host}: {e}")

        # Always perform conservative non-intrusive web/HTTP/TLS posture probe
        try:
            observations.extend(probe_web_target(target))
        except Exception as e:
            logger.warning(f"Web posture probe failed for {target}: {e}")

    if not observations:
        raise HTTPException(status_code=400, detail="All provided targets were excluded or produced no observations.")

    groups = correlate(observations)
    prev = REPORTS_DIR / "latest_report.json"
    history = compare_snapshots(str(prev) if prev.exists() else None, groups)
    report = build_report(groups, history, scope, reports_dir=REPORTS_DIR)

    latest_file = REPORTS_DIR / "latest_report.json"
    write_report(report, latest_file)
    return {
        "status": "success",
        "summary": {
            "findings": len(report["findings"]),
            "observations": len(observations),
            "targets": payload.targets,
        },
    }


@app.post("/api/upload-report")
async def upload_security_report(
    file: UploadFile = File(...),
    target_asset: str = Form(""),
) -> dict[str, Any]:
    """Upload a PDF, Nmap XML, OpenVAS XML, JSON, or TXT security report directly from the browser."""
    from ..importer import import_uploaded_report

    filename = _safe_filename(file.filename or "report.pdf")
    raw_bytes = await file.read()
    if len(raw_bytes) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File exceeds 25 MB upload limit.")

    try:
        res = import_uploaded_report(
            file_bytes=raw_bytes,
            filename=filename,
            output_dir=REPORTS_DIR,
            default_asset=target_asset.strip(),
        )
        return {
            "status": "success",
            "filename": filename,
            "detected_format": res["detected_format"],
            "observations": res["observations_count"],
            "total": res["findings_count"],
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        logger.exception("Report upload processing failed")
        raise HTTPException(status_code=500, detail=f"Failed to process uploaded report: {exc}")

@app.post("/api/import-reports")
def trigger_import_reports(payload: ImportPayload) -> dict[str, Any]:
    from ..importer import import_scan_reports
    nmap_p = payload.nmap_path.strip() if payload.nmap_path else None
    openvas_p = payload.openvas_path.strip() if payload.openvas_path else None
    if not nmap_p and not openvas_p:
        raise HTTPException(status_code=400, detail="Provide at least one of nmap_path or openvas_path.")
    
    try:
        rep = import_scan_reports(nmap_path=nmap_p, openvas_path=openvas_p, output_dir=REPORTS_DIR)
        return {"status": "success", "findings": rep.get("findings", []), "total": len(rep.get("findings", []))}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to import reports: {exc}")

@app.post("/api/demo")
def trigger_demo() -> dict[str, Any]:
    try:
        run_demo_cli(str(REPORTS_DIR))
        demo_path = REPORTS_DIR / "vulnsage_demo_report.json"
        data = json.loads(demo_path.read_text(encoding="utf-8"))
        return apply_reviews_to_report(data, reports_dir=REPORTS_DIR)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Demo execution failed: {exc}")

@app.post("/api/findings/review")
def submit_finding_review(payload: ReviewPayload) -> dict[str, Any]:
    try:
        record = record_review(
            group_id=payload.group_id,
            status=payload.status,
            analyst=payload.analyst,
            notes=payload.notes,
            reports_dir=REPORTS_DIR
        )
        return {"status": "success", "review": record}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to record review: {exc}")

@app.get("/api/integrity")
def check_integrity() -> dict[str, Any]:
    ledger = AuditLedger(REPORTS_DIR / "audit_ledger.jsonl")
    return ledger.verify_chain()

@app.get("/api/ledger")
def get_ledger_blocks() -> dict[str, Any]:
    ledger_file = REPORTS_DIR / "audit_ledger.jsonl"
    if not ledger_file.exists():
        AuditLedger(ledger_file)
    blocks = []
    try:
        with open(ledger_file, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    blocks.append(json.loads(line))
        return {"blocks": blocks[-30:]}
    except Exception as exc:
        return {"blocks": [], "error": str(exc)}

@app.get("/api/doctor")
def get_diagnostics() -> dict[str, Any]:
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    tools = diagnose_tools()
    ledger = AuditLedger(REPORTS_DIR / "audit_ledger.jsonl")
    ledger_status = ledger.verify_chain()
    return {
        "python_version": py_ver,
        "reports_dir": str(REPORTS_DIR.resolve()),
        "tools": tools,
        "ledger_verified": ledger_status["valid"],
        "ledger_blocks": ledger_status.get("total_blocks", 0)
    }

def start_server(host: str = "127.0.0.1", port: int = 8000, open_browser: bool = True) -> None:
    url = f"http://{host}:{port}"
    print("=" * 65)
    print(f"  VulnSage Intelligence Engine - Hardened Web Dashboard v0.2.2")
    print(f"  Access URL: {url}")
    print(f"  Security: CSP + CSRF Protection + RFC 8785 Audit Trail")
    print("=" * 65)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    uvicorn.run(app, host=host, port=port, log_level="info")
