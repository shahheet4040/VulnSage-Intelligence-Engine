import json
import logging
import sys
import webbrowser
from pathlib import Path
from typing import Any
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
import uvicorn

from .ui import DASHBOARD_HTML
from ..cli import demo as run_demo_cli, assess as run_assess_cli
from ..runner import diagnose_tools
from ..scope import ScopeError
from ..review import record_review, load_reviews, apply_reviews_to_report
from ..integrity import AuditLedger

logger = logging.getLogger("vulnsage.web")

app = FastAPI(title="VulnSage Intelligence Engine", version="0.2.0")
REPORTS_DIR = Path("reports")

class ScopePayload(BaseModel):
    authorised_by: str
    purpose: str
    targets: list[str]
    excluded_targets: list[str] = []
    confirmed: bool = True

class ReviewPayload(BaseModel):
    group_id: str
    status: str
    analyst: str
    notes: str = ""

@app.get("/", response_class=HTMLResponse)
def index() -> str:
    """Serve the single-page responsive vulnerability intelligence dashboard."""
    return DASHBOARD_HTML

@app.get("/api/reports")
def list_reports() -> dict[str, list[str]]:
    """List all available JSON assessment reports in chronological order."""
    if not REPORTS_DIR.exists():
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    files = sorted(
        [p.name for p in REPORTS_DIR.glob("*.json") if not p.name.startswith("analyst_reviews")],
        key=lambda name: (not name.startswith("latest"), name),
        reverse=False
    )
    return {"reports": files}

@app.get("/api/reports/{filename}")
def get_report(filename: str) -> dict[str, Any]:
    """Fetch the contents of a specific assessment report with latest analyst reviews merged."""
    safe_name = Path(filename).name
    report_file = REPORTS_DIR / safe_name
    if not report_file.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    try:
        content = report_file.read_text(encoding="utf-8", errors="replace")
        data = json.loads(content)
        # Always merge live analyst reviews
        data = apply_reviews_to_report(data, reports_dir=REPORTS_DIR)
        return data
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to read report: {exc}")

@app.get("/api/reports/{filename}/html", response_class=HTMLResponse)
def get_report_html(filename: str) -> str:
    """Fetch printable presentation-grade HTML report."""
    safe_name = Path(filename).name
    html_file = REPORTS_DIR / f"{Path(safe_name).stem}.html"
    if not html_file.exists():
        raise HTTPException(status_code=404, detail="HTML report not found. Regenerate assessment report.")
    return html_file.read_text(encoding="utf-8", errors="replace")

@app.get("/api/threat-intel/{cve_id}")
def get_cve_threat_intel(cve_id: str) -> dict[str, Any]:
    """Query threat intelligence for a CVE ID."""
    from ..threat_intel import ThreatIntelEngine
    engine = ThreatIntelEngine(REPORTS_DIR / "threat_intel_cache.json")
    return engine.query_cve(cve_id)

@app.post("/api/demo")
def trigger_demo() -> dict[str, Any]:
    """Generate and return a synthetic offline assessment."""
    try:
        run_demo_cli(str(REPORTS_DIR))
        demo_path = REPORTS_DIR / "vulnsage_demo_report.json"
        data = json.loads(demo_path.read_text(encoding="utf-8"))
        return apply_reviews_to_report(data, reports_dir=REPORTS_DIR)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Demo execution failed: {exc}")

@app.post("/api/assess")
def trigger_assessment(payload: ScopePayload) -> dict[str, Any]:
    """Execute an assessment based on the provided target scope."""
    if not payload.confirmed:
        raise HTTPException(status_code=400, detail="Explicit confirmation (--confirm-scope) is required.")

    temp_scope = REPORTS_DIR / ".active_scope.json"
    temp_scope.write_text(json.dumps({
        "authorised_by": payload.authorised_by,
        "purpose": payload.purpose,
        "targets": payload.targets,
        "excluded_targets": payload.excluded_targets
    }, indent=2), encoding="utf-8")

    try:
        run_assess_cli(str(temp_scope), confirmed=True, out=str(REPORTS_DIR))
        latest = REPORTS_DIR / "latest_report.json"
        if latest.exists():
            data = json.loads(latest.read_text(encoding="utf-8"))
            return apply_reviews_to_report(data, reports_dir=REPORTS_DIR)
        raise HTTPException(status_code=500, detail="Assessment finished but latest_report.json was not created.")
    except ScopeError as exc:
        raise HTTPException(status_code=400, detail=f"Scope validation error: {exc}")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Assessment error: {exc}")
    finally:
        if temp_scope.exists():
            try:
                temp_scope.unlink()
            except OSError:
                pass

class ImportPayload(BaseModel):
    nmap_path: str = ""
    openvas_path: str = ""

@app.post("/api/import-reports")
def trigger_import(payload: ImportPayload) -> dict[str, Any]:
    """Import and cross-correlate Nmap and OpenVAS XML reports."""
    from ..importer import import_scan_reports
    try:
        rep = import_scan_reports(
            nmap_path=payload.nmap_path if payload.nmap_path else None,
            openvas_path=payload.openvas_path if payload.openvas_path else None,
            output_dir=REPORTS_DIR
        )
        return apply_reviews_to_report(rep, reports_dir=REPORTS_DIR)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

@app.post("/api/evaluate")
def trigger_evaluation(report_name: str = "latest_report.json") -> dict[str, Any]:
    """Run research benchmark metrics against ground truth."""
    from ..evaluation import evaluate_assessment
    rf = REPORTS_DIR / Path(report_name).name
    if not rf.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    gt_file = Path("research/ground_truth_sample.json")
    if not gt_file.exists():
        raise HTTPException(status_code=404, detail="Ground truth benchmark file not found")
    report_data = json.loads(rf.read_text(encoding="utf-8"))
    gt_data = json.loads(gt_file.read_text(encoding="utf-8"))
    return evaluate_assessment(report_data, gt_data)

@app.post("/api/findings/review")
def submit_finding_review(payload: ReviewPayload) -> dict[str, Any]:
    """Record an analyst verification decision for a finding."""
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
    """Verify chain-of-custody audit ledger."""
    ledger = AuditLedger(REPORTS_DIR / "audit_ledger.jsonl")
    result = ledger.verify_chain()
    return result

@app.get("/api/ledger")
def get_ledger_blocks() -> dict[str, Any]:
    """Retrieve the recent blocks in the tamper-evident audit ledger."""
    ledger_file = REPORTS_DIR / "audit_ledger.jsonl"
    if not ledger_file.exists():
        AuditLedger(ledger_file)
    blocks = []
    try:
        with open(ledger_file, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    blocks.append(json.loads(line))
        return {"blocks": blocks[-30:]}  # Return most recent 30 blocks
    except Exception as exc:
        return {"blocks": [], "error": str(exc)}

@app.get("/api/doctor")
def get_diagnostics() -> dict[str, Any]:
    """Return live system health diagnostics."""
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

@app.post("/api/doctor/repair")
def repair_snapshots() -> dict[str, Any]:
    """Auto-repair and quarantine corrupted snapshot files."""
    repaired = 0
    if REPORTS_DIR.exists():
        for json_file in REPORTS_DIR.glob("*.json"):
            if json_file.name == "analyst_reviews.json":
                continue
            try:
                content = json_file.read_text(encoding="utf-8", errors="replace")
                if content.strip():
                    json.loads(content)
            except Exception:
                backup = json_file.with_suffix(f".corrupt_{json_file.stem}.bak")
                try:
                    json_file.rename(backup)
                    repaired += 1
                except OSError:
                    pass
    return {"message": f"Storage checked. Repaired/quarantined {repaired} corrupted file(s).", "repaired_count": repaired}

def start_server(host: str = "127.0.0.1", port: int = 8000, open_browser: bool = True) -> None:
    """Launch the VulnSage web interface."""
    url = f"http://{host}:{port}"
    print("=" * 65)
    print(f"  VulnSage Intelligence Engine - Web Dashboard v0.2.0")
    print(f"  Access URL: {url}")
    print(f"  Press CTRL+C to stop the server")
    print("=" * 65)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    uvicorn.run(app, host=host, port=port, log_level="info")
