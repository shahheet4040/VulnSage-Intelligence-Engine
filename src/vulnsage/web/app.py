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

logger = logging.getLogger("vulnsage.web")

app = FastAPI(title="VulnSage Intelligence Engine", version="0.1.0")
REPORTS_DIR = Path("reports")

class ScopePayload(BaseModel):
    authorised_by: str
    purpose: str
    targets: list[str]
    excluded_targets: list[str] = []
    confirmed: bool = True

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
        [p.name for p in REPORTS_DIR.glob("*.json")],
        key=lambda name: (not name.startswith("latest"), name),
        reverse=False
    )
    return {"reports": files}

@app.get("/api/reports/{filename}")
def get_report(filename: str) -> dict[str, Any]:
    """Fetch the contents of a specific assessment report."""
    safe_name = Path(filename).name  # Prevent directory traversal
    report_file = REPORTS_DIR / safe_name
    if not report_file.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    try:
        content = report_file.read_text(encoding="utf-8", errors="replace")
        return json.loads(content)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to read report: {exc}")

@app.post("/api/demo")
def trigger_demo() -> dict[str, Any]:
    """Generate and return a synthetic offline assessment."""
    try:
        run_demo_cli(str(REPORTS_DIR))
        demo_path = REPORTS_DIR / "vulnsage_demo_report.json"
        return json.loads(demo_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Demo execution failed: {exc}")

@app.post("/api/assess")
def trigger_assessment(payload: ScopePayload) -> dict[str, Any]:
    """Execute an assessment based on the provided target scope."""
    if not payload.confirmed:
        raise HTTPException(status_code=400, detail="Explicit confirmation (--confirm-scope) is required.")

    # Write temporary scope file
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
            return json.loads(latest.read_text(encoding="utf-8"))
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

@app.get("/api/doctor")
def get_diagnostics() -> dict[str, Any]:
    """Return live system health diagnostics."""
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    tools = diagnose_tools()
    return {
        "python_version": py_ver,
        "reports_dir": str(REPORTS_DIR.resolve()),
        "tools": tools
    }

@app.post("/api/doctor/repair")
def repair_snapshots() -> dict[str, Any]:
    """Auto-repair and quarantine corrupted snapshot files."""
    repaired = 0
    if REPORTS_DIR.exists():
        for json_file in REPORTS_DIR.glob("*.json"):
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
    print(f"  VulnSage Intelligence Engine - Web Dashboard")
    print(f"  Access URL: {url}")
    print(f"  Press CTRL+C to stop the server")
    print("=" * 65)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    uvicorn.run(app, host=host, port=port, log_level="info")
