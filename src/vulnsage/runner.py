import shutil
import subprocess
import logging
from pathlib import Path
from .integrity import save_raw_evidence_file, AuditLedger

logger = logging.getLogger("vulnsage.runner")

SUPPORTED_TOOLS = {
    "vulnsage-tcp-scanner": {
        "builtin": True,
        "description": "Built-in Pure-Python TCP Port & Banner Scanner (replaces Nmap/Masscan locally)",
        "install_url": "",
        "install_command": "Built-in Engine (No download required)"
    },
    "vulnsage-web-probe": {
        "builtin": True,
        "description": "Built-in Passive HTTP/HTTPS Header (CSP/HSTS/XFO) & TLS Posture Inspector",
        "install_url": "",
        "install_command": "Built-in Engine (No download required)"
    },
    "vulnsage-dns-discovery": {
        "builtin": True,
        "description": "Built-in Python DNS & Asset Surface Resolver (replaces basic Amass lookup)",
        "install_url": "",
        "install_command": "Built-in Engine (No download required)"
    },
    "vulnsage-adapter-bus": {
        "builtin": True,
        "description": "Built-in Multi-Format Report Importer (PDF, SARIF, Trivy, CycloneDX, Burp, Nessus, Nmap, OpenVAS)",
        "install_url": "",
        "install_command": "Built-in Engine (No download required)"
    },
    "nmap": {
        "builtin": False,
        "description": "Optional External CLI: Deep NSE script & OS fingerprinting (Python TCP scanner runs automatically if absent)",
        "install_url": "https://nmap.org/download.html",
        "install_command": "Optional: winget install Insecure.Nmap"
    },
    "amass": {
        "builtin": False,
        "description": "Optional External CLI: Passive subdomain graph enumeration (Python DNS resolver runs automatically if absent)",
        "install_url": "https://github.com/owasp-amass/amass",
        "install_command": "Optional: winget install OWASP.Amass"
    },
    "masscan": {
        "builtin": False,
        "description": "Optional External Linux CLI: High-speed internet-scale SYN scanner",
        "install_url": "https://github.com/robertdavidgraham/masscan",
        "install_command": "Optional (Linux only): apt install masscan"
    }
}

def tool_available(name: str) -> bool:
    meta = SUPPORTED_TOOLS.get(name, {})
    if meta.get("builtin"):
        return True
    return shutil.which(name) is not None

def diagnose_tools() -> dict[str, dict]:
    """Check availability of built-in zero-install engines and optional external scanners."""
    report = {}
    for tool, meta in SUPPORTED_TOOLS.items():
        is_builtin = bool(meta.get("builtin"))
        installed = True if is_builtin else tool_available(tool)
        report[tool] = {
            "available": installed,
            "builtin": is_builtin,
            "path": "built-in (python stdlib)" if is_builtin else (shutil.which(tool) if installed else None),
            "description": meta["description"],
            "install_url": meta["install_url"],
            "install_command": meta["install_command"],
        }
    return report

def run_nmap(target: str, output_dir: Path) -> Path | None:
    if not tool_available("nmap"):
        logger.warning(f"Nmap is not installed or not on PATH. Skipping active port scan for {target}.")
        return None

    safe_target = target.replace(":", "_").replace(".", "_")
    output = output_dir / f"nmap_{safe_target}.xml"
    cmd = ["nmap", "-sV", "--top-ports", "1000", "-oX", str(output), target]

    try:
        res = subprocess.run(cmd, check=False, timeout=1800, capture_output=True, text=True)
        if res.returncode != 0:
            logger.warning(f"Nmap exited with code {res.returncode} for target {target}: {res.stderr.strip()}")
    except subprocess.TimeoutExpired:
        logger.error(f"Nmap scan timed out (1800s limit exceeded) for target: {target}")
        return None
    except OSError as exc:
        logger.error(f"Failed to execute Nmap for target {target}: {exc}")
        return None

    if output.exists() and output.stat().st_size > 0:
        # Preserve untouched raw scanner output in evidence vault
        try:
            content = output.read_bytes()
            meta = save_raw_evidence_file(content, source="nmap", target=target, evidence_dir=output_dir / "raw_evidence")
            ledger = AuditLedger(output_dir / "audit_ledger.jsonl")
            ledger.append_event(
                event_type="RAW_EVIDENCE_ACQUIRED",
                actor="runner:nmap",
                data={"target": target, "file_name": meta["file_name"], "sha256": meta["sha256"], "size_bytes": meta["size_bytes"]}
            )
        except Exception as exc:
            logger.warning(f"Failed to archive raw evidence: {exc}")
        return output

    return None

def run_amass(target: str, output_dir: Path) -> Path | None:
    if not tool_available("amass"):
        logger.warning(f"Amass is not installed. Skipping passive subdomain discovery for {target}.")
        return None

    output = output_dir / "amass.txt"
    cmd = ["amass", "enum", "-passive", "-d", target, "-o", str(output)]

    try:
        res = subprocess.run(cmd, check=False, timeout=1800, capture_output=True, text=True)
        if res.returncode != 0:
            logger.warning(f"Amass exited with code {res.returncode}: {res.stderr.strip()}")
    except subprocess.TimeoutExpired:
        logger.error(f"Amass enumeration timed out for target: {target}")
        return None
    except OSError as exc:
        logger.error(f"Failed to execute Amass for target {target}: {exc}")
        return None

    if output.exists() and output.stat().st_size > 0:
        try:
            content = output.read_bytes()
            meta = save_raw_evidence_file(content, source="amass", target=target, evidence_dir=output_dir / "raw_evidence")
            ledger = AuditLedger(output_dir / "audit_ledger.jsonl")
            ledger.append_event(
                event_type="RAW_EVIDENCE_ACQUIRED",
                actor="runner:amass",
                data={"target": target, "file_name": meta["file_name"], "sha256": meta["sha256"], "size_bytes": meta["size_bytes"]}
            )
        except Exception:
            pass
        return output

    return None

def run_masscan(target: str, output_dir: Path) -> Path | None:
    return None

def run_optional_tool(name: str, target: str, output_dir: Path) -> None:
    return None
