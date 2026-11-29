import shutil
import subprocess
import logging
from pathlib import Path

logger = logging.getLogger("vulnsage.runner")

SUPPORTED_TOOLS = {
    "nmap": {
        "description": "Network port and service detection scanner",
        "install_url": "https://nmap.org/download.html",
        "install_command": "winget install Insecure.Nmap  # or 'brew install nmap' / 'apt install nmap'"
    },
    "amass": {
        "description": "In-depth Attack Surface Mapping and Asset Discovery",
        "install_url": "https://github.com/owasp-amass/amass",
        "install_command": "winget install OWASP.Amass  # or 'brew install amass'"
    },
    "masscan": {
        "description": "Mass IP port scanner",
        "install_url": "https://github.com/robertdavidgraham/masscan",
        "install_command": "apt install masscan"
    }
}

def tool_available(name: str) -> bool:
    return shutil.which(name) is not None

def diagnose_tools() -> dict[str, dict]:
    """Check availability of external scanners and return actionable setup guidance."""
    report = {}
    for tool, meta in SUPPORTED_TOOLS.items():
        installed = tool_available(tool)
        report[tool] = {
            "available": installed,
            "path": shutil.which(tool) if installed else None,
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

    return output if output.exists() and output.stat().st_size > 0 else None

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

    return output if output.exists() and output.stat().st_size > 0 else None

def run_masscan(target: str, output_dir: Path) -> Path | None:
    # Masscan is deliberately not auto-run by default: it is high-volume and
    # requires operator-selected rate/interface configuration.
    return None

def run_optional_tool(name: str, target: str, output_dir: Path) -> None:
    # Placeholder registry: avoid guessing flags across tool versions.
    return None
