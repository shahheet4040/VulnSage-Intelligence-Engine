import shutil
import subprocess
from pathlib import Path

def tool_available(name: str) -> bool:
    return shutil.which(name) is not None

def run_nmap(target: str, output_dir: Path) -> Path | None:
    if not tool_available("nmap"): return None
    output = output_dir / f"nmap_{target.replace(':','_').replace('.','_')}.xml"
    cmd = ["nmap", "-sV", "--top-ports", "1000", "-oX", str(output), target]
    subprocess.run(cmd, check=False, timeout=1800, capture_output=True, text=True)
    return output if output.exists() else None

def run_amass(target: str, output_dir: Path) -> Path | None:
    if not tool_available("amass"): return None
    output = output_dir / "amass.txt"
    subprocess.run(["amass", "enum", "-passive", "-d", target, "-o", str(output)],
                   check=False, timeout=1800, capture_output=True, text=True)
    return output if output.exists() else None

def run_masscan(target: str, output_dir: Path) -> Path | None:
    # Masscan is deliberately not auto-run by default: it is high-volume and
    # requires operator-selected rate/interface configuration.
    return None

def run_optional_tool(name: str, target: str, output_dir: Path) -> None:
    # Placeholder registry: avoid guessing flags across tool versions.
    # Use the dedicated CLI/export workflow for WhatWeb, Dirsearch and OpenVAS.
    return None
