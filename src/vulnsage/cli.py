import argparse
import json
import sys
from pathlib import Path
from .scope import load_scope, require_confirmation, ScopeError
from .models import Observation, utc_now
from .correlate import correlate
from .history import compare_snapshots
from .reporting import build_report, write_report
from .runner import run_nmap, run_amass, diagnose_tools, tool_available
from .adapters.nmap import parse_nmap_xml

def doctor(reports_dir: str = "reports", auto_repair: bool = True) -> int:
    """Run health check on environment, tools, and report storage with auto-repair."""
    print("=" * 60)
    print(" VulnSage Environment & Health Diagnostic")
    print("=" * 60)

    # 1. Python version check
    py_ver = sys.version_info
    py_ok = py_ver >= (3, 10)
    print(f"[*] Python Version: {py_ver.major}.{py_ver.minor}.{py_ver.micro} -> {'[OK]' if py_ok else '[FAILED: >=3.10 required]'}")

    # 2. Output directory check & self-repair
    rep_path = Path(reports_dir)
    try:
        rep_path.mkdir(parents=True, exist_ok=True)
        test_file = rep_path / ".perm_check"
        test_file.write_text("ok", encoding="utf-8")
        test_file.unlink()
        print(f"[*] Report Storage: '{rep_path.resolve()}' -> [OK: Writable]")
    except OSError as exc:
        print(f"[*] Report Storage: '{rep_path.resolve()}' -> [FAILED: {exc}]")

    # 3. Check for corrupted snapshot files and repair them
    repaired_count = 0
    if rep_path.exists():
        for json_file in rep_path.glob("*.json"):
            try:
                content = json_file.read_text(encoding="utf-8", errors="replace")
                if content.strip():
                    json.loads(content)
            except Exception as exc:
                if auto_repair:
                    corrupt_backup = json_file.with_suffix(f".corrupt_{json_file.stem}.bak")
                    try:
                        json_file.rename(corrupt_backup)
                        print(f"[!] Repaired corrupted file: {json_file.name} -> Backed up to {corrupt_backup.name}")
                        repaired_count += 1
                    except OSError:
                        pass
                else:
                    print(f"[!] Corrupted JSON detected: {json_file.name} ({exc})")

    if repaired_count == 0:
        print("[*] Historical Snapshots: No corrupted files found -> [OK]")

    # 4. Scanner availability
    print("\n[*] Scanner Tool Diagnostics:")
    diag = diagnose_tools()
    for tool, info in diag.items():
        status = f"[INSTALLED: {info['path']}]" if info["available"] else "[NOT FOUND]"
        print(f"    • {tool:<8}: {status}")
        if not info["available"]:
            print(f"      Hint: {info['install_command']}")
            print(f"      Info: {info['install_url']}")

    # 5. Example scope check
    example_scope = Path("examples/scope.example.json")
    if example_scope.exists():
        print(f"\n[*] Scope Template: '{example_scope}' -> [OK]")
    else:
        # Self-repair: create sample scope template if missing
        example_scope.parent.mkdir(parents=True, exist_ok=True)
        sample = {
            "authorised_by": "Lab owner",
            "purpose": "Local vulnerability assessment lab",
            "targets": ["127.0.0.1", "localhost"],
            "excluded_targets": []
        }
        example_scope.write_text(json.dumps(sample, indent=2), encoding="utf-8")
        print(f"\n[*] Scope Template: Created missing '{example_scope}' -> [REPAIRED]")

    print("\n" + "=" * 60)
    print(" Diagnostic Complete. Run 'vulnsage demo' to test offline simulation.")
    print("=" * 60)
    return 0

def demo(out: str) -> None:
    sample = [
        Observation("192.0.2.10", "Open service: https", "nmap", "TCP/443 open; https nginx", utc_now(),
                    service="tcp/443/https", confidence=.9, exposed=True),
        Observation("192.0.2.10", "TLS configuration review required", "whatweb", "https://lab.invalid reports nginx", utc_now(),
                    service="tcp/443/https", confidence=.5, exposed=True),
        Observation("192.0.2.10", "Example CVE finding", "openvas", "Synthetic demonstration evidence", utc_now(),
                    vuln_id="CVE-2024-0001", cvss=8.1, epss=.32, confidence=.7)
    ]
    groups = correlate(sample)
    history = compare_snapshots(None, groups)
    scope = {"authorised_by":"Synthetic demo", "purpose":"Offline sample only", "targets":["192.0.2.10"]}
    report = build_report(groups, history, scope)
    out_file = Path(out) / "vulnsage_demo_report.json"
    write_report(report, out_file)
    print(f"[SUCCESS] Demo report written to: {out_file.resolve()}")
    print(f"         Total correlated findings: {len(groups)}")

def assess(scope_path: str, confirmed: bool, out: str) -> None:
    scope = load_scope(scope_path)
    require_confirmation(scope, confirmed)
    output = Path(out)
    output.mkdir(parents=True, exist_ok=True)

    # Pre-check scanners and guide operator
    if not tool_available("nmap"):
        print("\n[NOTICE] 'nmap' was not found on your system PATH.")
        print("         Active port/service scanning will be skipped.")
        print("         To install Nmap: https://nmap.org/download.html")
        print("         To test offline without scanners: run 'python -m vulnsage demo'\n")

    observations = []
    import ipaddress

    for target in scope["targets"]:
        print(f"[*] Assessing target: {target}")
        # Isolated execution per target with error recovery
        try:
            xml = run_nmap(target, output)
            if xml:
                parsed = parse_nmap_xml(str(xml))
                observations.extend(parsed)
                print(f"    • Nmap discovered {len(parsed)} open service observations")
        except Exception as exc:
            print(f"    [!] Error during Nmap scan for {target}: {exc}. Recovering and continuing...")

        try:
            ipaddress.ip_address(target)
            is_ip = True
        except ValueError:
            is_ip = False

        if not is_ip:
            try:
                amass_file = run_amass(target, output)
                if amass_file and amass_file.exists():
                    (output / "amass_discovered_assets.txt").write_text(
                        amass_file.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
                    print(f"    • Passive reconnaissance intelligence logged to amass_discovered_assets.txt")
            except Exception as exc:
                print(f"    [!] Error during Amass discovery for {target}: {exc}. Continuing...")

    groups = correlate(observations)
    previous = output / "latest_report.json"
    history = compare_snapshots(str(previous) if previous.exists() else None, groups)
    report = build_report(groups, history, scope)

    latest_file = output / "latest_report.json"
    dated_file = output / f"assessment_{report['generated_at'][:10]}.json"
    write_report(report, latest_file)
    write_report(report, dated_file)

    print(f"\n[SUCCESS] Assessment complete: {len(groups)} correlated groups.")
    print(f"          Latest report: {latest_file.resolve()}")
    print(f"          Archive snapshot: {dated_file.resolve()}")

def main():
    parser = argparse.ArgumentParser(prog="vulnsage", description="Evidence-driven vulnerability intelligence")
    sub = parser.add_subparsers(dest="command", required=True)

    d = sub.add_parser("demo", help="Generate a synthetic offline report")
    d.add_argument("--out", default="reports", help="Output directory (default: reports)")

    doc = sub.add_parser("doctor", help="Check system health, tool availability, and auto-repair corrupted data")
    doc.add_argument("--out", default="reports", help="Reports directory to inspect")

    v = sub.add_parser("validate-scope", help="Validate an authorisation scope file")
    v.add_argument("--scope", required=True, help="Path to scope.json")

    a = sub.add_parser("assess", help="Run a conservative assessment on explicitly authorised targets")
    a.add_argument("--scope", required=True, help="Path to scope.json")
    a.add_argument("--confirm-scope", action="store_true", help="Explicit confirmation of written authorization")
    a.add_argument("--out", default="reports", help="Output directory (default: reports)")

    ui_cmd = sub.add_parser("ui", help="Launch interactive web dashboard on localhost")
    ui_cmd.add_argument("--host", default="127.0.0.1", help="Host interface (default: 127.0.0.1)")
    ui_cmd.add_argument("--port", type=int, default=8000, help="Port to listen on (default: 8000)")
    ui_cmd.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")

    args = parser.parse_args()
    try:
        if args.command == "demo":
            demo(args.out)
        elif args.command == "doctor":
            doctor(args.out)
        elif args.command == "validate-scope":
            scope = load_scope(args.scope)
            print(json.dumps(scope, indent=2))
        elif args.command == "assess":
            assess(args.scope, args.confirm_scope, args.out)
        elif args.command == "ui":
            from .web.app import start_server
            start_server(host=args.host, port=args.port, open_browser=not args.no_browser)
    except ScopeError as exc:
        print(f"\n[SCOPE ERROR] {exc}")
        sys.exit(1)
    except (OSError, ValueError) as exc:
        print(f"\n[SYSTEM ERROR] {exc}")
        print("Tip: Run 'python -m vulnsage doctor' to diagnose and auto-repair system issues.")
        sys.exit(1)
    except Exception as exc:
        print(f"\n[UNEXPECTED ERROR] {exc}")
        print("Tip: Run 'python -m vulnsage doctor' to verify dependencies and health.")
        sys.exit(1)

if __name__ == "__main__":
    main()
