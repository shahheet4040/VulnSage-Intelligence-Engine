import argparse
import json
from pathlib import Path
from .scope import load_scope, require_confirmation, ScopeError
from .models import Observation, utc_now
from .correlate import correlate
from .history import compare_snapshots
from .reporting import build_report, write_report
from .runner import run_nmap, run_amass
from .adapters.nmap import parse_nmap_xml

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
    write_report(report, Path(out) / "vulnsage_demo_report.json")
    print(f"Demo report written to {Path(out) / 'vulnsage_demo_report.json'}")

def assess(scope_path: str, confirmed: bool, out: str) -> None:
    scope = load_scope(scope_path)
    require_confirmation(scope, confirmed)
    output = Path(out)
    output.mkdir(parents=True, exist_ok=True)
    observations = []
    for target in scope["targets"]:
        xml = run_nmap(target, output)
        if xml:
            observations.extend(parse_nmap_xml(str(xml)))
        # Amass is only run for DNS hostnames, never IP literals.
        import ipaddress
        try: ipaddress.ip_address(target); is_ip = True
        except ValueError: is_ip = False
        if is_ip:
            continue
        # Passive Amass can discover names outside the exact target list.
        # Store as intelligence only; do not scan discovered names automatically.
        amass_file = run_amass(target, output)
        if amass_file:
            (output / "amass_discovered_assets.txt").write_text(
                amass_file.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    groups = correlate(observations)
    previous = output / "latest_report.json"
    history = compare_snapshots(str(previous) if previous.exists() else None, groups)
    report = build_report(groups, history, scope)
    write_report(report, output / "latest_report.json")
    write_report(report, output / f"assessment_{report['generated_at'][:10]}.json")
    print(f"Assessment complete: {len(groups)} correlated groups. Review {previous}")

def main():
    parser = argparse.ArgumentParser(prog="vulnsage", description="Evidence-driven vulnerability intelligence")
    sub = parser.add_subparsers(dest="command", required=True)
    d = sub.add_parser("demo", help="Generate a synthetic offline report")
    d.add_argument("--out", default="reports")
    v = sub.add_parser("validate-scope", help="Validate an authorisation scope file")
    v.add_argument("--scope", required=True)
    a = sub.add_parser("assess", help="Run a conservative assessment on explicitly authorised targets")
    a.add_argument("--scope", required=True)
    a.add_argument("--confirm-scope", action="store_true")
    a.add_argument("--out", default="reports")
    args = parser.parse_args()
    try:
        if args.command == "demo": demo(args.out)
        elif args.command == "validate-scope":
            scope = load_scope(args.scope)
            print(json.dumps(scope, indent=2))
        elif args.command == "assess": assess(args.scope, args.confirm_scope, args.out)
    except (ScopeError, OSError, ValueError) as exc:
        parser.error(str(exc))

if __name__ == "__main__":
    main()
