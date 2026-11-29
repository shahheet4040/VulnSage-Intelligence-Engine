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
from .integrity import AuditLedger
from .review import record_review, load_reviews, VALID_STATUSES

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

    # 5. Audit Ledger Chain-of-Custody Check
    ledger = AuditLedger(rep_path / "audit_ledger.jsonl")
    v = ledger.verify_chain()
    if v["valid"]:
        print(f"\n[*] Audit Ledger: Chain of custody verified ({v['total_blocks']} blocks) -> [OK]")
    else:
        print(f"\n[*] Audit Ledger: Verification failed -> [WARNING: {v.get('error')}]")

    # 6. Example scope check
    example_scope = Path("examples/scope.example.json")
    if example_scope.exists():
        print(f"[*] Scope Template: '{example_scope}' -> [OK]")
    else:
        example_scope.parent.mkdir(parents=True, exist_ok=True)
        sample = {
            "authorised_by": "Lab owner",
            "purpose": "Local vulnerability assessment lab",
            "targets": ["127.0.0.1", "localhost"],
            "excluded_targets": []
        }
        example_scope.write_text(json.dumps(sample, indent=2), encoding="utf-8")
        print(f"[*] Scope Template: Created missing '{example_scope}' -> [REPAIRED]")

    print("\n" + "=" * 60)
    print(" Diagnostic Complete. Run 'vulnsage ui' to launch web dashboard.")
    print("=" * 60)
    return 0

def demo(out: str) -> None:
    rep_dir = Path(out)
    rep_dir.mkdir(parents=True, exist_ok=True)

    sample = [
        # 1. Strong CVE Match: Same asset + Same CVE reported by OpenVAS & Nmap NSE
        Observation(
            asset="192.0.2.10",
            title="OpenSSL Remote Code Execution Vulnerability",
            source="openvas",
            evidence="TLS Handshake buffer overflow detected on port 443; OpenSSL 1.0.1f",
            observed_at=utc_now(),
            vuln_id="CVE-2024-9999",
            service="tcp/443/https",
            port="443",
            protocol="tcp",
            tool_version="openvas 23.4.0",
            cvss=9.8,
            epss=0.91,
            kev=True,
            exposed=True,
            asset_criticality="critical",
            confidence=0.90
        ),
        Observation(
            asset="192.0.2.10",
            title="OpenSSL RCE Vulnerability Confirmed",
            source="nmap",
            evidence="TCP/443 ssl-heartbleed / CVE-2024-9999 vulnerable response received",
            observed_at=utc_now(),
            vuln_id="CVE-2024-9999",
            service="tcp/443/https",
            port="443",
            protocol="tcp",
            tool_version="nmap 7.95",
            cvss=9.8,
            epss=0.91,
            kev=True,
            exposed=True,
            asset_criticality="critical",
            confidence=0.95
        ),

        # 2. Possible Match: Same asset + Same port/service + compatible vulnerability
        Observation(
            asset="192.0.2.10",
            title="Nginx Outdated Web Server Exposure",
            source="nmap",
            evidence="TCP/80 open; nginx 1.18.0 known disclosure vulnerabilities",
            observed_at=utc_now(),
            service="tcp/80/http",
            port="80",
            protocol="tcp",
            tool_version="nmap 7.95",
            cvss=6.5,
            epss=0.15,
            exposed=True,
            asset_criticality="high",
            confidence=0.85
        ),
        Observation(
            asset="192.0.2.10",
            title="Nginx HTTP Header Disclosure",
            source="whatweb",
            evidence="http://192.0.2.10:80 Server banner reveals nginx 1.18.0",
            observed_at=utc_now(),
            service="tcp/80/http",
            port="80",
            protocol="tcp",
            tool_version="whatweb 0.5.5",
            cvss=5.3,
            epss=0.08,
            exposed=True,
            asset_criticality="high",
            confidence=0.70
        ),

        # 3. Same Asset + Same Service Only -> KEPT SEPARATE
        Observation(
            asset="192.0.2.10",
            title="SSH Weak Key Exchange Algorithm",
            source="openvas",
            evidence="TCP/22 diffie-hellman-group1-sha1 supported",
            observed_at=utc_now(),
            service="tcp/22/ssh",
            port="22",
            protocol="tcp",
            tool_version="openvas 23.4.0",
            cvss=4.3,
            epss=0.02,
            exposed=False,
            asset_criticality="medium",
            confidence=0.75
        ),
        Observation(
            asset="192.0.2.10",
            title="SSH Root Password Authentication Permitted",
            source="nmap",
            evidence="TCP/22 ssh2: auth-methods password accepted for root",
            observed_at=utc_now(),
            service="tcp/22/ssh",
            port="22",
            protocol="tcp",
            tool_version="nmap 7.95",
            cvss=7.5,
            epss=0.35,
            exposed=False,
            asset_criticality="medium",
            confidence=0.85
        ),

        # 4. Conflicting Scanner Results -> Flagged for Analyst Review
        Observation(
            asset="192.0.2.10",
            title="MySQL Unauthenticated Remote Access",
            source="scanner_alpha",
            evidence="TCP/3306 open; root access granted without password (critical bypass)",
            observed_at=utc_now(),
            service="tcp/3306/mysql",
            port="3306",
            protocol="tcp",
            tool_version="scanner_alpha v1.0",
            cvss=9.8,
            epss=0.75,
            confidence=0.90,
            details={"product": "mysql", "scanner_conflict": "Scanner Alpha reported unauthenticated root access, while Scanner Beta reported access denied"}
        ),
        Observation(
            asset="192.0.2.10",
            title="MySQL Access Denied (Authenticated)",
            source="scanner_beta",
            evidence="TCP/3306 open; Access denied for user 'root'@'scanner' (using password: NO)",
            observed_at=utc_now(),
            service="tcp/3306/mysql",
            port="3306",
            protocol="tcp",
            tool_version="scanner_beta v2.1",
            cvss=2.0,
            epss=0.01,
            confidence=0.85,
            details={"product": "mariadb"}
        )
    ]

    groups = correlate(sample)
    history = compare_snapshots(None, groups)
    scope = {
        "authorised_by": "Synthetic Enterprise Demo",
        "purpose": "Evidence integrity and correlation evaluation",
        "targets": ["192.0.2.10"],
        "asset_criticality": {"192.0.2.10": "critical"}
    }
    report = build_report(groups, history, scope, reports_dir=rep_dir)

    # Record sample analyst verification decision
    if groups:
        first_group = groups[0]["group_id"]
        record_review(
            group_id=first_group,
            status="confirmed",
            analyst="SecAnalyst-Dave",
            notes="Manually verified active exploit proof-of-concept against test container.",
            reports_dir=rep_dir
        )
        report = build_report(groups, history, scope, reports_dir=rep_dir)

    out_file = rep_dir / "vulnsage_demo_report.json"
    write_report(report, out_file)
    print(f"[SUCCESS] Demo report written to: {out_file.resolve()}")
    print(f"         Correlated finding groups: {len(groups)}")
    for g in groups:
        print(f"         • [{g['relationship'].upper()}] {g['title']} (Triage: {g['triage']})")

def assess(scope_path: str, confirmed: bool, out: str) -> None:
    scope = load_scope(scope_path)
    require_confirmation(scope, confirmed)
    output = Path(out)
    output.mkdir(parents=True, exist_ok=True)

    if not tool_available("nmap"):
        print("\n[NOTICE] 'nmap' was not found on your system PATH.")
        print("         Active port/service scanning will be skipped.")
        print("         To install Nmap: https://nmap.org/download.html")
        print("         To test offline without scanners: run 'python -m vulnsage demo'\n")

    observations = []
    import ipaddress

    for target in scope["targets"]:
        print(f"[*] Assessing target: {target}")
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
    report = build_report(groups, history, scope, reports_dir=output)

    latest_file = output / "latest_report.json"
    dated_file = output / f"assessment_{report['generated_at'][:10]}.json"
    write_report(report, latest_file)
    write_report(report, dated_file)

    print(f"\n[SUCCESS] Assessment complete: {len(groups)} correlated groups.")
    print(f"          Latest report: {latest_file.resolve()}")
    print(f"          Archive snapshot: {dated_file.resolve()}")

def verify_integrity_cmd(reports_dir: str = "reports") -> None:
    """Verify chain-of-custody audit ledger."""
    p = Path(reports_dir) / "audit_ledger.jsonl"
    ledger = AuditLedger(p)
    res = ledger.verify_chain()
    print("=" * 60)
    print(" VulnSage Chain-of-Custody Verification")
    print("=" * 60)
    if res["valid"]:
        print(f"[OK] Audit ledger integrity: VALID")
        print(f"     Total verified blocks: {res['total_blocks']}")
        print(f"     Latest block hash: {res['latest_block_hash']}")
    else:
        print(f"[FAILED] Audit ledger verification failure: {res.get('error')}")
        print(f"         Tampered block index: {res.get('tampered_index')}")
    print("=" * 60)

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

    rev = sub.add_parser("review", help="Record an analyst triage decision for a finding")
    rev.add_argument("--group-id", required=True, help="Finding Group ID")
    rev.add_argument("--status", required=True, choices=list(VALID_STATUSES.keys()), help="Verification status")
    rev.add_argument("--analyst", required=True, help="Analyst identifier")
    rev.add_argument("--notes", default="", help="Justification and remediation notes")
    rev.add_argument("--out", default="reports", help="Reports directory")

    vi = sub.add_parser("verify-integrity", help="Verify evidence chain-of-custody audit ledger")
    vi.add_argument("--out", default="reports", help="Reports directory")

    imp = sub.add_parser("import-reports", help="Import and cross-correlate Nmap and OpenVAS XML reports")
    imp.add_argument("--nmap", help="Path to Nmap XML export")
    imp.add_argument("--openvas", help="Path to OpenVAS/Greenbone XML export")
    imp.add_argument("--out", default="reports", help="Reports directory")

    eval_cmd = sub.add_parser("evaluate", help="Benchmark assessment against ground truth labels")
    eval_cmd.add_argument("--report", required=True, help="Path to assessment JSON report")
    eval_cmd.add_argument("--ground-truth", default="research/ground_truth_sample.json", help="Path to ground truth JSON")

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
        elif args.command == "review":
            res = record_review(args.group_id, args.status, args.analyst, args.notes, reports_dir=args.out)
            print(f"[SUCCESS] Recorded review for {args.group_id}: {res['display_status']} by {res['analyst']}")
        elif args.command == "verify-integrity":
            verify_integrity_cmd(args.out)
        elif args.command == "import-reports":
            from .importer import import_scan_reports
            rep = import_scan_reports(nmap_path=args.nmap, openvas_path=args.openvas, output_dir=args.out)
            print(f"[SUCCESS] Imported and correlated scan reports!")
            print(f"          Total Findings: {len(rep['findings'])}")
            print(f"          Report saved to: {Path(args.out).resolve() / 'latest_report.json'}")
        elif args.command == "evaluate":
            from .evaluation import evaluate_assessment
            report_data = json.loads(Path(args.report).read_text(encoding="utf-8"))
            gt_data = json.loads(Path(args.ground_truth).read_text(encoding="utf-8"))
            eval_metrics = evaluate_assessment(report_data, gt_data)
            print("=" * 60)
            print(f" VulnSage Research Benchmark Evaluation")
            print(f" Target: {eval_metrics['benchmark_target']}")
            print("=" * 60)
            print(f"[*] Raw Observations Ingested: {eval_metrics['raw_observations_count']}")
            print(f"[*] Correlated Groups Formed:  {eval_metrics['correlated_groups_count']}")
            print(f"[*] Duplicate Reduction Rate:  {eval_metrics['duplicate_reduction_pct']}")
            print(f"[*] Precision:                 {eval_metrics['metrics_summary']['precision']}")
            print(f"[*] Recall:                    {eval_metrics['metrics_summary']['recall']}")
            print(f"[*] F1-Score:                  {eval_metrics['metrics_summary']['f1_score']}")
            print(f"[*] Zero Genuine Flaws Hidden: {eval_metrics['zero_vulnerabilities_masked']}")
            print(f"[*] Estimated Analyst Time Saved: {eval_metrics['metrics_summary']['analyst_hours_saved']}")
            print("=" * 60)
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
