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
from .review import record_review, load_reviews, apply_reviews_to_report, VALID_STATUSES
from .vex import export_openvex, export_csaf_vex, export_defectdojo_findings
from .sensitivity import run_weight_sensitivity_test, benchmark_prioritisation_strategies

def doctor(reports_dir: str = "reports", auto_repair: bool = True) -> int:
    """Run health check on environment, tools, and report storage with auto-repair."""
    print("=" * 60)
    print(" VulnSage Environment & Health Diagnostic")
    print("=" * 60)

    py_ver = sys.version_info
    py_ok = py_ver >= (3, 10)
    print(f"[*] Python Version: {py_ver.major}.{py_ver.minor}.{py_ver.micro} -> {'[OK]' if py_ok else '[FAILED: >=3.10 required]'}")

    rep_path = Path(reports_dir)
    try:
        rep_path.mkdir(parents=True, exist_ok=True)
        test_file = rep_path / ".perm_check"
        test_file.write_text("ok", encoding="utf-8")
        test_file.unlink()
        print(f"[*] Report Storage: '{rep_path.resolve()}' -> [OK: Writable]")
    except OSError as exc:
        print(f"[*] Report Storage: '{rep_path.resolve()}' -> [FAILED: {exc}]")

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

    print("\n[*] Scanner Tool Diagnostics:")
    diag = diagnose_tools()
    for tool, info in diag.items():
        status = f"[INSTALLED: {info['path']}]" if info["available"] else "[NOT FOUND]"
        print(f"    • {tool:<8}: {status}")

    ledger = AuditLedger(rep_path / "audit_ledger.jsonl")
    v = ledger.verify_chain()
    if v["valid"]:
        print(f"\n[*] Audit Ledger: Chain of custody verified ({v['total_blocks']} blocks) -> [OK]")
        print(f"    Merkle Root: {v.get('merkle_root')}")
    else:
        print(f"\n[*] Audit Ledger: Verification failed -> [WARNING: {v.get('error')}]")

    print("\n" + "=" * 60)
    print(" Diagnostic Complete. Run 'vulnsage ui' to launch web dashboard.")
    print("=" * 60)
    return 0

def demo(out: str) -> None:
    rep_dir = Path(out)
    rep_dir.mkdir(parents=True, exist_ok=True)

    sample = [
        Observation(
            asset="192.168.56.101",
            title="vsftpd 2.3.4 Backdoor Remote Code Execution",
            source="openvas",
            evidence="CVE-2011-2523 vsftpd backdoor triggered on port 21",
            observed_at=utc_now(),
            vuln_id="CVE-2011-2523",
            service="tcp/21/ftp",
            port="21",
            protocol="tcp",
            cvss=9.8,
            epss=0.965,
            kev=True,
            exposed=True,
            asset_criticality="critical",
            confidence=0.90
        ),
        Observation(
            asset="192.168.56.101",
            title="vsftpd Backdoor Verified via NSE",
            source="nmap",
            evidence="TCP/21 ftp-vsftpd-backdoor executed successfully",
            observed_at=utc_now(),
            vuln_id="CVE-2011-2523",
            service="tcp/21/ftp",
            port="21",
            protocol="tcp",
            cvss=9.8,
            epss=0.965,
            kev=True,
            exposed=True,
            asset_criticality="critical",
            confidence=0.95
        ),
        # Adversarial Test Case: Same asset + Same Port 21, but Anonymous Login (Distinct Flaw)
        Observation(
            asset="192.168.56.101",
            title="Anonymous FTP Login Allowed",
            source="nmap",
            evidence="TCP/21 anonymous login allowed (User: anonymous, Pass: any)",
            observed_at=utc_now(),
            vuln_id="",
            service="tcp/21/ftp",
            port="21",
            protocol="tcp",
            cvss=5.3,
            epss=0.05,
            exposed=True,
            asset_criticality="critical",
            confidence=0.80
        ),
        Observation(
            asset="192.168.56.101",
            title="Apache HTTP Server Path Traversal & RCE",
            source="openvas",
            evidence="CVE-2021-41773 Apache 2.4.49 path traversal via cgi-bin directory",
            observed_at=utc_now(),
            vuln_id="CVE-2021-41773",
            service="tcp/80/http",
            port="80",
            protocol="tcp",
            cvss=9.8,
            epss=0.972,
            kev=True,
            exposed=True,
            asset_criticality="high",
            confidence=0.92
        )
    ]

    groups = correlate(sample)
    history = compare_snapshots(None, groups)
    scope = {
        "authorised_by": "Enterprise Vulnerability Lab Demo",
        "purpose": "Correlate, Prioritise, Verify and Track",
        "targets": ["192.168.56.101"],
        "asset_criticality": {"192.168.56.101": "critical"}
    }
    report = build_report(groups, history, scope, reports_dir=rep_dir)

    out_file = rep_dir / "vulnsage_demo_report.json"
    write_report(report, out_file)
    print(f"[SUCCESS] Demo report written to: {out_file.resolve()}")
    print(f"         Correlated finding groups: {len(report['findings'])}")
    for g in report["findings"]:
        print(f"         • [{g['relationship'].upper()}] {g['title']} (SSVC: {g['risk'].get('ssvc_action', 'Track')})")

def assess(scope_path: str, confirmed: bool, out: str) -> None:
    scope = load_scope(scope_path)
    require_confirmation(scope, confirmed)
    output = Path(out)
    output.mkdir(parents=True, exist_ok=True)

    observations = []
    for target in scope.get("targets", []):
        try:
            xml = run_nmap(target, output)
            if xml:
                parsed = parse_nmap_xml(str(xml))
                observations.extend(parsed)
        except Exception:
            pass

    groups = correlate(observations)
    previous = output / "latest_report.json"
    history = compare_snapshots(str(previous) if previous.exists() else None, groups)
    report = build_report(groups, history, scope, reports_dir=output)

    latest_file = output / "latest_report.json"
    dated_file = output / f"assessment_{report['generated_at'][:10]}.json"
    write_report(report, latest_file)
    write_report(report, dated_file)
    print(f"[SUCCESS] Assessment complete: {len(report['findings'])} findings generated.")

def verify_integrity_cmd(reports_dir: str = "reports") -> None:
    p = Path(reports_dir) / "audit_ledger.jsonl"
    ledger = AuditLedger(p)
    res = ledger.verify_chain()
    print("=" * 60)
    print(" VulnSage Tamper-Evident Audit Chain Verification")
    print("=" * 60)
    if res["valid"]:
        print(f"[OK] Audit ledger integrity: VALID")
        print(f"     Total verified blocks: {res['total_blocks']}")
        print(f"     Latest block hash:     {res['latest_block_hash']}")
        print(f"     Ledger Merkle Root:    {res.get('merkle_root')}")
    else:
        print(f"[FAILED] Tampering detected: {res.get('error')}")
        print(f"         Block index:        {res.get('tampered_index')}")
    print("=" * 60)

def main():
    parser = argparse.ArgumentParser(prog="vulnsage", description="Evidence-Driven Vulnerability Intelligence Platform")
    sub = parser.add_subparsers(dest="command", required=True)

    d = sub.add_parser("demo", help="Generate a synthetic offline report")
    d.add_argument("--out", default="reports", help="Output directory")

    doc = sub.add_parser("doctor", help="Check system health, tool availability, and auto-repair corrupted data")
    doc.add_argument("--out", default="reports", help="Reports directory")

    v = sub.add_parser("validate-scope", help="Validate an authorisation scope file")
    v.add_argument("--scope", required=True, help="Path to scope.json")

    a = sub.add_parser("assess", help="Run a conservative assessment on explicitly authorised targets")
    a.add_argument("--scope", required=True, help="Path to scope.json")
    a.add_argument("--confirm-scope", action="store_true", help="Explicit confirmation of written authorization")
    a.add_argument("--out", default="reports", help="Output directory")

    rev = sub.add_parser("review", help="Record an analyst triage decision for a finding")
    rev.add_argument("--group-id", required=True, help="Finding Group ID")
    rev.add_argument("--status", required=True, choices=list(VALID_STATUSES.keys()), help="Verification status")
    rev.add_argument("--analyst", required=True, help="Analyst identifier")
    rev.add_argument("--notes", default="", help="Justification and remediation notes")
    rev.add_argument("--key", default="", help="Analyst HMAC signing key")
    rev.add_argument("--out", default="reports", help="Reports directory")

    vi = sub.add_parser("verify-integrity", help="Verify evidence chain-of-custody audit ledger")
    vi.add_argument("--out", default="reports", help="Reports directory")

    anc = sub.add_parser("anchor-ledger", help="Anchor audit ledger head hash into git tag")
    anc.add_argument("--out", default="reports", help="Reports directory")

    imp = sub.add_parser("import-reports", help="Import and cross-correlate Nmap and OpenVAS XML reports")
    imp.add_argument("--nmap", help="Path to Nmap XML export")
    imp.add_argument("--openvas", help="Path to OpenVAS/Greenbone XML export")
    imp.add_argument("--out", default="reports", help="Reports directory")

    eval_cmd = sub.add_parser("evaluate", help="Benchmark assessment against ground truth labels")
    eval_cmd.add_argument("--report", required=True, help="Path to assessment JSON report")
    eval_cmd.add_argument("--ground-truth", default="research/ground_truth_sample.json", help="Path to ground truth JSON")
    eval_cmd.add_argument("--compare-baselines", action="store_true", help="Run comparative masking evaluation against Naive Port Merge and CVE-Only Merge")

    vex_cmd = sub.add_parser("export-vex", help="Export OpenVEX or CSAF machine-readable advisory")
    vex_cmd.add_argument("--report", default="reports/latest_report.json", help="Assessment report JSON")
    vex_cmd.add_argument("--format", choices=["openvex", "csaf", "defectdojo"], default="openvex")
    vex_cmd.add_argument("--out", default="", help="Output export file path")

    sens_cmd = sub.add_parser("sensitivity", help="Run weight-sensitivity and scoring stability test")
    sens_cmd.add_argument("--report", default="reports/latest_report.json", help="Assessment report JSON")

    ui_cmd = sub.add_parser("ui", help="Launch interactive web dashboard on localhost")
    ui_cmd.add_argument("--host", default="127.0.0.1", help="Host interface")
    ui_cmd.add_argument("--port", type=int, default=8000, help="Port to listen on")
    ui_cmd.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")

    exp_cmd = sub.add_parser("experiment", help="Run academic research experiments (E1 to E5)")
    exp_cmd.add_argument("--run", choices=["all", "e1", "e2", "e3", "e4", "e5"], default="all", help="Experiment to run")
    exp_cmd.add_argument("--json", action="store_true", help="Output raw JSON")

    gate_cmd = sub.add_parser("gate", help="Evaluate CI/CD release policy gate (exits 1 on SSVC Act or threshold breach)")
    gate_cmd.add_argument("--report", default="reports/latest_report.json", help="Assessment report JSON")
    gate_cmd.add_argument("--max-score", type=float, default=85.0, help="Block findings >= score")
    gate_cmd.add_argument("--fail-on-kev", action="store_true", help="Also fail if any CISA KEV CVE is unmitigated")
    gate_cmd.add_argument("--json", action="store_true", help="Output JSON gate decision")

    reset_cmd = sub.add_parser("reset-data", help="Clear all generated reports, raw evidence, and reset ledger/DB for fresh production use")
    reset_cmd.add_argument("--out", default="reports", help="Reports directory")
    reset_cmd.add_argument("--yes", action="store_true", help="Confirm deleting all runtime reports and workspace data")

    args = parser.parse_args()
    try:
        if args.command == "demo":
            demo(args.out)
        elif args.command == "doctor":
            doctor(args.out)
        elif args.command == "validate-scope":
            scope = load_scope(args.scope)
            print(json.dumps(scope, indent=2))
        elif args.command == "review":
            res = record_review(args.group_id, args.status, args.analyst, args.notes, analyst_key=args.key, reports_dir=args.out)
            print(f"[SUCCESS] Recorded review for {args.group_id}: {res['display_status']} by {res['analyst']} (VEX: {res['vex_status']})")
        elif args.command == "verify-integrity":
            verify_integrity_cmd(args.out)
        elif args.command == "anchor-ledger":
            ledger = AuditLedger(Path(args.out) / "audit_ledger.jsonl")
            res = ledger.anchor_head_hash_to_git()
            print(f"[SUCCESS] Audit Ledger Head Hash Anchored:")
            print(f"          Head:        {res['head_hash']}")
            print(f"          Merkle Root: {res['merkle_root']}")
            print(f"          Tag/Receipt: {res.get('tag', res.get('status'))}")
        elif args.command == "import-reports":
            from .importer import import_scan_reports
            rep = import_scan_reports(nmap_path=args.nmap, openvas_path=args.openvas, output_dir=args.out)
            print(f"[SUCCESS] Imported and correlated scan reports!")
            print(f"          Total Findings: {len(rep['findings'])}")
            print(f"          Report saved to: {Path(args.out).resolve() / 'latest_report.json'}")
        elif args.command == "evaluate":
            from .evaluation import evaluate_assessment, run_baseline_comparison
            report_data = json.loads(Path(args.report).read_text(encoding="utf-8"))
            gt_data = json.loads(Path(args.ground_truth).read_text(encoding="utf-8"))
            eval_metrics = evaluate_assessment(report_data, gt_data)
            print("=" * 65)
            print(f" VulnSage Research Benchmark Evaluation")
            print(f" Target: {eval_metrics['benchmark_target']}")
            print("=" * 65)
            print(f"[*] Raw Observations Ingested:    {eval_metrics['raw_observations_count']}")
            print(f"[*] Correlated Groups Formed:     {eval_metrics['correlated_groups_count']}")
            print(f"[*] Duplicate Reduction Rate:     {eval_metrics['duplicate_reduction_pct']}")
            print(f"[*] Precision:                    {eval_metrics['metrics_summary']['precision']}")
            print(f"[*] Recall:                       {eval_metrics['metrics_summary']['recall']}")
            print(f"[*] F1-Score:                     {eval_metrics['metrics_summary']['f1_score']}")
            print(f"[*] VulnSage Masking Rate:        {eval_metrics['vulnsage_masking_rate']}")
            print(f"[*] Policy Enforcement:           {eval_metrics['policy_guarantee']}")
            print(f"[*] Estimated Analyst Time Saved: {eval_metrics['analyst_time_saved_assumption']['estimated_hours_saved']} hrs (assumed 3.5m/finding)")
            print("=" * 65)

            if args.compare_baselines:
                # Reconstruct raw observations from report
                all_obs = []
                for f in report_data.get("findings", []):
                    for ev in f.get("evidence", []):
                        all_obs.append(Observation(**{k: v for k, v in ev.items() if k in Observation.__dataclass_fields__}))
                cmp_res = run_baseline_comparison(all_obs, gt_data.get("genuine_vulnerabilities", []))
                print("\n[+] Comparative Baseline Masking Analysis:")
                for b_name, b_info in cmp_res["baselines"].items():
                    print(f"    • {b_name:<32}: Masking Rate = {b_info['masking_rate']} ({b_info['masked_count']} masked flaws)")
        elif args.command == "export-vex":
            report_data = json.loads(Path(args.report).read_text(encoding="utf-8"))
            report_data = apply_reviews_to_report(report_data)
            if args.format == "openvex":
                out_data = export_openvex(report_data)
            elif args.format == "csaf":
                out_data = export_csaf_vex(report_data)
            else:
                out_data = export_defectdojo_findings(report_data)
            
            if args.out:
                Path(args.out).write_text(json.dumps(out_data, indent=2), encoding="utf-8")
                print(f"[SUCCESS] Exported {args.format} to: {args.out}")
            else:
                print(json.dumps(out_data, indent=2))
        elif args.command == "sensitivity":
            report_data = json.loads(Path(args.report).read_text(encoding="utf-8"))
            findings = report_data.get("findings", [])
            res = run_weight_sensitivity_test(findings)
            print("=" * 60)
            print(" VulnSage Weight-Sensitivity & Rank Stability Evaluation")
            print("=" * 60)
            print(f"[*] Perturbation Range:  {res['perturbation_range']}")
            print(f"[*] Mean Spearman Rho:   {res['mean_spearman_rho']}")
            print(f"[*] Rank Stability:      {res['rank_stability']}")
            print(f"[*] Assessment:          {res['assessment']}")
            print("=" * 60)
        elif args.command == "ui":
            from .web.app import start_server
            start_server(host=args.host, port=args.port, open_browser=not args.no_browser)
        elif args.command == "gate":
            from .gate import evaluate_policy_gate
            rep_path = Path(args.report)
            report_data = apply_reviews_to_report(json.loads(rep_path.read_text(encoding="utf-8")), reports_dir=rep_path.parent)
            gate_res = evaluate_policy_gate(report_data, max_score=args.max_score, fail_on_kev=args.fail_on_kev)
            if args.json:
                print(json.dumps(gate_res, indent=2))
            else:
                print(gate_res["summary"])
                for b in gate_res["blockers"]:
                    print(f"  [BLOCK] {b['title']} ({b['asset']}) - Score {b['score']} | SSVC: {b['ssvc_action']} | {', '.join(b['reasons'])}")
            sys.exit(gate_res["exit_code"])
        elif args.command == "reset-data":
            if not args.yes:
                print("Aborted: pass --yes to confirm clearing all runtime data in reports/.")
                sys.exit(1)
            import shutil
            from .storage import WorkspaceStore
            rep_dir = Path(args.out)
            if rep_dir.exists():
                for child in rep_dir.iterdir():
                    if child.name == ".gitkeep":
                        continue
                    if child.is_dir():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink()
            rep_dir.mkdir(parents=True, exist_ok=True)
            AuditLedger(rep_dir / "audit_ledger.jsonl")
            WorkspaceStore(rep_dir / "vulnsage.db")
            print(f"[SUCCESS] Runtime data cleared in '{rep_dir.resolve()}'. Clean Genesis ledger and SQLite workspace ready.")
        elif args.command == "experiment":
            from .experiments.runner import run_all_experiments
            results = run_all_experiments()
            if args.json:
                print(json.dumps(results, indent=2))
            else:
                print("=" * 70)
                print(" VulnSage Academic Research Evaluation Suite (E1 - E5)")
                print("=" * 70)
                # E1
                e1 = results["experiments"]["E1_masking_benchmark"]
                print(f"\n[E1: MASKING BENCHMARK] ({e1['sample_size_genuine_vulnerabilities']} Genuine Flaws, 95% Bound: {e1['rule_of_three_upper_bound_at_zero_error']})")
                for s in e1["strategies"]:
                    print(f"  • {s['strategy']:<24}: Masking = {s['masking_rate']:<6} (95% CI: {s['masking_ci_formatted']}) | Dedup = {s['duplicate_reduction']}")
                
                # E2
                e2 = results["experiments"]["E2_prospective_prioritisation"]
                print(f"\n[E2: PROSPECTIVE PRIORITISATION] (KEV Forward Validation +90d, No Circularity)")
                print(f"  Brier Calibration Score: {e2['vulnsage_brier_calibration_score']}")
                for s in e2["comparative_metrics"]:
                    print(f"  • {s['strategy']:<24}: Coverage={s['coverage_recall']:<6} | Efficiency={s['efficiency_precision']:<6} | Effort={s['effort_triage_pct']}")

                # E3
                e3 = results["experiments"]["E3_sensitivity_ablation"]
                print(f"\n[E3: SENSITIVITY & ABLATION] (±20% Weight Perturbation)")
                print(f"  Mean Kendall Tau: {e3['mean_kendall_tau']} ({e3['rank_stability_verdict']})")
                for fac, info in e3["factor_ablation_impact"].items():
                    print(f"  • {fac:<22}: Kendall Tau = {info['kendall_tau']} (Displacement = {info['rank_displacement']}, {info['relative_influence']})")

                # E4
                e4 = results["experiments"]["E4_integrity_redteam"]
                print(f"\n[E4: INTEGRITY RED-TEAM ADVERSARIAL ATTACKS]")
                print(f"  Plain Hash Chain Detection:       {e4['detection_rate_plain_hash_chain']}")
                print(f"  VulnSage External Anchor Defense: {e4['detection_rate_with_external_anchor']}")
                for sc in e4["attack_scenarios"]:
                    print(f"  • {sc['attack_vector']:<32}: {sc['detection_status']}")

                # E5
                e5 = results["experiments"]["E5_analyst_study_protocol"]
                print(f"\n[E5: ANALYST STUDY PROTOCOL]")
                print(f"  Status: {e5['disclosure']}")
                print(f"  Assumed Triage Time: {e5['modeled_baseline_minutes_per_alert']} mins/finding (Bounds: {e5['sensitivity_bounds_minutes']} mins)")
                print("=" * 70)
    except ScopeError as exc:
        print(f"\n[SCOPE ERROR] {exc}")
        sys.exit(1)
    except (OSError, ValueError) as exc:
        print(f"\n[SYSTEM ERROR] {exc}")
        sys.exit(1)

if __name__ == "__main__":
    main()
