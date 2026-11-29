import logging
from pathlib import Path
from typing import Any
from .adapters.nmap import parse_nmap_xml
from .adapters.openvas import parse_openvas_xml
from .correlate import correlate
from .history import compare_snapshots
from .reporting import build_report, write_report
from .integrity import save_raw_evidence_file, AuditLedger

logger = logging.getLogger("vulnsage.importer")

def import_scan_reports(
    nmap_path: str | Path | None = None,
    openvas_path: str | Path | None = None,
    output_dir: str | Path = "reports",
    scope: dict[str, Any] | None = None
) -> dict[str, Any]:
    """
    End-to-End Analyst Workflow:
    1. Import Nmap and/or OpenVAS scan XML exports.
    2. Archive raw files with SHA-256 integrity digests in evidence vault.
    3. Normalize observations and correlate overlapping findings across tools.
    4. Compute 6-factor explainable risk priorities.
    5. Compare against previous assessment snapshots (New, Persistent, Resolved).
    6. Generate audit ledger records, JSON reports, and print-ready HTML summaries.
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    ledger = AuditLedger(out / "audit_ledger.jsonl")

    observations = []
    imported_sources = []
    targets_seen = set()

    # 1. Ingest Nmap XML
    if nmap_path:
        np = Path(nmap_path)
        if np.exists() and np.stat().st_size > 0:
            parsed_nmap = parse_nmap_xml(str(np))
            observations.extend(parsed_nmap)
            imported_sources.append(f"nmap ({len(parsed_nmap)} obs)")
            for o in parsed_nmap:
                targets_seen.add(o.asset)

            # Preserve raw evidence file in vault
            try:
                raw_bytes = np.read_bytes()
                meta = save_raw_evidence_file(raw_bytes, source="nmap", target="imported_batch", evidence_dir=out / "raw_evidence")
                ledger.append_event("RAW_EVIDENCE_IMPORTED", "analyst:import", {
                    "source": "nmap",
                    "file_name": np.name,
                    "sha256": meta["sha256"],
                    "observations_parsed": len(parsed_nmap)
                })
            except Exception as exc:
                logger.warning(f"Failed to archive raw Nmap file: {exc}")

    # 2. Ingest OpenVAS XML
    if openvas_path:
        op = Path(openvas_path)
        if op.exists() and op.stat().st_size > 0:
            parsed_openvas = parse_openvas_xml(str(op))
            observations.extend(parsed_openvas)
            imported_sources.append(f"openvas ({len(parsed_openvas)} obs)")
            for o in parsed_openvas:
                targets_seen.add(o.asset)

            # Preserve raw evidence file in vault
            try:
                raw_bytes = op.read_bytes()
                meta = save_raw_evidence_file(raw_bytes, source="openvas", target="imported_batch", evidence_dir=out / "raw_evidence")
                ledger.append_event("RAW_EVIDENCE_IMPORTED", "analyst:import", {
                    "source": "openvas",
                    "file_name": op.name,
                    "sha256": meta["sha256"],
                    "observations_parsed": len(parsed_openvas)
                })
            except Exception as exc:
                logger.warning(f"Failed to archive raw OpenVAS file: {exc}")

    if not observations:
        raise ValueError("No observations parsed. Ensure provided Nmap/OpenVAS XML files exist and contain valid results.")

    # 3. Correlate across heterogeneous scanner outputs
    groups = correlate(observations)

    # 4. Compare with previous assessment baseline
    previous_report_path = out / "latest_report.json"
    history = compare_snapshots(
        str(previous_report_path) if previous_report_path.exists() else None,
        groups
    )

    # 5. Build full assessment report
    if not scope:
        scope = {
            "authorised_by": "Security Analyst (Imported Scan Workflow)",
            "purpose": f"Multi-Scanner Cross-Correlation ({', '.join(imported_sources)})",
            "targets": sorted(targets_seen)
        }

    report = build_report(groups, history, scope, reports_dir=out)

    # 6. Save reports
    write_report(report, out / "latest_report.json")
    write_report(report, out / f"import_assessment_{report['generated_at'][:10]}.json")

    return report
