import logging
from pathlib import Path
from typing import Any
from .adapters.nmap import parse_nmap_xml
from .adapters.openvas import parse_openvas_xml
from .correlate import correlate
from .history import compare_snapshots
from .reporting import build_report, write_report
from .integrity import save_raw_evidence_file, AuditLedger
from .storage import WorkspaceStore

logger = logging.getLogger("vulnsage.importer")

def import_scan_reports(
    nmap_path: str | Path | None = None,
    openvas_path: str | Path | None = None,
    output_dir: str | Path = "reports",
    scope: dict[str, Any] | None = None,
    workspace_id: str = "default",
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

    # 4. Compare with previous assessment baseline for this workspace
    store = WorkspaceStore(out / "vulnsage.db")
    ws_meta = store.ensure_workspace(workspace_id or "default")
    prev_ws_report = store.get_latest_report(ws_meta["id"])
    previous_report_path = out / "latest_report.json" if ws_meta["id"] == "default" else None
    history = compare_snapshots(
        str(previous_report_path) if (previous_report_path and previous_report_path.exists()) else None,
        groups,
        previous_data=prev_ws_report,
    )

    # 5. Build full assessment report
    if not scope:
        scope = {
            "authorised_by": "Security Analyst (Imported Scan Workflow)",
            "purpose": f"Multi-Scanner Cross-Correlation ({', '.join(imported_sources)})",
            "targets": sorted(targets_seen),
            "asset_criticality": {t: ws_meta.get("criticality", "medium") for t in targets_seen},
        }

    report = build_report(groups, history, scope, reports_dir=out)
    report["workspace_id"] = ws_meta["id"]
    report["workspace_name"] = ws_meta["name"]

    # 6. Save reports & persist workspace snapshot
    target_filename = "latest_report.json" if ws_meta["id"] == "default" else f"ws_{ws_meta['id']}_latest.json"
    write_report(report, out / target_filename)
    write_report(report, out / f"import_assessment_{report['generated_at'][:10]}.json")
    store.save_snapshot(ws_meta["id"], target_filename, report)

    return report


def import_uploaded_report(
    file_bytes: bytes,
    filename: str,
    output_dir: str | Path = "reports",
    default_asset: str = "",
    workspace_id: str = "default",
) -> dict[str, Any]:
    """
    Ingest an uploaded report file (PDF, Nmap XML, OpenVAS XML, JSON/JSONL, or TXT)
    directly from the browser UI, archive its raw bytes into the cryptographic vault,
    correlate findings, enrich with threat intelligence, and update latest_report.json.
    """
    from .adapters.pdf_report import (
        parse_pdf_report_bytes,
        parse_json_report_bytes,
        parse_security_text,
    )
    from .adapters.enterprise import (
        parse_sarif_bytes,
        parse_trivy_bytes,
        parse_sbom_bytes,
        parse_burp_xml,
        parse_nessus_xml,
    )
    from .adapters.cloud_iac import parse_cloud_iac_bytes

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    uploads_dir = out / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)

    safe_name = Path(filename or "uploaded_report").name
    ext = Path(safe_name).suffix.lower()
    if not file_bytes:
        raise ValueError("Uploaded file is empty.")

    # Save temporary working copy for XML parsers that expect a file path
    temp_path = uploads_dir / safe_name
    temp_path.write_bytes(file_bytes)

    observations = []
    detected_format = ext.lstrip(".") or "unknown"

    if ext == ".pdf":
        observations = parse_pdf_report_bytes(file_bytes, filename=safe_name, default_asset=default_asset)
        detected_format = "pdf"
    elif ext == ".nessus":
        observations = parse_nessus_xml(temp_path, default_asset=default_asset)
        detected_format = "nessus-xml"
    elif ext == ".xml":
        head = file_bytes[:4096].decode("utf-8", errors="ignore").lower()
        if "<nmaprun" in head:
            observations = parse_nmap_xml(str(temp_path))
            detected_format = "nmap-xml"
        elif "<nessusclientdata" in head or "<reporthost" in head:
            observations = parse_nessus_xml(temp_path, default_asset=default_asset)
            detected_format = "nessus-xml"
        elif "<issues" in head and "<issue>" in head:
            observations = parse_burp_xml(temp_path, default_asset=default_asset)
            detected_format = "burp-xml"
        elif "<report" in head or "<result>" in head or "get_reports_response" in head:
            observations = parse_openvas_xml(str(temp_path))
            detected_format = "openvas-xml"
        else:
            observations = (
                parse_nmap_xml(str(temp_path))
                or parse_openvas_xml(str(temp_path))
                or parse_burp_xml(temp_path, default_asset=default_asset)
                or parse_nessus_xml(temp_path, default_asset=default_asset)
            )
            if not observations:
                observations = parse_security_text(
                    file_bytes.decode("utf-8", errors="replace"),
                    source_name="xml-report",
                    filename=safe_name,
                    default_asset=default_asset,
                )
            detected_format = "xml"
    elif ext in (".sarif", ".json", ".jsonl"):
        head_txt = file_bytes[:4096].decode("utf-8", errors="ignore")
        if ext == ".sarif" or ('"runs"' in head_txt and ('"tool"' in head_txt or 'sarif' in head_txt.lower())):
            observations = parse_sarif_bytes(file_bytes, filename=safe_name, default_asset=default_asset)
            detected_format = "sarif"
        elif '"ArtifactName"' in head_txt and '"Results"' in head_txt:
            observations = parse_trivy_bytes(file_bytes, filename=safe_name, default_asset=default_asset)
            detected_format = "trivy-json"
        elif '"bomFormat"' in head_txt or '"spdxVersion"' in head_txt:
            observations = parse_sbom_bytes(file_bytes, filename=safe_name, default_asset=default_asset)
            detected_format = "sbom-json"
        elif '"Statement"' in head_txt:
            observations = parse_cloud_iac_bytes(file_bytes, filename=safe_name, default_asset=default_asset)
            detected_format = "cloud-iam-json"
        else:
            observations = parse_json_report_bytes(file_bytes, filename=safe_name, default_asset=default_asset)
            detected_format = "json"
    elif ext in (".yaml", ".yml", ".tf") or safe_name.lower().startswith("dockerfile"):
        observations = parse_cloud_iac_bytes(file_bytes, filename=safe_name, default_asset=default_asset)
        detected_format = "cloud-iac"
    else:
        text = file_bytes.decode("utf-8", errors="replace")
        observations = parse_security_text(text, source_name="text-report", filename=safe_name, default_asset=default_asset)
        detected_format = "text"

    if not observations:
        raise ValueError(f"No security observations could be extracted from '{safe_name}'.")

    # Preserve raw evidence in vault and log to ledger
    ledger = AuditLedger(out / "audit_ledger.jsonl")
    try:
        meta = save_raw_evidence_file(
            file_bytes,
            source=detected_format,
            target=default_asset or "uploaded_report",
            evidence_dir=out / "raw_evidence",
        )
        ledger.append_event(
            "RAW_EVIDENCE_UPLOADED",
            "analyst:web-upload",
            {
                "file_name": safe_name,
                "format": detected_format,
                "sha256": meta["sha256"],
                "size_bytes": len(file_bytes),
                "observations_parsed": len(observations),
            },
        )
    except Exception as exc:
        logger.warning(f"Failed to archive uploaded evidence: {exc}")

    groups = correlate(observations)
    store = WorkspaceStore(out / "vulnsage.db")
    ws_meta = store.ensure_workspace(workspace_id or "default")
    prev_ws_report = store.get_latest_report(ws_meta["id"])
    previous_report_path = out / "latest_report.json" if ws_meta["id"] == "default" else None
    history = compare_snapshots(
        str(previous_report_path) if (previous_report_path and previous_report_path.exists()) else None,
        groups,
        previous_data=prev_ws_report,
    )

    targets_seen = sorted({o.asset for o in observations if o.asset})
    scope = {
        "authorised_by": "Security Analyst (Uploaded Report)",
        "purpose": f"Uploaded {detected_format.upper()} Security Report Analysis ({safe_name})",
        "targets": targets_seen or ["uploaded-target"],
        "asset_criticality": {t: ws_meta.get("criticality", "medium") for t in (targets_seen or ["uploaded-target"])},
    }

    report = build_report(groups, history, scope, reports_dir=out)
    report["workspace_id"] = ws_meta["id"]
    report["workspace_name"] = ws_meta["name"]
    target_filename = "latest_report.json" if ws_meta["id"] == "default" else f"ws_{ws_meta['id']}_latest.json"
    write_report(report, out / target_filename)
    write_report(report, out / f"upload_{Path(safe_name).stem}_{report['generated_at'][:10]}.json")
    store.save_snapshot(ws_meta["id"], target_filename, report)
    return {
        "report": report,
        "workspace_id": ws_meta["id"],
        "report_filename": target_filename,
        "detected_format": detected_format,
        "observations_count": len(observations),
        "findings_count": len(report.get("findings", [])),
    }
