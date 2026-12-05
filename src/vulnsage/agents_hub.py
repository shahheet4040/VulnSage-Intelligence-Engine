import time
from pathlib import Path
from typing import Any

from .attack_paths import build_attack_paths
from .correlate import correlate
from .gate import evaluate_policy_gate
from .history import compare_snapshots
from .integrity import AuditLedger
from .models import utc_now
from .reporting import build_report, write_report
from .runner import run_nmap, tool_available
from .storage import WorkspaceStore
from .threat_intel import ThreatIntelEngine
from .adaptive_vapt import run_adaptive_followups
from .siem_soar import dispatch_soar_webhook
from .vex import export_openvex
from .web_probe import (
    parse_target_components,
    probe_web_target,
    scan_common_ports_python,
    discover_asset_surface_python,
)
from .adapters.nmap import parse_nmap_xml


def get_agent_registry() -> list[dict[str, Any]]:
    """Return catalog of Red Team and Blue Team autonomous/assisted pipeline agents."""
    return [
        {
            "id": "red-recon-agent",
            "team": "RED",
            "name": "Surface & Recon Agent",
            "tools": ["Built-in Python TCP Scanner", "Built-in DNS Resolver", "Built-in Web/TLS Probe", "Optional Nmap"],
            "status": "ACTIVE (Nmap + Built-in Probes)" if tool_available("nmap") else "ACTIVE (Built-in Zero-Install Scanners)",
            "role": "Discovers open ports, banners, DNS endpoints, HTTP security headers (CSP/HSTS/XFO), and TLS posture with zero external installs required.",
        },
        {
            "id": "red-appsec-agent",
            "team": "RED",
            "name": "AppSec, Container & DAST Ingestion Agent",
            "tools": ["SARIF (CodeQL/Semgrep)", "Trivy", "Burp XML", "Nessus", "OpenVAS", "OWASP ZAP", "CycloneDX/SPDX", "PDF"],
            "status": "READY (Multi-Format Adapter Bus)",
            "role": "Normalizes heterogeneous SAST, container, SBOM, network, and web DAST outputs into canonical SHA-256 observations.",
        },
        {
            "id": "red-copilot-agent",
            "team": "RED",
            "name": "Safe Verification Copilot Agent",
            "tools": ["Nmap NSE", "curl", "OpenSSL s_client"],
            "status": "ACTIVE",
            "role": "Generates non-destructive CLI verification commands whenever scanners conflict or critical CVEs need analyst proof.",
        },
        {
            "id": "blue-correlation-agent",
            "team": "BLUE",
            "name": "Zero-Masking Correlation & Attack-Path Agent",
            "tools": ["Multi-Signal Asset ID", "Context Graph Engine"],
            "status": "ACTIVE",
            "role": "Groups multi-scanner evidence without masking same-port flaws and links Entry -> Weakness -> Exploit -> Asset Impact chains.",
        },
        {
            "id": "blue-intel-agent",
            "team": "BLUE",
            "name": "Threat Intel, EPSS & NIST LEV Agent",
            "tools": ["CISA KEV Feed", "FIRST.org EPSS", "SQLite Time-Series LEV", "SSVC v2"],
            "status": "ACTIVE",
            "role": "Enriches CVEs with KEV status, EPSS percentiles, and historical LEV probabilities to compute SSVC (Act/Attend/Track) priorities.",
        },
        {
            "id": "blue-gate-vex-agent",
            "team": "BLUE",
            "name": "CI/CD Policy Gate & VEX/SOAR Export Agent",
            "tools": ["OpenVEX v0.2.0", "CSAF 2.0", "DefectDojo", "Release Gate"],
            "status": "ACTIVE",
            "role": "Enforces release-blocking rules, marks patched CVEs as fixed in OpenVEX, and emits Before/After Risk Reduction Certificates.",
        },
        {
            "id": "red-adaptive-agent",
            "team": "RED",
            "name": "Adaptive Behavioral VAPT Sequencer",
            "tools": ["HTTP/API Exposure Audit", "Cookie Security Check", "MITRE ATT&CK Mapper"],
            "status": "ACTIVE (Adaptive Behavioral Mode)",
            "role": "Dynamically adapts next checks from initial scan state (.env, .git/HEAD, OpenAPI, Actuator, Cookie flags) without static-only playbooks.",
        },
        {
            "id": "blue-siem-soar-agent",
            "team": "BLUE",
            "name": "SIEM & SOAR Integration Agent",
            "tools": ["Elastic ECS", "ArcSight CEF", "Splunk/Wazuh", "Slack/Teams Webhook"],
            "status": "ACTIVE",
            "role": "Streams correlated findings, MITRE ATT&CK techniques, and attack chains into SIEM/SOAR platforms automatically.",
        },
        {
            "id": "blue-custody-agent",
            "team": "BLUE",
            "name": "Cryptographic Chain-of-Custody Agent",
            "tools": ["RFC 8785 Hash Chain", "HMAC-SHA256", "Ed25519", "Merkle Root", "Git Tag Anchor"],
            "status": "ACTIVE",
            "role": "Signs every observation, agent transition, and analyst review into an append-only tamper-evident audit ledger.",
        },
    ]


def run_agent_pipeline(
    target: str,
    workspace_id: str = "default",
    reports_dir: Path | str = "reports",
    confirmed: bool = False,
    authorised_by: str = "Agent Orchestrator",
    max_score: float = 85.0,
    fail_on_kev: bool = False,
    sync_intel: bool = False,
    webhook_url: str = "",
) -> dict[str, Any]:
    """
    Execute the end-to-end Red -> Blue Agent Orchestration Pipeline for a target or workspace.
    Strict scope governance: active target probing requires confirmed=True.
    """
    if not confirmed:
        raise ValueError("Agent orchestration blocked: written authorization confirmation (confirmed=True) is required.")

    out = Path(reports_dir)
    out.mkdir(parents=True, exist_ok=True)
    store = WorkspaceStore(out / "vulnsage.db")
    ws_meta = store.ensure_workspace(workspace_id or "default")
    trace: list[dict[str, Any]] = []

    # Agent 1 (BLUE - optional live intel sync)
    t0 = time.perf_counter()
    if sync_intel:
        intel_sync = ThreatIntelEngine(out / "threat_intel_cache.json").sync_cisa_kev_live()
        trace.append({
            "agent": "blue-intel-agent (Pre-Sync)",
            "team": "BLUE",
            "status": intel_sync.get("status", "ok"),
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "detail": f"KEV entries available: {intel_sync.get('kev_entries', 0)}",
        })

    # Agent 2 (RED - Surface & Recon Agent)
    t1 = time.perf_counter()
    observations = []
    comp = parse_target_components(target)
    host = comp["host"]
    used_nmap = False
    if tool_available("nmap"):
        xml = run_nmap(host, out)
        if xml and Path(xml).exists():
            observations.extend(parse_nmap_xml(str(xml)))
            used_nmap = True
    if not used_nmap:
        observations.extend(scan_common_ports_python(target))
        observations.extend(discover_asset_surface_python(target))
    observations.extend(probe_web_target(target))
    trace.append({
        "agent": "red-recon-agent",
        "team": "RED",
        "status": "completed",
        "duration_ms": round((time.perf_counter() - t1) * 1000, 1),
        "detail": f"Collected {len(observations)} initial observations for {target}",
    })

    # Agent 2b (RED - Adaptive Behavioral VAPT Sequencer)
    t_adp = time.perf_counter()
    adaptive_obs, adaptive_decisions = run_adaptive_followups(target, observations)
    observations.extend(adaptive_obs)
    adp_summary = adaptive_decisions[0]["adapted_action"] if adaptive_decisions else "Adaptive check complete"
    trace.append({
        "agent": "red-adaptive-agent",
        "team": "RED",
        "status": "adapted",
        "duration_ms": round((time.perf_counter() - t_adp) * 1000, 1),
        "detail": f"{adp_summary} (+{len(adaptive_obs)} adaptive findings)",
    })

    # Agent 3 (BLUE - Zero-Masking Correlation + Attack Paths + Intel/SSVC + Copilot)
    t2 = time.perf_counter()
    groups = correlate(observations)
    prev_ws_report = store.get_latest_report(ws_meta["id"])
    history = compare_snapshots(None, groups, previous_data=prev_ws_report)
    scope = {
        "authorised_by": authorised_by,
        "purpose": f"Unified Red/Blue Agent Orchestration on {target}",
        "targets": [target],
        "asset_criticality": {host: ws_meta.get("criticality", "high")},
    }
    report = build_report(groups, history, scope, reports_dir=out)
    report["workspace_id"] = ws_meta["id"]
    report["workspace_name"] = ws_meta["name"]
    target_filename = "latest_report.json" if ws_meta["id"] == "default" else f"ws_{ws_meta['id']}_latest.json"
    write_report(report, out / target_filename)
    store.save_snapshot(ws_meta["id"], target_filename, report)
    trace.append({
        "agent": "blue-correlation-agent + blue-intel-agent",
        "team": "BLUE",
        "status": "completed",
        "duration_ms": round((time.perf_counter() - t2) * 1000, 1),
        "detail": f"Correlated {len(report['findings'])} findings and {len(report.get('attack_paths', []))} attack chains.",
    })

    # Agent 4 (BLUE - Policy Gate & OpenVEX)
    t3 = time.perf_counter()
    gate = evaluate_policy_gate(report, max_score=max_score, fail_on_kev=fail_on_kev)
    vex_doc = export_openvex(report)
    trace.append({
        "agent": "blue-gate-vex-agent",
        "team": "BLUE",
        "status": "PASS" if gate["passed"] else "BLOCKED",
        "duration_ms": round((time.perf_counter() - t3) * 1000, 1),
        "detail": f"{gate['summary']} | OpenVEX statements: {len(vex_doc.get('statements', []))}",
    })

    # Agent 4b (BLUE - Optional SOAR Webhook Dispatch)
    if webhook_url and webhook_url.strip():
        t_soar = time.perf_counter()
        try:
            soar_res = dispatch_soar_webhook(webhook_url, report)
            soar_status = f"HTTP {soar_res.get('http_status')}"
            soar_detail = f"Dispatched {soar_res.get('urgent_count')} urgent findings to SOAR webhook"
        except Exception as exc:
            soar_status = "WARN"
            soar_detail = f"SOAR webhook skipped/failed: {exc}"
        trace.append({
            "agent": "blue-siem-soar-agent",
            "team": "BLUE",
            "status": soar_status,
            "duration_ms": round((time.perf_counter() - t_soar) * 1000, 1),
            "detail": soar_detail,
        })

    # Agent 5 (BLUE - Custody Ledger Agent)
    t4 = time.perf_counter()
    ledger = AuditLedger(out / "audit_ledger.jsonl")
    ledger.append_event(
        "AGENT_PIPELINE_EXECUTED",
        "agents-hub:coordinator",
        {
            "target": target,
            "workspace_id": ws_meta["id"],
            "findings": len(report["findings"]),
            "gate_passed": gate["passed"],
            "executed_at": utc_now(),
        },
    )
    chain_status = ledger.verify_chain()
    trace.append({
        "agent": "blue-custody-agent",
        "team": "BLUE",
        "status": "VERIFIED" if chain_status.get("valid") else "ALERT",
        "duration_ms": round((time.perf_counter() - t4) * 1000, 1),
        "detail": f"Signed block #{chain_status.get('total_blocks', 0) - 1} | Ed25519: {chain_status.get('ed25519_enabled', False)}",
    })

    return {
        "status": "success",
        "workspace_id": ws_meta["id"],
        "report_filename": target_filename,
        "summary": report.get("summary", {}),
        "policy_gate": gate,
        "trace": trace,
    }
