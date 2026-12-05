import hashlib
from collections import defaultdict
from typing import Any

EXPLOIT_KEYWORDS = (
    "backdoor",
    "rce",
    "remote code execution",
    "heartbleed",
    "path traversal",
    "sql injection",
    "command injection",
    "authentication bypass",
    "xss",
    "cross-site scripting",
    "ssrf",
    "overflow",
)

WEAKNESS_KEYWORDS = (
    "missing",
    "csp",
    "hsts",
    "x-frame-options",
    "x-content-type-options",
    "anonymous",
    "cleartext",
    "weak tls",
    "deprecated tls",
    "default",
    "unauthenticated",
    "disclosure",
    "banner",
    "header",
    "cipher",
    "configuration",
)


def _classify_stage(finding: dict[str, Any]) -> str:
    """Classify a finding into an attack-chain stage: entry_surface, weakness, or exploit."""
    title = (finding.get("title") or "").lower()
    vuln_id = (finding.get("vuln_id") or "").strip().upper()
    risk = finding.get("risk", {})
    score = float(risk.get("score", 0.0))
    ssvc = risk.get("ssvc_action", "")
    kev = bool(finding.get("threat_intel", {}).get("kev", {}).get("listed", False))

    if kev or ssvc == "Act" or score >= 65.0 or any(k in title for k in EXPLOIT_KEYWORDS):
        return "exploit"
    if vuln_id.startswith("CVE-") and score >= 45.0:
        return "exploit"
    if title.startswith("open service:") or title.startswith("active web service") or title.startswith("host reachable"):
        return "entry_surface"
    if any(k in title for k in WEAKNESS_KEYWORDS) or score >= 15.0:
        return "weakness"
    return "entry_surface"


def build_attack_paths(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Correlate findings sharing the same host/asset into multi-stage Attack-Path Context Graphs:
      Entry Surface (open port/service) -> Weakness / Misconfiguration -> Exploitable CVE/Flaw -> Asset Impact.
    """
    by_asset: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        asset = (f.get("asset") or "unknown").strip()
        by_asset[asset].append(f)

    chains: list[dict[str, Any]] = []
    for asset, asset_findings in by_asset.items():
        if len(asset_findings) < 2:
            # Include single critical/high exploit chain with asset impact if score >= 65
            top_score = max((float(x.get("risk", {}).get("score", 0.0)) for x in asset_findings), default=0.0)
            if top_score < 65.0:
                continue

        staged: dict[str, list[dict[str, Any]]] = {"entry_surface": [], "weakness": [], "exploit": []}
        for f in asset_findings:
            staged[_classify_stage(f)].append(f)

        # Require at least one exploit or >=2 distinct stages to form a meaningful attack chain
        non_empty_stages = [s for s in ("entry_surface", "weakness", "exploit") if staged[s]]
        if not staged["exploit"] and len(non_empty_stages) < 2:
            continue

        # Sort each stage by risk score descending and pick representative nodes (up to 3 per stage for graph clarity)
        for s in staged:
            staged[s].sort(key=lambda x: float(x.get("risk", {}).get("score", 0.0)), reverse=True)

        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, str]] = []
        stage_node_ids: dict[str, list[str]] = {"entry_surface": [], "weakness": [], "exploit": []}

        for stage_name in ("entry_surface", "weakness", "exploit"):
            for idx, item in enumerate(staged[stage_name][:3]):
                nid = f"{asset}::{stage_name}::{idx}"
                risk = item.get("risk", {})
                nodes.append({
                    "id": nid,
                    "stage": stage_name,
                    "label": (item.get("title") or "Observation")[:46],
                    "full_title": item.get("title") or "Observation",
                    "port": item.get("port") or "",
                    "vuln_id": item.get("vuln_id") or "",
                    "score": float(risk.get("score", 0.0)),
                    "level": risk.get("level", "low"),
                    "sources": item.get("sources", []),
                    "group_id": item.get("group_id", ""),
                })
                stage_node_ids[stage_name].append(nid)

        asset_crit = next((f.get("asset_criticality", "medium") for f in asset_findings if f.get("asset_criticality")), "medium")
        impact_id = f"{asset}::impact"
        nodes.append({
            "id": impact_id,
            "stage": "impact",
            "label": f"{asset} ({asset_crit.upper()})",
            "full_title": f"Target Asset Compromise ({asset}, Criticality: {asset_crit})",
            "port": "",
            "vuln_id": "",
            "score": {"critical": 100.0, "high": 80.0, "medium": 55.0, "low": 30.0}.get(asset_crit, 55.0),
            "level": asset_crit,
            "sources": sorted({src for f in asset_findings for src in f.get("sources", [])}),
            "group_id": "",
        })

        # Connect stages left-to-right: entry_surface -> weakness -> exploit -> impact
        ordered_layers = [layer for layer in (stage_node_ids["entry_surface"], stage_node_ids["weakness"], stage_node_ids["exploit"], [impact_id]) if layer]
        relation_labels = {
            ("entry_surface", "weakness"): "exposes",
            ("entry_surface", "exploit"): "exposes_service",
            ("entry_surface", "impact"): "reaches",
            ("weakness", "exploit"): "amplifies",
            ("weakness", "impact"): "weakens_posture",
            ("exploit", "impact"): "compromises",
        }

        for i in range(len(ordered_layers) - 1):
            src_layer = ordered_layers[i]
            dst_layer = ordered_layers[i + 1]
            src_stage = next(n["stage"] for n in nodes if n["id"] == src_layer[0])
            dst_stage = next(n["stage"] for n in nodes if n["id"] == dst_layer[0])
            rel = relation_labels.get((src_stage, dst_stage), "leads_to")
            for s_id in src_layer:
                for d_id in dst_layer:
                    edges.append({"from": s_id, "to": d_id, "relation": rel})

        max_finding_score = max((float(f.get("risk", {}).get("score", 0.0)) for f in asset_findings), default=0.0)
        stage_bonus = 6.0 if (stage_node_ids["entry_surface"] and stage_node_ids["exploit"]) else 3.0
        crit_bonus = {"critical": 8.0, "high": 5.0, "medium": 2.0, "low": 0.0}.get(asset_crit, 2.0)
        chain_score = round(min(100.0, max_finding_score + stage_bonus + crit_bonus), 1)

        if chain_score >= 85.0:
            chain_sev = "critical"
        elif chain_score >= 65.0:
            chain_sev = "high"
        elif chain_score >= 40.0:
            chain_sev = "medium"
        else:
            chain_sev = "low"

        # Build concise narrative
        parts = []
        if staged["entry_surface"]:
            e0 = staged["entry_surface"][0]
            parts.append(f"Exposed {e0.get('port') or e0.get('title')} ({', '.join(e0.get('sources', []))})")
        if staged["weakness"]:
            w0 = staged["weakness"][0]
            parts.append(f"{w0.get('title')} ({', '.join(w0.get('sources', []))})")
        if staged["exploit"]:
            x0 = staged["exploit"][0]
            parts.append(f"{x0.get('vuln_id') or x0.get('title')} ({', '.join(x0.get('sources', []))})")
        parts.append(f"{asset_crit.capitalize()}-Criticality Asset ({asset})")

        key_str = f"{asset}|" + "|".join(sorted(f.get("group_id", "") for f in asset_findings))
        chain_id = hashlib.sha256(key_str.encode("utf-8")).hexdigest()[:12]

        chains.append({
            "chain_id": f"chain-{chain_id}",
            "asset": asset,
            "asset_criticality": asset_crit,
            "chain_score": chain_score,
            "chain_severity": chain_sev,
            "finding_count": len(asset_findings),
            "stage_counts": {
                "entry_surface": len(staged["entry_surface"]),
                "weakness": len(staged["weakness"]),
                "exploit": len(staged["exploit"]),
            },
            "narrative": " -> ".join(parts),
            "nodes": nodes,
            "edges": edges,
        })

    chains.sort(key=lambda c: c["chain_score"], reverse=True)
    return chains
