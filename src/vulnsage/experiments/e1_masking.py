import hashlib
import json
import re
from typing import Any
from ..correlate import correlate
from ..models import Observation
from .stats import wilson_score_interval, rule_of_three_upper_bound

def simulate_defectdojo_hash_merge(observations: list[Observation]) -> list[dict[str, Any]]:
    """
    Simulates OWASP DefectDojo deduplication logic:
    Generates a deduplication_hash based on normalized title, port, and file/service name.
    Findings with the same hash are marked duplicate and collapsed into the first finding.
    """
    groups = {}
    for obs in observations:
        clean_title = re.sub(r"[^a-zA-Z0-9]", "", obs.title.lower())
        seed = f"{obs.asset}|{obs.port}|{clean_title}"
        dedup_hash = hashlib.sha256(seed.encode("utf-8")).hexdigest()

        if dedup_hash not in groups:
            groups[dedup_hash] = {
                "group_id": f"defectdojo|{dedup_hash[:12]}",
                "asset": obs.asset,
                "port": obs.port,
                "title": obs.title,
                "vuln_id": obs.vuln_id,
                "observations": []
            }
        groups[dedup_hash]["observations"].append(obs)

    return list(groups.values())

def simulate_port_merge(observations: list[Observation]) -> list[dict[str, Any]]:
    """Naive Port Merge: blindly collapses all findings on same asset+port."""
    groups = {}
    for obs in observations:
        key = f"{obs.asset}:{obs.port}"
        if key not in groups:
            groups[key] = {
                "group_id": f"port_merge|{key}",
                "asset": obs.asset,
                "port": obs.port,
                "title": obs.title,
                "vuln_id": obs.vuln_id,
                "observations": []
            }
        groups[key]["observations"].append(obs)
    return list(groups.values())

def simulate_cve_only_merge(observations: list[Observation]) -> list[dict[str, Any]]:
    """CVE-Only Merge: groups exclusively by exact CVE; non-CVEs left unmerged."""
    groups = {}
    singletons = []
    for obs in observations:
        if obs.vuln_id and obs.vuln_id.upper().startswith("CVE-"):
            cve = obs.vuln_id.upper()
            key = f"{obs.asset}|{cve}"
            if key not in groups:
                groups[key] = {
                    "group_id": f"cve_merge|{key}",
                    "asset": obs.asset,
                    "port": obs.port,
                    "title": obs.title,
                    "vuln_id": cve,
                    "observations": []
                }
            groups[key]["observations"].append(obs)
        else:
            singletons.append({
                "group_id": f"singleton|{obs.asset}:{obs.port}|{obs.title}",
                "asset": obs.asset,
                "port": obs.port,
                "title": obs.title,
                "vuln_id": "",
                "observations": [obs]
            })
    return list(groups.values()) + singletons

def evaluate_strategy_masking(
    strategy_name: str,
    grouped_findings: list[dict[str, Any]],
    ground_truth_genuine: list[dict[str, Any]],
    raw_obs_count: int
) -> dict[str, Any]:
    """
    Evaluates masking, over-merge, and under-merge rates for a grouping strategy.
    """
    total_genuine = len(ground_truth_genuine)
    masked_count = 0
    over_merge_count = 0

    for expected in ground_truth_genuine:
        e_vuln = expected.get("vuln_id", "").upper()
        e_asset = expected.get("asset", "").lower()
        e_port = str(expected.get("port", ""))
        e_title_tokens = set(expected.get("title", "").lower().split())

        # Check if the genuine vulnerability is represented without being drowned or misattributed
        represented_unambiguously = False
        for g in grouped_findings:
            g_asset = str(g.get("asset", "")).lower()
            g_port = str(g.get("port", ""))
            obs_list = g.get("evidence", []) if "evidence" in g else g.get("observations", [])
            obs_dicts = [o.to_dict() if hasattr(o, "to_dict") else o for o in obs_list]

            cves_in_group = {o.get("vuln_id", "").upper() for o in obs_dicts if o.get("vuln_id")}
            if g.get("vuln_id"):
                cves_in_group.add(g.get("vuln_id").upper())

            g_title_tokens = set(g.get("title", "").lower().split())

            if g_asset == e_asset:
                if e_vuln and e_vuln in cves_in_group:
                    # Check for over-merge: does this group also claim a DIFFERENT distinct genuine CVE on the same port?
                    other_distinct_cves = [
                        x.get("vuln_id", "").upper() for x in ground_truth_genuine
                        if x.get("vuln_id") and x.get("vuln_id").upper() != e_vuln and str(x.get("port", "")) == e_port
                    ]
                    if any(other in cves_in_group for other in other_distinct_cves):
                        over_merge_count += 1
                    represented_unambiguously = True
                    break
                elif not e_vuln and (not e_port or e_port == g_port) and len(e_title_tokens & g_title_tokens) >= 2:
                    represented_unambiguously = True
                    break

        if not represented_unambiguously:
            masked_count += 1

    masking_rate = round(masked_count / total_genuine, 4) if total_genuine > 0 else 0.0
    groups_count = len(grouped_findings)
    dup_reduction = round(1.0 - (groups_count / raw_obs_count), 4) if raw_obs_count > 0 else 0.0

    # Confidence interval calculation
    if masked_count == 0:
        ci_low = 0.0
        ci_high = rule_of_three_upper_bound(total_genuine)
    else:
        ci_low, ci_high = wilson_score_interval(masked_count, total_genuine)

    return {
        "strategy": strategy_name,
        "groups_formed": groups_count,
        "duplicate_reduction": f"{round(dup_reduction * 100, 1)}%",
        "masked_count": masked_count,
        "masking_rate": f"{round(masking_rate * 100, 1)}%",
        "masking_95_ci": [ci_low, ci_high],
        "masking_ci_formatted": f"[{round(ci_low*100, 1)}%, {round(ci_high*100, 1)}%]",
        "over_merge_cases": over_merge_count,
        "over_merge_rate": f"{round((over_merge_count / total_genuine) * 100, 1)}%" if total_genuine > 0 else "0.0%"
    }

def run_experiment_e1(observations: list[Observation], ground_truth: dict[str, Any]) -> dict[str, Any]:
    """
    Experiment E1: Masking Benchmark (4-Strategy Comparative Study).
    Evaluates cross-scanner duplicate reduction and vulnerability masking on heterogeneous lab data.
    """
    genuine_list = ground_truth.get("genuine_vulnerabilities", [])
    raw_n = len(observations)

    # 1. Port Merge
    port_groups = simulate_port_merge(observations)
    r_port = evaluate_strategy_masking("port_merge", port_groups, genuine_list, raw_n)

    # 2. CVE-Only Merge
    cve_groups = simulate_cve_only_merge(observations)
    r_cve = evaluate_strategy_masking("cve_only_merge", cve_groups, genuine_list, raw_n)

    # 3. DefectDojo Deduplication Hash
    dojo_groups = simulate_defectdojo_hash_merge(observations)
    r_dojo = evaluate_strategy_masking("defectdojo_hash", dojo_groups, genuine_list, raw_n)

    # 4. VulnSage Confidence-Based Correlation
    vulnsage_groups = correlate(observations)
    r_vulnsage = evaluate_strategy_masking("vulnsage_correlation", vulnsage_groups, genuine_list, raw_n)

    return {
        "experiment_id": "E1",
        "title": "Cross-Scanner Masking & Deduplication Benchmark",
        "sample_size_raw_observations": raw_n,
        "sample_size_genuine_vulnerabilities": len(genuine_list),
        "rule_of_three_upper_bound_at_zero_error": f"{round(rule_of_three_upper_bound(len(genuine_list)) * 100, 2)}%",
        "strategies": [r_port, r_cve, r_dojo, r_vulnsage],
        "findings_summary": (
            f"VulnSage observed {r_vulnsage['masked_count']} masked flaws across {len(genuine_list)} genuine test cases "
            f"(95% upper bound: {r_vulnsage['masking_ci_formatted']}). "
            f"Baseline port_merge masked {r_port['masked_count']} ({r_port['masking_rate']}) flaws, and "
            f"DefectDojo hash-based dedup masked {r_dojo['masked_count']} ({r_dojo['masking_rate']}) flaws due to title divergence."
        )
    }
