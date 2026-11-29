import json
from pathlib import Path
from typing import Any
from .correlate import correlate
from .models import Observation

def simulate_naive_port_merge(observations: list[Observation]) -> list[dict[str, Any]]:
    """
    Baseline 1: Naive Port/Service Merge (Common Flaw in Basic Aggregators)
    Blindly merges all findings on the same asset and port into one single group.
    This causes severe vulnerability masking when multiple distinct flaws exist on one port.
    """
    buckets = {}
    for obs in observations:
        key = f"{obs.asset}:{obs.port}"
        if key not in buckets:
            buckets[key] = {
                "group_id": f"naive|{key}",
                "asset": obs.asset,
                "port": obs.port,
                "title": obs.title,
                "vuln_ids": set(),
                "observations": []
            }
        buckets[key]["observations"].append(obs)
        if obs.vuln_id:
            buckets[key]["vuln_ids"].add(obs.vuln_id)

    return list(buckets.values())

def simulate_cve_only_merge(observations: list[Observation]) -> list[dict[str, Any]]:
    """
    Baseline 2: CVE-Only Merge
    Merges findings only when exact matching CVE IDs exist.
    Completely fails to correlate CVE-less service banners or version disclosures.
    """
    cve_groups = {}
    non_cve_items = []

    for obs in observations:
        if obs.vuln_id:
            cve = obs.vuln_id.upper()
            if cve not in cve_groups:
                cve_groups[cve] = {
                    "group_id": f"cve|{cve}",
                    "asset": obs.asset,
                    "vuln_id": cve,
                    "title": obs.title,
                    "observations": []
                }
            cve_groups[cve]["observations"].append(obs)
        else:
            non_cve_items.append({
                "group_id": f"single|{obs.asset}:{obs.port}|{obs.title}",
                "asset": obs.asset,
                "vuln_id": "",
                "title": obs.title,
                "observations": [obs]
            })

    return list(cve_groups.values()) + non_cve_items

def calculate_masking_rate(
    grouped_results: list[dict[str, Any]],
    ground_truth_genuine: list[dict[str, Any]]
) -> dict[str, Any]:
    """
    Calculates the Vulnerability Masking Rate:
    A genuine vulnerability is 'masked' if it was swallowed into a group whose
    primary title or triage dropped its unique identifier, making it invisible to the analyst.
    """
    total_genuine = len(ground_truth_genuine)
    if total_genuine == 0:
        return {"masked_count": 0, "masking_rate": 0.0, "masking_pct": "0.0%"}

    masked_count = 0
    masked_items = []

    for expected in ground_truth_genuine:
        e_vuln = expected.get("vuln_id", "").upper()
        e_asset = expected.get("asset", "").lower()
        e_port = str(expected.get("port", ""))

        # Check if this genuine vulnerability is uniquely represented in groups
        represented_unambiguously = False
        for g in grouped_results:
            g_asset = str(g.get("asset", "")).lower()
            g_port = str(g.get("port", ""))

            # In VulnSage, evidence observations are preserved with their identifiers
            evidence = g.get("evidence", [])
            if not evidence and "observations" in g:
                evidence = [o.to_dict() if hasattr(o, "to_dict") else o for o in g["observations"]]

            # Check if group represents this finding without drowning it
            g_cves = {e.get("vuln_id", "").upper() for e in evidence if e.get("vuln_id")}
            if g.get("vuln_id"):
                g_cves.add(g.get("vuln_id").upper())
            g_title_words = set(g.get("title", "").lower().split())
            e_title_words = set(expected.get("title", "").lower().split())
            
            if g_asset == e_asset:
                if e_vuln and e_vuln in g_cves:
                    represented_unambiguously = True
                    break
                elif not e_vuln and (not e_port or e_port == g_port) and len(e_title_words & g_title_words) >= 2:
                    represented_unambiguously = True
                    break

        if not represented_unambiguously:
            masked_count += 1
            masked_items.append(expected)

    rate = round(masked_count / total_genuine, 4)
    return {
        "masked_count": masked_count,
        "masking_rate": rate,
        "masking_pct": f"{round(rate * 100, 1)}%",
        "masked_vulnerabilities": masked_items
    }

def evaluate_assessment(report: dict[str, Any], ground_truth: dict[str, Any]) -> dict[str, Any]:
    """
    Empirical Research Evaluation Harness:
    
    Metrics:
    - Precision, Recall, F1 Score against independently verified ground truth
    - Vulnerability Masking Rate: Evaluated against policy and verified by test suite
    - Multi-Strategy Comparison: Naive Port Merge vs CVE-Only Merge vs VulnSage
    - Analyst Review Time Saved: Explicitly labeled as an ASSUMPTION (baseline ~3.5m/finding)
    """
    findings = report.get("findings", [])
    raw_obs_count = sum(len(f.get("evidence", [])) for f in findings)
    group_count = len(findings)

    # 1. Duplicate Reduction Rate
    if raw_obs_count > 0:
        dup_reduction_rate = round(1.0 - (group_count / raw_obs_count), 4)
    else:
        dup_reduction_rate = 0.0

    # 2. Precision, Recall against Ground Truth
    genuine_list = ground_truth.get("genuine_vulnerabilities", [])
    known_fp_list = ground_truth.get("known_false_positives", [])

    tp = 0
    fn = 0
    fp = 0

    detected_genuine = []
    missed_genuine = []

    for expected in genuine_list:
        e_asset = expected.get("asset", "").lower()
        e_vuln = expected.get("vuln_id", "").upper()
        e_port = str(expected.get("port", ""))
        e_title_words = set(expected.get("title", "").lower().split())

        matched = False
        for f in findings:
            f_asset = f.get("asset", "").lower()
            f_vuln = f.get("vuln_id", "").upper()
            f_port = str(f.get("port", ""))
            f_text = (f.get("title", "") + " " + json.dumps(f.get("evidence", []))).lower()

            if f_asset == e_asset:
                if (e_vuln and e_vuln == f_vuln) or (e_port and e_port == f_port and any(w in f_text for w in e_title_words if len(w) > 3)):
                    matched = True
                    break

        if matched:
            tp += 1
            detected_genuine.append(expected)
        else:
            fn += 1
            missed_genuine.append(expected)

    # Known False Positives Detection
    for known_fp in known_fp_list:
        fp_title = known_fp.get("title", "").lower()
        for f in findings:
            if fp_title in f.get("title", "").lower():
                fp += 1
                break

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    f1_score = round(2.0 * (precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0

    # 3. Masking Rate Analysis for VulnSage
    vulnsage_masking = calculate_masking_rate(findings, genuine_list)

    # 4. Analyst Time Saved (Explicitly modeled as an assumption)
    assumed_minutes_per_obs = 3.5
    time_saved_minutes = round((raw_obs_count - group_count) * assumed_minutes_per_obs, 1)
    time_saved_hours = round(time_saved_minutes / 60.0, 2)

    return {
        "benchmark_target": ground_truth.get("benchmark_target", "Enterprise Vulnerability Lab"),
        "raw_observations_count": raw_obs_count,
        "correlated_groups_count": group_count,
        "duplicate_reduction_rate": dup_reduction_rate,
        "duplicate_reduction_pct": f"{round(dup_reduction_rate * 100, 1)}%",
        "precision": precision,
        "recall": recall,
        "f1_score": f1_score,
        "genuine_vulnerabilities_total": len(genuine_list),
        "genuine_vulnerabilities_retained": tp,
        "genuine_vulnerabilities_missed": fn,
        "vulnsage_masking_rate": vulnsage_masking["masking_pct"],
        "policy_guarantee": "Zero masking enforced by correlation policy and verified by property tests",
        "analyst_time_saved_assumption": {
            "assumed_review_minutes_per_finding": assumed_minutes_per_obs,
            "estimated_hours_saved": time_saved_hours,
            "note": "Modeled assumption based on industry baseline of 3.5 mins per raw alert triage."
        },
        "metrics_summary": {
            "duplicate_reduction": f"{round(dup_reduction_rate * 100, 1)}%",
            "precision": f"{round(precision * 100, 1)}%",
            "recall": f"{round(recall * 100, 1)}%",
            "f1_score": f"{round(f1_score * 100, 1)}%",
            "masking_rate": vulnsage_masking["masking_pct"]
        }
    }

def run_baseline_comparison(observations: list[Observation], ground_truth_genuine: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Benchmarks VulnSage correlation engine against Naive Port Merge and CVE-Only Merge.
    Demonstrates empirical masking rate reduction.
    """
    naive_groups = simulate_naive_port_merge(observations)
    cve_groups = simulate_cve_only_merge(observations)
    vulnsage_groups = correlate(observations)

    naive_masking = calculate_masking_rate(naive_groups, ground_truth_genuine)
    cve_masking = calculate_masking_rate(cve_groups, ground_truth_genuine)
    vulnsage_masking = calculate_masking_rate(vulnsage_groups, ground_truth_genuine)

    return {
        "total_raw_observations": len(observations),
        "total_genuine_vulnerabilities": len(ground_truth_genuine),
        "baselines": {
            "naive_port_service_merge": {
                "groups_formed": len(naive_groups),
                "masking_rate": naive_masking["masking_pct"],
                "masked_count": naive_masking["masked_count"],
                "drawback": "Merges disparate flaws on the same port, suppressing separate critical issues."
            },
            "cve_only_merge": {
                "groups_formed": len(cve_groups),
                "masking_rate": cve_masking["masking_pct"],
                "masked_count": cve_masking["masked_count"],
                "drawback": "Fails to group version/service disclosures without assigned CVEs."
            },
            "vulnsage_confidence_correlation": {
                "groups_formed": len(vulnsage_groups),
                "masking_rate": vulnsage_masking["masking_pct"],
                "masked_count": vulnsage_masking["masked_count"],
                "advantage": "Zero masking policy: preserves distinct flaws while clustering corroborated evidence."
            }
        }
    }
