import json
from pathlib import Path
from typing import Any

def evaluate_assessment(report: dict[str, Any], ground_truth: dict[str, Any]) -> dict[str, Any]:
    """
    Research Evaluation Metric Calculator:
    - Precision, Recall, F1 Score against ground truth
    - Duplicate reduction rate
    - Detection retention (verifying genuine vulnerabilities were not hidden)
    - Analyst review time saved estimate (baseline 3.5 mins/finding)
    """
    findings = report.get("findings", [])
    raw_obs_count = sum(len(f.get("evidence", [])) for f in findings)
    group_count = len(findings)

    # 1. Duplicate Reduction Rate
    if raw_obs_count > 0:
        dup_reduction_rate = round(1.0 - (group_count / raw_obs_count), 4)
    else:
        dup_reduction_rate = 0.0

    # 2. Match against Ground Truth Genuine Vulnerabilities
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

        # Check if any correlated finding contains this genuine vulnerability
        matched = False
        for f in findings:
            f_asset = f.get("asset", "").lower()
            f_vuln = f.get("vuln_id", "").upper()
            f_port = str(f.get("port", ""))
            f_text = (f.get("title", "") + " " + json.dumps(f.get("evidence", []))).lower()

            if f_asset == e_asset:
                if (e_vuln and e_vuln == f_vuln) or (e_port and e_port == f_port) or (expected.get("title", "").lower() in f_text):
                    matched = True
                    break

        if matched:
            tp += 1
            detected_genuine.append(expected)
        else:
            fn += 1
            missed_genuine.append(expected)

    # Check for known false positives in findings
    for known_fp in known_fp_list:
        fp_title = known_fp.get("title", "").lower()
        for f in findings:
            if fp_title in f.get("title", "").lower():
                fp += 1
                break

    # 3. Precision, Recall, F1
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    if (precision + recall) > 0:
        f1_score = round(2.0 * (precision * recall) / (precision + recall), 4)
    else:
        f1_score = 0.0

    # 4. Analyst Review Time Saved (assuming ~3.5 minutes per raw observation)
    time_saved_minutes = round((raw_obs_count - group_count) * 3.5, 1)
    time_saved_hours = round(time_saved_minutes / 60.0, 2)

    return {
        "benchmark_target": ground_truth.get("benchmark_target", "Unknown Lab"),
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
        "zero_vulnerabilities_masked": fn == 0,
        "estimated_analyst_time_saved_hours": time_saved_hours,
        "metrics_summary": {
            "duplicate_reduction": f"{round(dup_reduction_rate * 100, 1)}%",
            "precision": f"{round(precision * 100, 1)}%",
            "recall": f"{round(recall * 100, 1)}%",
            "f1_score": f"{round(f1_score * 100, 1)}%",
            "analyst_hours_saved": f"{time_saved_hours} hrs"
        }
    }
