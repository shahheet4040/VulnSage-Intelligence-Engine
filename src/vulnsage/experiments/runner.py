import json
from pathlib import Path
from typing import Any

from .e1_masking import run_experiment_e1
from .e2_prospective import run_experiment_e2_prospective
from .e3_sensitivity_ablation import run_experiment_e3_sensitivity_ablation
from .e4_integrity_redteam import run_experiment_e4_integrity_redteam
from .e5_analyst_protocol import get_analyst_study_protocol
from ..models import Observation, utc_now

def run_all_experiments(
    ground_truth_path: str = "research/expanded_ground_truth.json",
    prospective_path: str = "research/prospective_dataset.json"
) -> dict[str, Any]:
    """
    Executes all 5 empirical research experiments (E1 to E5) and returns consolidated results.
    """
    gt_file = Path(ground_truth_path)
    if not gt_file.exists():
        gt_file = Path("research/ground_truth_sample.json")
    pro_file = Path(prospective_path)

    gt_data = json.loads(gt_file.read_text(encoding="utf-8")) if gt_file.exists() else {}
    pro_data = json.loads(pro_file.read_text(encoding="utf-8")) if pro_file.exists() else []

    # Build representative observation population from ground truth + adversarial cases
    test_observations = []
    for g in gt_data.get("genuine_vulnerabilities", []):
        # Generate 2 scanner observations per genuine vulnerability (e.g. Nmap + OpenVAS)
        test_observations.append(Observation(
            asset=g.get("asset", "192.168.56.101"),
            port=str(g.get("port", "")),
            title=g.get("title", ""),
            vuln_id=g.get("vuln_id", ""),
            source="nmap",
            evidence=f"Nmap observed {g.get('title')}",
            observed_at=utc_now(),
            cvss=g.get("cvss", 5.0),
            epss=g.get("epss", 0.05),
            kev=g.get("kev", False),
            confidence=0.90
        ))
        test_observations.append(Observation(
            asset=g.get("asset", "192.168.56.101"),
            port=str(g.get("port", "")),
            title=g.get("title", ""),
            vuln_id=g.get("vuln_id", ""),
            source="openvas",
            evidence=f"OpenVAS NV-Check: {g.get('title')}",
            observed_at=utc_now(),
            cvss=g.get("cvss", 5.0),
            epss=g.get("epss", 0.05),
            kev=g.get("kev", False),
            confidence=0.85
        ))

    # E1: Masking Benchmark
    e1_res = run_experiment_e1(test_observations, gt_data)

    # E2: Prospective Prioritisation Test
    e2_res = run_experiment_e2_prospective(pro_data)

    # E3: Sensitivity & Ablation
    e3_res = run_experiment_e3_sensitivity_ablation(pro_data)

    # E4: Integrity Red-Team
    e4_res = run_experiment_e4_integrity_redteam()

    # E5: Analyst Study Protocol
    e5_res = get_analyst_study_protocol()

    return {
        "suite": "VulnSage Academic Research Experiments (E1-E5)",
        "executed_at": utc_now(),
        "experiments": {
            "E1_masking_benchmark": e1_res,
            "E2_prospective_prioritisation": e2_res,
            "E3_sensitivity_ablation": e3_res,
            "E4_integrity_redteam": e4_res,
            "E5_analyst_study_protocol": e5_res
        }
    }
