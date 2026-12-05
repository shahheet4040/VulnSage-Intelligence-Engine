from typing import Any

EXEMPT_TRIAGE_STATES = {"false_positive", "remediated", "accepted_risk"}


def evaluate_policy_gate(
    report: dict[str, Any],
    max_score: float = 85.0,
    block_on_ssvc: tuple[str, ...] = ("Act",),
    fail_on_kev: bool = False,
) -> dict[str, Any]:
    """
    Evaluate an assessment report against DevSecOps CI/CD release-gate rules.
    Returns passed=False (exit code 1 in CLI) if any non-exempt finding triggers:
      - SSVC decision in block_on_ssvc (default: 'Act')
      - Risk score >= max_score (default: 85.0)
      - Optional: CISA KEV listing when fail_on_kev=True
    Findings marked 'false_positive', 'remediated', or 'accepted_risk' by an analyst are bypassed.
    """
    findings = report.get("findings", [])
    blockers: list[dict[str, Any]] = []
    exempted_count = 0

    for f in findings:
        status = (f.get("analyst_status") or "unreviewed").lower()
        risk = f.get("risk", {})
        score = float(risk.get("score", 0.0))
        ssvc = risk.get("ssvc_action") or "Track"
        kev = bool(f.get("threat_intel", {}).get("kev", {}).get("listed", False))

        reasons = []
        if ssvc in block_on_ssvc:
            reasons.append(f"SSVC decision is '{ssvc}'")
        if score >= max_score:
            reasons.append(f"Risk score {score} >= threshold {max_score}")
        if fail_on_kev and kev:
            reasons.append("Listed in CISA KEV catalog")

        if reasons:
            if status in EXEMPT_TRIAGE_STATES:
                exempted_count += 1
            else:
                blockers.append({
                    "group_id": f.get("group_id", ""),
                    "title": f.get("title", "Unknown Finding"),
                    "asset": f.get("asset", ""),
                    "vuln_id": f.get("vuln_id", ""),
                    "score": score,
                    "ssvc_action": ssvc,
                    "analyst_status": status,
                    "reasons": reasons,
                })

    passed = len(blockers) == 0
    return {
        "passed": passed,
        "exit_code": 0 if passed else 1,
        "total_findings": len(findings),
        "blocking_count": len(blockers),
        "exempted_by_triage": exempted_count,
        "policy": {
            "max_score": max_score,
            "block_on_ssvc": list(block_on_ssvc),
            "fail_on_kev": fail_on_kev,
        },
        "blockers": blockers,
        "summary": (
            f"POLICY PASSED: 0 blocking findings ({exempted_count} exempted by analyst VEX triage)."
            if passed
            else f"POLICY FAILED: {len(blockers)} unmitigated finding(s) exceeded release gate rules."
        ),
    }
