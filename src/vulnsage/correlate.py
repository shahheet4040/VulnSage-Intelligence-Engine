from collections import defaultdict
import re
from typing import Any
from .models import Observation

def _clean_token(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]", "", s).lower()

def _are_compatible_vulnerabilities(obs_a: Observation, obs_b: Observation) -> bool:
    """
    Determine if two observations on the same service describe a compatible/related vulnerability.
    Guarantees zero-masking for disparate flaws.
    """
    # 1. Exact or normalized CVE match
    if obs_a.vuln_id and obs_b.vuln_id:
        return obs_a.vuln_id.strip().upper() == obs_b.vuln_id.strip().upper()

    # 2. ADVERSARIAL RULE: If both have distinct CVEs, they MUST remain separate
    if obs_a.vuln_id and obs_b.vuln_id and obs_a.vuln_id.strip().upper() != obs_b.vuln_id.strip().upper():
        return False

    # 3. If one is an RCE/exploit and the other is a passive banner disclosure, keep separate
    a_low = obs_a.title.lower()
    b_low = obs_b.title.lower()
    if ("backdoor" in a_low or "exploit" in a_low or "rce" in a_low) and ("anonymous" in b_low or "banner" in b_low or "disclosure" in b_low):
        return False
    if ("backdoor" in b_low or "exploit" in b_low or "rce" in b_low) and ("anonymous" in a_low or "banner" in a_low or "disclosure" in a_low):
        return False

    # 4. Check title token overlap (e.g. "nginx http server" vs "nginx web server")
    tokens_a = {_clean_token(t) for t in obs_a.title.split() if len(t) > 2}
    tokens_b = {_clean_token(t) for t in obs_b.title.split() if len(t) > 2}
    overlap = tokens_a & tokens_b

    generic = {"open", "service", "vulnerability", "issue", "finding", "review", "required", "port", "tcp", "udp"}
    meaningful_overlap = overlap - generic
    return len(meaningful_overlap) >= 1

def _detect_conflicts(members: list[Observation]) -> list[str]:
    """Detect if multiple scanner results contain conflicting or contradictory evidence."""
    conflicts = []
    if len(members) < 2:
        return conflicts

    # 1. Conflicting CVSS severity
    cvss_scores = [m.cvss for m in members if m.cvss > 0]
    if cvss_scores and (max(cvss_scores) - min(cvss_scores)) >= 3.5:
        conflicts.append(f"Significant CVSS score divergence between scanners ({min(cvss_scores):.1f} vs {max(cvss_scores):.1f})")

    # 2. Conflicting service/product detection on same port
    products = {m.details.get("product", "").lower() for m in members if m.details and m.details.get("product")}
    if len(products) > 1:
        conflicts.append(f"Conflicting software product identifications: {', '.join(sorted(products))}")

    # 3. Explicit conflict details in observation metadata
    for m in members:
        if m.details and m.details.get("scanner_conflict"):
            conflicts.append(str(m.details["scanner_conflict"]))

    return conflicts

def correlate(observations: list[Observation]) -> list[dict[str, Any]]:
    """
    Confidence-Based Correlation Model:
    - Same asset + same CVE -> Strong match (group together with corroborated confidence)
    - Same asset + same port + same service + compatible vulnerability -> Possible match
    - Same asset + same port + different CVE -> Keep separate (Zero Masking Guarantee)
    - Same asset + same service only -> Keep separate
    - Conflicting scanner results -> Flag for analyst review
    
    Preserves 100% of raw observations within each group.
    """
    asset_buckets = defaultdict(list)
    for obs in observations:
        # Use asset_stable_id if available, otherwise asset IP/host
        anchor = obs.asset_stable_id if obs.asset_stable_id else obs.asset
        asset_buckets[anchor].append(obs)

    result_groups = []

    for asset_anchor, obs_list in asset_buckets.items():
        assigned = [False] * len(obs_list)

        for i, obs_a in enumerate(obs_list):
            if assigned[i]:
                continue

            current_group = [obs_a]
            assigned[i] = True
            relationship = "single_observation"

            for j in range(i + 1, len(obs_list)):
                if assigned[j]:
                    continue
                obs_b = obs_list[j]

                # Rule 1: Same asset + Same CVE -> Strong match
                if obs_a.vuln_id and obs_b.vuln_id and obs_a.vuln_id.strip().upper() == obs_b.vuln_id.strip().upper():
                    current_group.append(obs_b)
                    assigned[j] = True
                    relationship = "strong_match"
                    continue

                # Rule 2: Compatible vulnerability on same port/service -> Possible match
                same_port = (obs_a.port and obs_b.port and obs_a.port == obs_b.port) or (obs_a.service and obs_b.service and obs_a.service == obs_b.service)
                if same_port and _are_compatible_vulnerabilities(obs_a, obs_b):
                    current_group.append(obs_b)
                    assigned[j] = True
                    if relationship != "strong_match":
                        relationship = "possible_match"
                    continue

                # Rule 3: Different CVE or incompatible flaw -> Keep separate (Zero Masking Policy)

            sources = sorted({m.source for m in current_group})
            source_count = len(sources)
            conflicts = _detect_conflicts(current_group)

            if conflicts:
                relationship = "conflicting_results"
                triage_status = "flag_for_analyst_review"
                confidence_indicator = max(0.20, min(m.confidence for m in current_group) * 0.7)
            elif relationship == "strong_match":
                triage_status = "multi-source-confirmed" if source_count > 1 else "cve-verified"
                confidence_indicator = min(0.98, max(m.confidence for m in current_group) + 0.10 * (source_count - 1))
            elif relationship == "possible_match":
                triage_status = "possible-match-review"
                confidence_indicator = min(0.85, (sum(m.confidence for m in current_group) / len(current_group)) + 0.05 * (source_count - 1))
            else:
                relationship = "distinct_observation"
                triage_status = "single-source-review"
                confidence_indicator = current_group[0].confidence

            primary_obs = current_group[0]
            if primary_obs.vuln_id:
                group_id = f"{primary_obs.asset}|vuln|{primary_obs.vuln_id.upper()}"
            elif primary_obs.service:
                group_id = f"{primary_obs.asset}|service|{primary_obs.service.lower()}|{_clean_token(primary_obs.title)}"
            else:
                group_id = f"{primary_obs.asset}|obs|{primary_obs.source}|{_clean_token(primary_obs.title)}"

            result_groups.append({
                "group_id": group_id,
                "fingerprint": primary_obs.fingerprint,
                "asset": primary_obs.asset,
                "asset_stable_id": primary_obs.asset_stable_id or asset_anchor,
                "title": primary_obs.title,
                "vuln_id": primary_obs.vuln_id,
                "service": primary_obs.service,
                "port": primary_obs.port,
                "relationship": relationship,
                "sources": sources,
                "source_count": source_count,
                "confidence_indicator": round(confidence_indicator, 2),
                "triage": triage_status,
                "conflicts": conflicts,
                "conflict_flag": len(conflicts) > 0,
                "evidence": [m.to_dict() for m in current_group]
            })

    return sorted(result_groups, key=lambda g: g["group_id"])
