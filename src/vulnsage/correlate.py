from collections import defaultdict
import re
from typing import Any
from .models import Observation

def _clean_token(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]", "", s).lower()

def _are_compatible_vulnerabilities(obs_a: Observation, obs_b: Observation) -> bool:
    """
    Determine if two observations on the same service describe a compatible/related vulnerability.
    """
    # 1. Exact or normalized CVE match
    if obs_a.vuln_id and obs_b.vuln_id:
        return obs_a.vuln_id.strip().upper() == obs_b.vuln_id.strip().upper()

    # 2. If one has a specific CVE and the other has a different specific CVE, they are DIFFERENT
    if obs_a.vuln_id and obs_b.vuln_id and obs_a.vuln_id.strip().upper() != obs_b.vuln_id.strip().upper():
        return False

    # 3. Check title token overlap (e.g. "nginx http server" vs "nginx web server")
    tokens_a = {_clean_token(t) for t in obs_a.title.split() if len(t) > 2}
    tokens_b = {_clean_token(t) for t in obs_b.title.split() if len(t) > 2}
    overlap = tokens_a & tokens_b

    # Exclude trivial generic words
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
    - Same asset + same CVE -> Strong match (group together)
    - Same asset + same port + same service + compatible vulnerability -> Possible match
    - Same asset + same service only (incompatible or distinct flaws) -> Keep separate
    - Conflicting scanner results -> Flag for analyst review
    
    Preserves all original observations intact within each correlated group.
    """
    # Step 1: Partition observations by Asset
    asset_buckets = defaultdict(list)
    for obs in observations:
        asset_buckets[obs.asset].append(obs)

    result_groups = []

    for asset, obs_list in asset_buckets.items():
        # Within an asset, cluster observations based on relationship rules
        assigned = [False] * len(obs_list)

        for i, obs_a in enumerate(obs_list):
            if assigned[i]:
                continue

            current_group = [obs_a]
            assigned[i] = True
            relationship = "single_observation"
            match_confidence = obs_a.confidence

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

                # Rule 2: Same asset + same port + same service + compatible vulnerability -> Possible match
                same_port = (obs_a.port and obs_b.port and obs_a.port == obs_b.port) or (obs_a.service and obs_b.service and obs_a.service == obs_b.service)
                if same_port and _are_compatible_vulnerabilities(obs_a, obs_b):
                    current_group.append(obs_b)
                    assigned[j] = True
                    if relationship != "strong_match":
                        relationship = "possible_match"
                    continue

                # Rule 3: Same asset + same service only -> KEEP SEPARATE
                # (handled implicitly by not grouping obs_b into current_group)

            # Analyze the formed group
            sources = sorted({m.source for m in current_group})
            source_count = len(sources)
            conflicts = _detect_conflicts(current_group)

            # Determine triage status and confidence
            if conflicts:
                relationship = "conflicting_results"
                triage_status = "flag_for_analyst_review"
                # Reduce confidence when results contradict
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

            # Stable group key
            if current_group[0].vuln_id:
                group_id = f"{asset}|vuln|{current_group[0].vuln_id.upper()}"
            elif current_group[0].service:
                group_id = f"{asset}|service|{current_group[0].service.lower()}|{_clean_token(current_group[0].title)}"
            else:
                group_id = f"{asset}|obs|{current_group[0].source}|{_clean_token(current_group[0].title)}"

            result_groups.append({
                "group_id": group_id,
                "fingerprint": current_group[0].fingerprint,
                "asset": asset,
                "title": current_group[0].title,
                "vuln_id": current_group[0].vuln_id,
                "service": current_group[0].service,
                "port": current_group[0].port,
                "relationship": relationship,
                "sources": sources,
                "source_count": source_count,
                "confidence_indicator": round(confidence_indicator, 2),
                "triage": triage_status,
                "conflicts": conflicts,
                "conflict_flag": len(conflicts) > 0,
                # Retain all original observations intact
                "evidence": [m.to_dict() for m in current_group]
            })

    # Sort deterministically
    return sorted(result_groups, key=lambda g: g["group_id"])
