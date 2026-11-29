from collections import defaultdict
from .models import Observation

def correlation_key(obs: Observation) -> tuple:
    # Conservative: only merge identical vulnerability IDs, or same service observations
    # with the same normalised title. Never merge solely because assets share an IP range.
    if obs.vuln_id:
        return (obs.asset, "vuln", obs.vuln_id.upper())
    if obs.service:
        return (obs.asset, "service", obs.service.lower(), obs.title.strip().lower())
    return (obs.asset, "observation", obs.source, obs.title.strip().lower())

def correlate(observations: list[Observation]) -> list[dict]:
    groups = defaultdict(list)
    for obs in observations:
        groups[correlation_key(obs)].append(obs)
    result = []
    for key, members in sorted(groups.items(), key=lambda item: str(item[0])):
        sources = sorted({m.source for m in members})
        # This is a heuristic review-confidence indicator, not a probability.
        confidence = min(0.95, max(m.confidence for m in members) + 0.10 * (len(sources) - 1))
        result.append({
            "group_id": "|".join(map(str, key)),
            "asset": members[0].asset,
            "title": members[0].title,
            "vuln_id": members[0].vuln_id,
            "sources": sources,
            "source_count": len(sources),
            "evidence": [m.to_dict() for m in members],
            "confidence_indicator": round(confidence, 2),
            "triage": "multi-source" if len(sources) > 1 else "single-source-review"
        })
    return result
