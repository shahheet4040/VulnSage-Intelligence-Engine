def prioritise(cvss: float, epss: float, kev: bool, exposed: bool, confidence: float) -> dict:
    cvss = min(10.0, max(0.0, float(cvss)))
    epss = min(1.0, max(0.0, float(epss)))
    confidence = min(1.0, max(0.0, float(confidence)))
    # Transparent heuristic, not a calibrated probability or replacement for CVSS.
    base = (cvss / 10.0) * 45
    threat = epss * 25 + (20 if kev else 0)
    exposure = 10 if exposed else 0
    raw = base + threat + exposure
    adjusted = raw * (0.65 + 0.35 * confidence)
    score = round(min(100.0, adjusted), 1)
    level = "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low"
    reasons = []
    if cvss >= 7: reasons.append(f"High technical severity (CVSS {cvss:.1f})")
    if kev: reasons.append("Listed in CISA KEV")
    if epss >= 0.5: reasons.append(f"Elevated EPSS ({epss:.2f})")
    if exposed: reasons.append("Asset marked externally exposed")
    reasons.append(f"Evidence confidence indicator: {confidence:.2f}")
    return {"score": score, "level": level, "reasons": reasons,
            "method": "VulnSage heuristic v1; not a probability"}
