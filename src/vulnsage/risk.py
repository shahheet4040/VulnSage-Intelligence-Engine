from typing import Any

CRITICALITY_POINTS = {
    "critical": 10.0,
    "high": 7.0,
    "medium": 4.0,
    "low": 1.0
}

def prioritise(
    cvss: float,
    epss: float,
    kev: bool,
    exposed: bool,
    confidence: float,
    asset_criticality: str = "medium",
    source_count: int = 1
) -> dict[str, Any]:
    """
    Transparent 6-Factor Risk Prioritisation Model:
    
    Combines:
    1. Technical Severity (CVSS, 0-10 -> max 35 pts)
    2. Exploitation Probability (EPSS, 0.0-1.0 -> max 25 pts)
    3. Active Weaponization (CISA KEV -> 20 pts if listed)
    4. Attack Surface Exposure (Internet-facing -> 10 pts)
    5. Asset Criticality (Critical/High/Medium/Low -> 10/7/4/1 pts)
    6. Evidence Quality (Multi-source confidence multiplier: 0.70 - 1.00)
    
    Formula:
      Raw = CVSS_pts + EPSS_pts + KEV_pts + Exposure_pts + Criticality_pts (Max: 100)
      Score = min(100.0, Raw * (0.70 + 0.30 * confidence))
      
    Returns explicit factor assessment table and human-readable audit reasons.
    """
    cvss = min(10.0, max(0.0, float(cvss)))
    epss = min(1.0, max(0.0, float(epss)))
    confidence = min(1.0, max(0.0, float(confidence)))
    crit_key = asset_criticality.lower().strip() if asset_criticality else "medium"
    crit_pts = CRITICALITY_POINTS.get(crit_key, 4.0)

    # Calculate individual factor contributions
    cvss_pts = round((cvss / 10.0) * 35.0, 1)
    epss_pts = round(epss * 25.0, 1)
    kev_pts = 20.0 if kev else 0.0
    exposure_pts = 10.0 if exposed else 0.0

    raw_score = cvss_pts + epss_pts + kev_pts + exposure_pts + crit_pts
    evidence_multiplier = round(0.70 + 0.30 * confidence, 3)
    final_score = round(min(100.0, raw_score * evidence_multiplier), 1)

    if final_score >= 85:
        level = "critical"
    elif final_score >= 65:
        level = "high"
    elif final_score >= 40:
        level = "medium"
    else:
        level = "low"

    # Human-readable reasons
    reasons = []
    if cvss >= 9.0:
        reasons.append(f"Critical technical severity (CVSS {cvss:.1f})")
    elif cvss >= 7.0:
        reasons.append(f"High technical severity (CVSS {cvss:.1f})")
    elif cvss > 0:
        reasons.append(f"Technical severity (CVSS {cvss:.1f})")

    if kev:
        reasons.append("Actively exploited in the wild (CISA KEV Listed)")

    if epss >= 0.5:
        reasons.append(f"High exploitation likelihood (EPSS {epss:.2%})")
    elif epss > 0.1:
        reasons.append(f"Moderate exploitation likelihood (EPSS {epss:.2%})")

    if exposed:
        reasons.append("Internet-facing asset with direct attack surface exposure")

    if crit_key in ("critical", "high"):
        reasons.append(f"High-value target asset (Criticality: {crit_key.upper()})")

    if source_count > 1:
        reasons.append(f"Corroborated by {source_count} independent scanner sources (Quality multiplier: {evidence_multiplier:.2f})")
    else:
        reasons.append(f"Single scanner observation (Quality multiplier: {evidence_multiplier:.2f})")

    # Structured factor breakdown table matching user specification
    factors = [
        {
            "factor": "CVSS",
            "value": f"{cvss:.1f}",
            "assessment": "Critical" if cvss >= 9.0 else "High" if cvss >= 7.0 else "Medium" if cvss >= 4.0 else "Low/Info",
            "contribution_pts": cvss_pts,
            "max_pts": 35.0
        },
        {
            "factor": "EPSS",
            "value": f"{epss:.4f}",
            "assessment": f"High ({epss:.1%})" if epss >= 0.5 else f"Moderate ({epss:.1%})" if epss >= 0.1 else f"Low ({epss:.1%})",
            "contribution_pts": epss_pts,
            "max_pts": 25.0
        },
        {
            "factor": "KEV",
            "value": "Listed" if kev else "Not Listed",
            "assessment": "Active Exploitation" if kev else "No known active exploit",
            "contribution_pts": kev_pts,
            "max_pts": 20.0
        },
        {
            "factor": "Exposure",
            "value": "Internet-facing" if exposed else "Internal network",
            "assessment": "Direct attack surface" if exposed else "Protected/Internal",
            "contribution_pts": exposure_pts,
            "max_pts": 10.0
        },
        {
            "factor": "Asset Criticality",
            "value": crit_key.capitalize(),
            "assessment": f"{crit_key.capitalize()} tier asset",
            "contribution_pts": crit_pts,
            "max_pts": 10.0
        },
        {
            "factor": "Evidence Quality",
            "value": f"Confidence {confidence:.2f}",
            "assessment": f"Confirmed by {source_count} source(s)" if source_count > 1 else "Single source observation",
            "multiplier": evidence_multiplier,
            "contribution_pts": round(final_score - raw_score, 1)
        }
    ]

    return {
        "score": final_score,
        "level": level,
        "raw_score": round(raw_score, 1),
        "factors": factors,
        "reasons": reasons,
        "formula": "Score = min(100, (CVSS_35 + EPSS_25 + KEV_20 + Exp_10 + Crit_10) * (0.70 + 0.30 * Conf))",
        "method": "VulnSage 6-Factor Prioritisation Model v2.0"
    }
