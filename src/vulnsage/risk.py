from typing import Any

# Configurable reference weights (empirical starting points, not provably unique)
DEFAULT_WEIGHTS = {
    "cvss_max_pts": 35.0,
    "exploit_max_pts": 25.0,  # Composite: max(EPSS, KEV, LEV)
    "kev_boost_pts": 20.0,
    "exposure_max_pts": 10.0,
    "criticality_max_pts": 10.0
}

CRITICALITY_POINTS = {
    "critical": 10.0,
    "high": 7.0,
    "medium": 4.0,
    "low": 1.0
}

def determine_ssvc_decision(
    kev: bool,
    composite_exploit: float,
    exposed: bool,
    asset_criticality: str,
    cvss: float
) -> dict[str, str]:
    """
    CISA SSVC (Stakeholder-Specific Vulnerability Categorization) decision engine.
    Maps technical and contextual criteria into operational decisions:
    - Act: Remediation required urgently (e.g. within 24-48 hours)
    - Attend: Remediation in upcoming sprint / priority patching
    - Track*: High monitoring / out-of-band surveillance
    - Track: Standard cadence patching
    """
    crit = asset_criticality.lower().strip()
    is_high_impact = crit in ("critical", "high") or cvss >= 8.5
    is_active_exploit = kev or composite_exploit >= 0.70

    if is_active_exploit and exposed:
        action = "Act"
        rationale = "Actively exploited vulnerability exposed to public attack surface; immediate action mandatory."
    elif is_active_exploit or (exposed and is_high_impact):
        action = "Attend"
        rationale = "Elevated exploitation potential or exposed high-value asset; accelerated remediation cycle."
    elif composite_exploit >= 0.20 or is_high_impact:
        action = "Track*"
        rationale = "Moderate exploitation likelihood or high consequence; monitor closely for active weaponization."
    else:
        action = "Track"
        rationale = "Standard maintenance schedule; no current evidence of active weaponization."

    return {
        "action": action,
        "rationale": rationale
    }

def prioritise(
    cvss: float,
    epss: float = 0.0,
    lev: float = 0.0,
    kev: bool = False,
    exposed: bool = False,
    confidence: float = 0.50,
    asset_criticality: str = "medium",
    source_count: int = 1,
    cvss_version: str = "3.1",
    weights: dict[str, float] | None = None
) -> dict[str, Any]:
    """
    Transparent & Explainable Risk Prioritisation Model (v2.2):
    
    Combines:
    1. Technical Severity: CVSS base (v3.1 or v4.0).
    2. Composite Exploitation Probability: max(EPSS, KEV indicator, LEV).
    3. Active Threat Weaponization: CISA KEV listing.
    4. Attack Surface Accessibility: Internet-facing vs internal boundary.
    5. Organizational Asset Criticality.
    6. Multi-Source Evidence Confidence & Corroboration.
    
    Protections:
    - KEV Priority Floor: A verified KEV-listed finding cannot be discounted below
      score 70.0 (Attend/Act) even if reported by only a single scanner.
    - SSVC Action Output: Decision-tree based operational directive (Act/Attend/Track*/Track).
    - CVSS v4 Note: Explicit notification that CVSS v4 incorporates Threat/Environmental
      metrics (e.g. CVSS-BTE) and is not mathematically continuous with CVSS v3.x.
    """
    cfg_weights = dict(DEFAULT_WEIGHTS)
    if weights:
        cfg_weights.update(weights)

    cvss = min(10.0, max(0.0, float(cvss)))
    epss = min(1.0, max(0.0, float(epss)))
    lev = min(1.0, max(0.0, float(lev)))
    confidence = min(1.0, max(0.0, float(confidence)))
    crit_key = asset_criticality.lower().strip() if asset_criticality else "medium"
    crit_pts = CRITICALITY_POINTS.get(crit_key, 4.0)

    # NIST recommendation: composite exploitation probability = max(EPSS, KEV, LEV)
    kev_float = 1.0 if kev else 0.0
    composite_exploit = max(epss, kev_float, lev)

    # Point contributions based on configurable weights
    cvss_pts = round((cvss / 10.0) * cfg_weights["cvss_max_pts"], 1)
    exploit_pts = round(composite_exploit * cfg_weights["exploit_max_pts"], 1)
    kev_pts = cfg_weights["kev_boost_pts"] if kev else 0.0
    exposure_pts = cfg_weights["exposure_max_pts"] if exposed else 0.0

    raw_base_score = cvss_pts + exploit_pts + kev_pts + exposure_pts + crit_pts
    evidence_multiplier = round(0.70 + 0.30 * confidence, 3)
    
    # Calculate score with evidence multiplier
    computed_score = round(raw_base_score * evidence_multiplier, 1)

    # KEV Priority Floor Enforcement:
    # A single scanner reporting a KEV flaw must not be down-voted below high priority
    if kev:
        final_score = max(70.0, min(100.0, computed_score))
        floor_applied = final_score > computed_score
    else:
        final_score = min(100.0, computed_score)
        floor_applied = False

    # Severity bands
    if final_score >= 85:
        level = "critical"
    elif final_score >= 65:
        level = "high"
    elif final_score >= 40:
        level = "medium"
    else:
        level = "low"

    # SSVC Operational Decision
    ssvc = determine_ssvc_decision(
        kev=kev,
        composite_exploit=composite_exploit,
        exposed=exposed,
        asset_criticality=crit_key,
        cvss=cvss
    )

    # Explainable reasons
    reasons = []
    if cvss_version.startswith("4"):
        reasons.append(f"CVSS v4.0 evaluation ({cvss:.1f}) - encompasses macro-threat & environmental metrics")
    elif cvss >= 9.0:
        reasons.append(f"Critical technical severity (CVSS v{cvss_version} {cvss:.1f})")
    elif cvss >= 7.0:
        reasons.append(f"High technical severity (CVSS v{cvss_version} {cvss:.1f})")

    if kev:
        reasons.append("Active in-the-wild exploitation confirmed (CISA KEV)")
        if floor_applied:
            reasons.append("KEV Priority Floor applied (minimum score 70.0 enforced)")

    if composite_exploit >= 0.5:
        reasons.append(f"High exploitation likelihood (Composite {composite_exploit:.1%}: EPSS {epss:.1%}, LEV {lev:.1%})")

    if exposed:
        reasons.append("Internet-facing asset with direct attack surface exposure")

    if crit_key in ("critical", "high"):
        reasons.append(f"High-consequence target asset ({crit_key.upper()} tier)")

    factors = [
        {
            "factor": f"CVSS (v{cvss_version})",
            "value": f"{cvss:.1f}",
            "assessment": "Critical" if cvss >= 9.0 else "High" if cvss >= 7.0 else "Medium" if cvss >= 4.0 else "Low/Info",
            "contribution_pts": cvss_pts,
            "max_pts": cfg_weights["cvss_max_pts"]
        },
        {
            "factor": "Composite Exploitation",
            "value": f"{composite_exploit:.2%}",
            "assessment": f"EPSS: {epss:.2%}, LEV: {lev:.2%}, KEV: {'Yes' if kev else 'No'}",
            "contribution_pts": exploit_pts,
            "max_pts": cfg_weights["exploit_max_pts"]
        },
        {
            "factor": "CISA KEV Boost",
            "value": "Listed" if kev else "Not Listed",
            "assessment": "Active Weaponization" if kev else "Unlisted",
            "contribution_pts": kev_pts,
            "max_pts": cfg_weights["kev_boost_pts"]
        },
        {
            "factor": "Exposure",
            "value": "Internet-facing" if exposed else "Internal",
            "assessment": "Direct attack surface" if exposed else "Perimeter protected",
            "contribution_pts": exposure_pts,
            "max_pts": cfg_weights["exposure_max_pts"]
        },
        {
            "factor": "Asset Criticality",
            "value": crit_key.capitalize(),
            "assessment": f"{crit_key.capitalize()} tier",
            "contribution_pts": crit_pts,
            "max_pts": cfg_weights["criticality_max_pts"]
        },
        {
            "factor": "Evidence Confidence",
            "value": f"{confidence:.2f}",
            "assessment": f"{source_count} source(s) (Multiplier: {evidence_multiplier:.2f})",
            "multiplier": evidence_multiplier,
            "contribution_pts": round(final_score - raw_base_score, 1)
        }
    ]

    return {
        "score": final_score,
        "level": level,
        "raw_base_score": round(raw_base_score, 1),
        "ssvc_action": ssvc["action"],
        "ssvc_rationale": ssvc["rationale"],
        "kev_floor_applied": floor_applied,
        "composite_exploit": composite_exploit,
        "cvss_version": cvss_version,
        "cvss_v4_note": "CVSS v4 scores incorporate threat/environmental metrics and are not directly comparable to v3.x" if cvss_version.startswith("4") else None,
        "factors": factors,
        "reasons": reasons,
        "formula": "Score = max(KEV_Floor, Raw * Multiplier) where Raw = CVSS_35 + Exploit_25 + KEV_20 + Exp_10 + Crit_10",
        "method": "VulnSage SSVC-Augmented 6-Factor Model v2.2"
    }
