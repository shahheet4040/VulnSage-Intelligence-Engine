from typing import Any

ANALYST_STUDY_PROTOCOL = """
================================================================================
 VulnSage Human-Subject Evaluation Protocol: Analyst Triage Efficiency (E5)
================================================================================

1. OBJECTIVE:
   Quantify whether VulnSage's evidence correlation, SSVC ranking, and raw evidence
   drawer reduce human triage duration and increase decision consistency without
   increasing the false-negative omission rate.

2. EXPERIMENTAL DESIGN:
   - Study Type: Within-subjects crossover study (A/B testing).
   - Cohort: N >= 12 professional security analysts (junior, mid, senior tiers).
   - Task Environment: Isolated VM network with identical simulated multi-scanner outputs (Nmap + OpenVAS).

   Condition A (Control):
   - Analyst triages raw scanner outputs exported as standard XML / CSV reports.
   - Manual lookup of CVEs in NVD and manual correlation across ports.

   Condition B (VulnSage):
   - Analyst uses VulnSage UI / CLI with SSVC directives (Act/Attend/Track),
     pre-computed 6-factor scores, and consolidated multi-source evidence.

3. MEASURED METRICS:
   1. Time to First Actionable Decision (T_first, in seconds)
   2. Total Assessment Triage Duration (T_total, in minutes)
   3. Inter-Rater Reliability (Fleiss' Kappa among analysts)
   4. Decision Accuracy against Ground Truth (% correct confirmed vs false-positive)
   5. Qualitative Cognitive Load (NASA-TLX survey)

4. DISCLOSED EMPIRICAL ASSUMPTION (CURRENT PRODUCTION BASELINE):
   In the absence of an executed multi-organization clinical trial, VulnSage reports
   time savings as an explicitly modeled assumption:
   - Baseline assumption: 3.5 minutes per un-correlated scanner alert
   - Lower sensitivity bound: 1.5 minutes per alert
   - Upper sensitivity bound: 5.0 minutes per alert
   - Formally disclosed in reports as: 'Modeled assumption; pending prospective study'.
================================================================================
"""

def get_analyst_study_protocol() -> dict[str, Any]:
    return {
        "experiment_id": "E5",
        "title": "Analyst Triage Study Protocol & Assumptions Ledger",
        "protocol_text": ANALYST_STUDY_PROTOCOL,
        "modeled_baseline_minutes_per_alert": 3.5,
        "sensitivity_bounds_minutes": [1.5, 5.0],
        "disclosure": "Labeled as an empirical assumption pending formal multi-institutional human trial."
    }
