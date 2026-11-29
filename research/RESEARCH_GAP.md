# Research gap analysis and proposed contribution

## Scope of this review

This is a focused preliminary review of selected papers and public repositories discovered during project planning. It is not a systematic literature review and cannot establish global novelty. Before publishing novelty claims, expand the search across IEEE Xplore, ACM Digital Library, Scopus, Web of Science, arXiv and GitHub; document search strings, dates, inclusion criteria and exclusions.

## Findings from selected literature

### 1. Scanner effectiveness is unevenly evaluated
The 2022 IEEE Access systematic review examined 90 papers and 30 web vulnerability scanners. It reported that only 12 scanners had quantitative effectiveness assessments and that evaluations concentrated heavily on SQL injection and XSS.
- DOI: https://doi.org/10.1109/ACCESS.2022.3161522
- Design implication: VulnSage should ship a reproducible benchmark plan with ground truth, repeated runs and metrics, rather than claiming effectiveness from successful tool execution.

### 2. Multi-scanner aggregation faces false-positive and overlap problems
Abdulghaffar et al. (2023) proposed automation and a combination algorithm to consolidate multiple web scanner results, explicitly addressing false positives.
- DOI: https://doi.org/10.3390/computers12110235
- Design implication: simple result concatenation is not enough. VulnSage preserves source evidence and applies conservative correlation, with human review states.

### 3. Severity alone is insufficient for exploitation prioritisation
The EPSS research describes a data-driven estimate of exploitation likelihood and its value beyond static severity scoring.
- DOI: https://doi.org/10.1109/EuroSPW59978.2023.00027
- Design implication: add EPSS and KEV context, but expose each factor and avoid presenting the heuristic as a calibrated probability.

### 4. Scanner output should be tied to remediation outcomes
Holm (2012) evaluated automated network vulnerability scanning in relation to remediation performance and authenticated/unauthenticated scanning.
- DOI: https://doi.org/10.1016/j.cose.2011.12.014
- Design implication: evaluate useful remediation and analyst time, not only number of findings.

## Proposed gap hypothesis

A useful research hypothesis for this project is that a lightweight, reproducible assessment workflow can improve analyst triage by preserving provenance at observation level, conservatively correlating heterogeneous scanner outputs, explaining risk factors, and tracking finding state over time.

This is a hypothesis to test, not a proven gap or a claim of first-ever implementation.

## Proposed differentiators

1. **Evidence provenance:** retain tool/source, timestamp, raw evidence excerpt and SHA-256 digest.
2. **Conservative correlation:** correlate only when asset identity and vulnerability/service identity support it; preserve all source observations.
3. **Temporal state:** new, persistent and resolved groups across assessment snapshots.
4. **Explainable prioritisation:** display CVSS, EPSS, KEV, exposure and evidence-confidence contributions.
5. **Scope governance:** explicit scope file and confirmation before active scans; discovered subdomains are not automatically scanned.
6. **Reproducible evaluation:** compare raw union, single scanner, CVSS-only and VulnSage on a labelled lab dataset.

## Research questions

- RQ1: How much does conservative correlation reduce duplicate review compared with raw scanner-output union?
- RQ2: Does preserving per-source evidence improve analyst agreement when classifying findings?
- RQ3: Does the proposed score improve top-k verified-finding yield over CVSS-only ranking?
- RQ4: How stable are finding states across repeated scans of an unchanged lab?

## Important limitations

- The current confidence indicator is a heuristic, not a statistically calibrated probability.
- The current score is a transparent prototype formula, not a validated replacement for CVSS or EPSS.
- Tool adapters are incomplete: Nmap and OpenVAS XML parsing are implemented; Amass is passive discovery only; Masscan, WhatWeb and Dirsearch need version-tested adapters and controlled execution profiles.
- OpenVAS XML schemas vary; validate parser behaviour against exports from the user's Greenbone version.
- No exploit verification is performed.
