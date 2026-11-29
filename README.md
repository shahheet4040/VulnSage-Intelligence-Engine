# VulnSage
### Evidence-Driven Vulnerability Intelligence Engine

**Scan. Correlate. Verify. Prioritise.**

VulnSage is a modular, Python-based vulnerability assessment workflow for **explicitly authorised labs and assets**. Its differentiator is the evidence layer: it preserves source observations, correlates related observations, explains confidence and risk, and compares findings across assessment runs.

> Research honesty: VulnSage is an engineering prototype with a proposed combination of capabilities. It does not claim globally unprecedented novelty or validated detection accuracy. The research contribution must be established through controlled experiments and comparison with baselines.

## Current MVP

- Explicit target-scope file and confirmation gate before active scanning.
- Implemented adapters: Nmap XML parsing, passive Amass discovery, and OpenVAS report XML import. WhatWeb and Dirsearch output can be ingested through the generic line parser; dedicated execution/parsing profiles for WhatWeb, Dirsearch and Masscan remain on the roadmap.
- Normalised observations with source, timestamp, asset, evidence and SHA-256 evidence digest.
- Conservative correlation (same asset + same vulnerability identifier, or same asset + same affected service).
- Explainable prioritisation using CVSS, EPSS, KEV flag, exposure and evidence confidence.
- Historical snapshots: new, persistent and resolved observations.
- JSON assessment report and offline demo mode.
- Unit tests that run without external scanners.

The MVP intentionally does **not** exploit vulnerabilities, brute-force credentials, or scan arbitrary internet targets.

## Quick start

Requires Python 3.10+.

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
python -m vulnsage demo
pytest
```

## Interactive Web Dashboard (Localhost App)

VulnSage includes a responsive, dark-mode cybersecurity dashboard with real-time stats, evidence inspection, scan launcher, and diagnostic self-repair:

```bash
python -m vulnsage ui
# Or specify host/port:
python -m vulnsage ui --port 8000
```
Open your browser at **http://localhost:8000** to:
- **Dashboard:** Inspect correlated finding counts, critical/high breakdowns, and temporal lifecycle stats.
- **Findings Explorer:** Search, filter by severity, and expand findings to see explainable risk math and **SHA-256 evidence digests**.
- **Assessment Studio:** Configure scopes visually and launch scans with safety gates.
- **Diagnostics & Auto-Repair:** Check scanner installations and automatically repair/quarantine corrupted historical data.

## Scope-first operation

Create `scope.example.json`:

```json
{
  "authorised_by": "Lab owner",
  "purpose": "Local vulnerability assessment lab",
  "targets": ["192.168.56.10", "lab.example.test"],
  "excluded_targets": ["192.168.56.1"]
}
```

Then run:

```bash
python -m vulnsage validate-scope --scope scope.example.json
python -m vulnsage assess --scope scope.example.json --confirm-scope --out reports
```

The assessment command validates the scope file before invoking any scanner. Only the exact listed IPs/hostnames are accepted as scan targets. Do not use wildcard domains or CIDR ranges in this MVP.

### Scanner availability

VulnSage checks for installed tools and skips unavailable adapters. Install only the tools you need:

- Nmap: https://nmap.org/
- OWASP Amass: https://github.com/owasp-amass/amass
- Masscan: https://github.com/robertdavidgraham/masscan
- WhatWeb: https://github.com/urbanadventurer/WhatWeb
- Dirsearch: https://github.com/maurosoria/dirsearch
- Greenbone/OpenVAS: https://greenbone.github.io/docs/

OpenVAS integration currently supports importing a Greenbone report XML export. It does not configure or launch a Greenbone server automatically. Masscan, WhatWeb and Dirsearch are not automatically launched in this MVP; this avoids assuming tool-version-specific flags or running high-volume scans without an operator-selected profile.

## Core Capabilities & Methodologies

### A. Confidence-Based Correlation Model
VulnSage replaces naive merging with a confidence-graded relationship model that preserves all original raw observations:
- **Same asset + same CVE (`strong_match`):** Corroborated cross-scanner findings merged with boosted confidence ($\ge 0.90$).
- **Same asset + same port + same service + compatible vulnerability (`possible_match`):** Related service disclosures grouped for operator confirmation.
- **Same asset + same service only (`keep_separate`):** Distinct vulnerabilities on the same service remain independent (prevents false merges).
- **Conflicting scanner results (`conflicting_results`):** Contradictory evidence (e.g. open vs closed, divergent severity $\ge 3.5$) is automatically flagged with `triage: "flag_for_analyst_review"`.

### B. 6-Factor Risk Prioritisation
An explainable, auditable scoring formula combining technical severity, exploitation likelihood, and asset criticality:
$$\text{Raw Base Score} = \text{CVSS}_{\le 35} + \text{EPSS}_{\le 25} + \text{KEV}_{20} + \text{Exposure}_{10} + \text{Criticality}_{\le 10}$$
$$\text{Final Score} = \min\left(100.0,\, \text{Raw Base Score} \times (0.70 + 0.30 \times \text{Confidence})\right)$$

| Factor | Metric | Weight / Max Points | Assessment |
| :--- | :--- | :--- | :--- |
| **CVSS** | Technical Severity (0.0–10.0) | 35 pts | Impact on CIA triad |
| **EPSS** | Exploitation Likelihood (0.0–1.0) | 25 pts | Probability of active weaponization |
| **CISA KEV** | Known Exploited Vulnerability | 20 pts | Active weaponization in the wild |
| **Exposure** | Internet-facing vs Internal | 10 pts | Attack surface accessibility |
| **Asset Criticality** | Critical / High / Medium / Low | 10 / 7 / 4 / 1 pts | Organizational value of the host |
| **Evidence Quality** | Multi-source corroboration | $\times (0.70 - 1.00)$ | Confidence multiplier |

### C. Cryptographic Evidence Integrity & Chain of Custody
- **Raw Evidence Vault:** Untouched scanner payloads preserved under `reports/raw_evidence/` with acquisition timestamps (UTC) and source tool versions.
- **Append-Only Audit Ledger:** An immutable, hash-chained ledger (`reports/audit_ledger.jsonl`) cryptographically records all ingestion, correlation, and review events.
- **Tamper Verification:** Built-in `vulnsage verify-integrity` verifies SHA-256 block hash continuity from genesis to head.

### D. Analyst Verification Workflow
Enables human-in-the-loop triage directly from the CLI or Web Dashboard:
- Classify findings as **Confirmed**, **False Positive**, **Needs Investigation**, **Accepted Risk**, or **Remediated**.
- Records who made the decision (`analyst`), when (`timestamp_utc`), and why (`justification`).
- All triage updates are recorded into the append-only cryptographic audit ledger.

## Architecture

```text
Scope file + explicit confirmation
              |
              v
       Scope validator
              |
              v
  Tool adapters (optional tools)
 Nmap | Amass | Masscan | WhatWeb
       Dirsearch | OpenVAS XML
              |
              v
       Normalised observations
              |
              v
   EvidenceGraph + conservative merge
              |
       +------+------+
       |             |
       v             v
 Explainable risk   Evidence hashes
       |             |
       +------+------+
              |
              v
       Historical comparison
              |
              v
       JSON assessment report
```

## Evaluation plan

Use a controlled, isolated benchmark such as OWASP Juice Shop, Metasploitable (isolated), and deliberately configured services in a local VM network. Create ground-truth labels before scanning.

Measure:
- Duplicate reduction = 1 - (correlated finding groups / raw observations) only when group semantics are clearly defined.
- Precision, recall and F1 against manually verified ground truth.
- Analyst review time per confirmed finding.
- Scan duration and tool failure rate.
- Repeat-run stability and finding-state correctness.
- Calibration of confidence scores; do not call a heuristic confidence value a probability.

Compare against:
- Raw concatenation of tool outputs.
- CVSS-only sorting.
- Single-scanner baselines.
- VulnSage correlation and prioritisation.

## Repository structure

```text
VulnSage-Intelligence-Engine/
├── .github/workflows/ci.yml
├── src/vulnsage/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── scope.py
│   ├── models.py
│   ├── correlate.py
│   ├── risk.py
│   ├── history.py
│   ├── reporting.py
│   ├── runner.py
│   └── adapters/
│       ├── __init__.py
│       ├── nmap.py
│       ├── text_tools.py
│       └── openvas.py
├── tests/
├── examples/
├── research/
├── reports/
├── pyproject.toml
├── requirements.txt
├── requirements-dev.txt
├── CONTRIBUTING.md
├── LICENSE
└── .gitignore
```

## Research references

- A Systematic Literature Review on the Characteristics and Effectiveness of Web Application Vulnerability Scanners, IEEE Access (2022), https://doi.org/10.1109/ACCESS.2022.3161522
- Enhancing Web Application Security through Automated Penetration Testing with Multiple Vulnerability Scanners, Computers (2023), https://doi.org/10.3390/computers12110235
- Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights, IEEE EuroS&P Workshops (2023), https://doi.org/10.1109/EuroSPW59978.2023.00027
- Holm, Performance of automated network vulnerability scanning at remediating security issues, Computers & Security (2012), https://doi.org/10.1016/j.cose.2011.12.014

See `research/RESEARCH_GAP.md` for the literature-to-design mapping.



## Security

Only assess assets you own or have written permission to test. The scope gate is a guardrail, not legal authorisation. Review scanner commands and rate limits before use. Never commit credentials, scan exports containing personal data, or private target lists.
