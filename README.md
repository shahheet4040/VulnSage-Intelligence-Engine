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

## Proposed research questions

1. Does evidence-aware correlation reduce duplicate analyst review compared with a raw union of scanner findings?
2. Does temporal comparison identify meaningful exposure changes that a single scan misses?
3. Does a transparent score combining technical severity, exploitation context, exposure and evidence confidence improve triage ordering over CVSS-only ordering?
4. What is the precision/recall trade-off when conservative correlation rules are applied to heterogeneous scanner outputs?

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

## Roadmap

- [ ] Authenticated scan support with secrets supplied through environment variables only.
- [ ] Greenbone API integration and task lifecycle management.
- [ ] NVD/EPSS/KEV enrichment with cached, timestamped source data.
- [ ] HTML dashboard and analyst review workflow.
- [ ] Asset relationship graph visualisation.
- [ ] Benchmark dataset and reproducible evaluation paper.
- [ ] SARIF export and CI integration.

## Security

Only assess assets you own or have written permission to test. The scope gate is a guardrail, not legal authorisation. Review scanner commands and rate limits before use. Never commit credentials, scan exports containing personal data, or private target lists.
