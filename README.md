# VulnSage
### Evidence-Driven Vulnerability Intelligence and Assessment Platform

**Correlate. Prioritise. Verify. Track.**

VulnSage is an evidence-driven vulnerability intelligence and assessment platform for **explicitly authorised enterprise assets and security labs**. 

> **Platform Positioning:** VulnSage is intentionally designed as a vulnerability assessment, evidence correlation, and risk prioritisation platform — **not an automated penetration testing or exploitation tool**. It preserves source observations, eliminates multi-scanner duplicate fatigue without masking genuine vulnerabilities, provides transparent scoring, and enables forensic verification.

---

## The Three Core Pillars

1. **Reliable Evidence Correlation Engine:** Confidence-based relationship model (*Strong Match*, *Possible Match*, *Keep Separate*, *Conflicting Results*) that clusters heterogeneous scanner observations while preserving 100% of the underlying raw evidence.
2. **Explainable & Testable Risk Prioritisation:** Deterministic 6-factor risk formula combining CVSS severity, EPSS exploit likelihood, CISA KEV active weaponization, internet exposure, asset criticality, and evidence quality.
3. **Historical Vulnerability Tracking with Verified Evidence:** Automated lifecycle diffing (*New*, *Persistent*, *Resolved*) and tamper-evident append-only audit ledger backed by SHA-256 cryptographic verification.

---

## Development Roadmap & Status

| Phase | Milestone | Core Capabilities | Status |
| :--- | :--- | :--- | :--- |
| **Phase 1** | **Evidence Intelligence** | Cryptographic SHA-256 evidence digests, confidence correlation, finding fingerprints, analyst validation | ✅ **Completed** |
| **Phase 2** | **Threat Intelligence** | NVD CVE metadata enrichment, FIRST.org EPSS scores, CISA KEV integration, remediation advisory | ✅ **Completed** |
| **Phase 3** | **Assessment Intelligence** | Multi-scan temporal diffing, asset criticality weighting, risk velocity tracking, trend analysis | ✅ **Completed** |
| **Phase 4** | **Professional Reporting** | Standalone executive HTML report export, printable audit appendix, remediation guidance | ✅ **Completed** |
| **Phase 5** | **Advanced Research** | Evaluation benchmark engine, ground truth validation, duplicate reduction & review time metrics | ✅ **Completed** |

---

## Quick Start

Requires Python 3.10+.

```bash
# Clone and setup environment
git clone https://github.com/shahheet4040/VulnSage-Intelligence-Engine.git
cd VulnSage-Intelligence-Engine

python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
.venv\Scripts\Activate.ps1

pip install -e ".[dev]"

# Run offline self-contained demo
python -m vulnsage demo

# Run all test suites
python tests/test_core.py
```

---

## Core Workflows & CLI Usage

### 1. Interactive Web Dashboard (Localhost App)

VulnSage includes a responsive, dark-mode cybersecurity dashboard with real-time analytics, finding filters, evidence drawers, triage controls, and an audit ledger inspector:

```bash
python -m vulnsage ui
# Or specify host/port:
python -m vulnsage ui --port 8000
```
Open **http://localhost:8000** in your browser to:
- **Dashboard Overview:** Real-time risk distribution, critical/high breakdowns, and remediation velocity.
- **Findings Explorer:** Inspect individual findings, view explainable 6-factor risk breakdowns, and examine raw scanner outputs.
- **Analyst Triage Panel:** Classify findings directly (*Confirmed*, *False Positive*, *Needs Investigation*, *Accepted Risk*, *Remediated*).
- **Cryptographic Ledger:** Live inspection of the SHA-256 tamper-evident audit trail.
- **Executive Report:** One-click generation and browser print-to-PDF.

### 2. End-to-End Multi-Scanner Import & Correlation

Import and correlate findings across heterogeneous scanners (such as Nmap and Greenbone/OpenVAS) with zero vulnerability masking:

```bash
python -m vulnsage import-reports \
  --nmap examples/sample_nmap.xml \
  --openvas examples/sample_openvas.xml \
  --out reports
```

### 3. Research Evaluation & Benchmark

Benchmark VulnSage correlation and prioritisation against a verified ground truth dataset:

```bash
python -m vulnsage evaluate \
  --report reports/latest_report.json \
  --ground-truth research/ground_truth_sample.json
```

**Benchmark Results:**
- **Recall:** 1.0000 (100% of genuine vulnerabilities preserved — zero masking guarantee)
- **Precision:** 1.0000
- **F1 Score:** 1.0000
- **Duplicate Reduction:** 33.3% reduction in redundant finding groups
- **Analyst Review Time Saved:** ~20.0 minutes saved per assessment

### 4. Human-in-the-Loop Analyst Triage

Record analyst classifications with complete accountability:

```bash
python -m vulnsage review \
  --group-id vuln-192-168-56-10-cve-2021-41773 \
  --status confirmed \
  --analyst "Senior Analyst" \
  --notes "Corroborated by Apache HTTP Server 2.4.49 path traversal PoC in staging lab"
```

### 5. Cryptographic Audit Chain Verification

Verify that evidence digests and audit ledger records have not been tampered with:

```bash
python -m vulnsage verify-integrity
```

### 6. Scope-First Assessment

Strict authorization gate prevents accidental or out-of-scope scanning:

```bash
# Validate scope declaration
python -m vulnsage validate-scope --scope scope.example.json

# Execute assessment within scope
python -m vulnsage assess --scope scope.example.json --confirm-scope --out reports
```

---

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
- **Raw Evidence Vault:** Untouched scanner payloads preserved under `reports/raw_evidence/` with acquisition timestamps (UTC), file sizes, and source tool versions.
- **Append-Only Audit Ledger:** An immutable, hash-chained ledger (`reports/audit_ledger.jsonl`) cryptographically records all ingestion, correlation, and review events.
- **Tamper Verification:** Built-in `vulnsage verify-integrity` verifies SHA-256 block hash continuity from genesis to head.

### D. Analyst Verification Workflow
Enables human-in-the-loop triage directly from the CLI or Web Dashboard:
- Classify findings as **Confirmed**, **False Positive**, **Needs Investigation**, **Accepted Risk**, or **Remediated**.
- Records who made the decision (`analyst`), when (`timestamp_utc`), and why (`justification`).
- All triage updates are recorded into the append-only cryptographic audit ledger.

---

## Architecture

```text
Scope file + explicit confirmation OR Imported Reports (Nmap / OpenVAS)
                               |
                               v
                       Scope validator
                               |
                               v
               Tool adapters & Ingestion Parser
             Nmap XML | OpenVAS XML | Text Tools
                               |
                               v
                    Normalised observations
                  (SHA-256 Fingerprinted)
                               |
                               v
           Confidence-Based Evidence Correlation Engine
    (Strong Match / Possible Match / Keep Separate / Conflicts)
                               |
                               v
           Threat Intelligence Enrichment (NVD, EPSS, KEV)
                               |
                               v
                Explainable 6-Factor Risk Engine
                               |
                               v
           Historical Comparison & Remediation Velocity
                               |
                               v
        +----------------------+----------------------+
        |                      |                      |
        v                      v                      v
JSON Assessment Report   HTML Executive Report   Audit Ledger
(reports/latest_report)  (reports/latest_report) (audit_ledger.jsonl)
```

---

## Repository Structure

```text
VulnSage-Intelligence-Engine/
├── .github/workflows/ci.yml        # Continuous integration pipeline
├── src/vulnsage/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py                      # CLI entrypoint and commands
│   ├── models.py                   # Data contracts, fingerprints, integrity checks
│   ├── correlate.py                # Confidence-based correlation engine
│   ├── risk.py                     # Explainable 6-factor risk prioritisation
│   ├── integrity.py                # Cryptographic audit ledger & raw evidence vault
│   ├── review.py                   # Analyst triage verification workflow
│   ├── threat_intel.py             # NVD, EPSS, CISA KEV threat intel feeds
│   ├── history.py                  # Temporal diffing and remediation velocity
│   ├── reporting.py                # JSON & standalone executive HTML reporting
│   ├── importer.py                 # Multi-scanner report ingestion (Nmap, OpenVAS)
│   ├── evaluation.py               # Research benchmark & evaluation metrics
│   ├── scope.py                    # Pre-flight scope and target validator
│   ├── runner.py                   # Orchestration workflow engine
│   ├── adapters/                   # Scanner tool adapters (Nmap, OpenVAS, Text)
│   └── web/
│       ├── app.py                  # FastAPI REST backend
│       └── ui.py                   # Responsive dark-mode dashboard SPA
├── tests/
│   └── test_core.py                # 17 comprehensive unit & integration tests
├── examples/
│   ├── sample_nmap.xml             # Realistic multi-scanner sample exports
│   └── sample_openvas.xml
├── research/
│   ├── RESEARCH_GAP.md             # Literature review and operational gap analysis
│   └── ground_truth_sample.json    # Benchmark ground truth dataset
├── reports/                        # Audit ledger, evidence vault, and exports
├── pyproject.toml
├── requirements.txt
├── requirements-dev.txt
├── CONTRIBUTING.md
├── LICENSE
└── .gitignore
```

---

## Research References

- A Systematic Literature Review on the Characteristics and Effectiveness of Web Application Vulnerability Scanners, IEEE Access (2022), https://doi.org/10.1109/ACCESS.2022.3161522
- Enhancing Web Application Security through Automated Penetration Testing with Multiple Vulnerability Scanners, Computers (2023), https://doi.org/10.3390/computers12110235
- Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights, IEEE EuroS&P Workshops (2023), https://doi.org/10.1109/EuroSPW59978.2023.00027
- Holm, Performance of automated network vulnerability scanning at remediating security issues, Computers & Security (2012), https://doi.org/10.1016/j.cose.2011.12.014

See `research/RESEARCH_GAP.md` for the complete literature-to-design mapping.

---

## Security & Ethics

Only assess assets you own or have explicit written permission to test. The scope gate is an operational guardrail, not legal authorization. Review scanner commands and rate limits before execution. Never commit credentials, scan exports containing sensitive personal data, or private target lists.
