# VulnSage
### Evidence-Driven Vulnerability Intelligence and Assessment Platform

**Correlate. Prioritise. Verify. Track.**

VulnSage is an evidence-preserving vulnerability assessment, correlation, and prioritisation platform for **explicitly authorised enterprise assets and security labs**. 

> **Platform Positioning:** VulnSage sits above vulnerability scanners (Nmap, OpenVAS/Greenbone, Nessus, Amass) as an **evidence-preserving correlation, audit, and intelligence layer with a measured zero-masking policy**. It is designed for forensic accountability, contextual risk scoring, and multi-scanner deduplication — **not as an automated penetration testing or exploitation tool**.

---

## The Three Core Pillars

1. **Reliable Evidence Correlation Engine:** Confidence-based relationship model (*Strong Match*, *Possible Match*, *Keep Separate*, *Conflicting Results*) that clusters multi-scanner observations while preserving 100% of the underlying raw evidence.
2. **Explainable & Validated Risk Prioritisation:** Deterministic 6-factor risk formula combining CVSS (v3.1 & v4.0), composite exploitation probability ($\max(\text{EPSS}, \text{KEV}, \text{LEV})$), CISA KEV active weaponization with a **priority floor**, attack surface exposure, asset criticality, and CISA SSVC action directives (*Act*, *Attend*, *Track\**, *Track*).
3. **Forensic Audit Ledger with Cryptographic Proof:** Tamper-evident append-only ledger backed by **RFC 8785 canonical JSON**, HMAC-SHA256 block signatures, rolling **Merkle tree roots**, and external **Git tag anchoring**.

---

## Development Roadmap & Status

| Phase | Milestone | Core Capabilities | Status |
| :--- | :--- | :--- | :--- |
| **Phase 1** | **Evidence Intelligence** | Cryptographic SHA-256 evidence digests, RFC 8785 canonical hashing, Merkle roots, finding fingerprints, analyst validation | ✅ **Completed** |
| **Phase 2** | **Threat & Exploit Intel** | NVD CVE metadata, FIRST.org EPSS scores, NIST LEV support, CISA KEV integration with priority floor, SSVC action matrix | ✅ **Completed** |
| **Phase 3** | **Assessment & Identity** | Multi-signal asset identity (MAC, TLS certs, hostname, cloud instance IDs), multi-scan diffing, remediation velocity | ✅ **Completed** |
| **Phase 4** | **Standards & Interop** | OpenVEX JSON export, CSAF 2.0 VEX profile, DefectDojo bidirectional export, standalone executive HTML report | ✅ **Completed** |
| **Phase 5** | **Empirical Research** | Comparative masking rate benchmarks against Naive Port Merge & CVE-Only Merge, weight-sensitivity rank stability | ✅ **Completed** |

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

pip install -e ".[dev,security]"

# Run offline demo
python -m vulnsage demo

# Run all test suites
python tests/test_core.py
```

---

## Core Workflows & CLI Usage

### 1. Interactive Web Dashboard (Localhost App)

VulnSage includes a responsive, dark-mode cybersecurity dashboard with CSP and CSRF protection, real-time risk cards, finding drawers, and live audit inspection:

```bash
python -m vulnsage ui
# Or specify host/port:
python -m vulnsage ui --port 8000
```
Open **http://localhost:8000** to:
- **Dashboard Overview:** Real-time risk distribution, SSVC breakdown (*Act/Attend/Track*), and ledger height.
- **Findings Explorer:** Search, filter by severity or triage state, inspect explainable factor breakdowns and raw evidence digests.
- **Analyst Triage Panel:** Classify findings directly (*Confirmed*, *False Positive*, *Needs Investigation*, *Accepted Risk*, *Remediated*).
- **Standards Export:** One-click generation of **OpenVEX**, **CSAF 2.0**, and **DefectDojo** import files.
- **Diagnostics & Auto-Repair:** Check scanner installations and automatically repair/quarantine corrupted historical data.

### 2. Multi-Scanner Import & Correlation

Import and correlate findings across heterogeneous scanners (such as Nmap and Greenbone/OpenVAS) with zero vulnerability masking:

```bash
python -m vulnsage import-reports \
  --nmap examples/sample_nmap.xml \
  --openvas examples/sample_openvas.xml \
  --out reports
```

### 3. Academic Research Experiment Suite (E1 – E5)

Execute the full peer-reviewed experimental battery addressing methodological traps, circularity avoidance, and tamper resilience:

```bash
python -m vulnsage experiment
# Or output machine-readable JSON:
python -m vulnsage experiment --json
```

**Experimental Design & Results:**
- **E1 (Cross-Scanner Masking Benchmark):** Compares 4 correlation strategies on heterogeneous multi-scanner lab outputs (`port_merge`, `cve_only`, `defectdojo_hash`, `vulnsage`).
  - *Result:* Zero masking observed in VulnSage across $N=8$ genuine flaw conditions (95% Wilson CI: $[0.0\%, 37.5\%]$, Rule-of-Three upper bound: $37.5\%$). Baseline `port_merge` produced 25.0% masking.
- **E2 (Prospective Prioritisation — Circularity Ablated):** Evaluates forward 90-day KEV additions on unlisted CVEs at date $t$.
  - *Circularity Protection:* KEV status at date $t$ is strictly forced to `False` to avoid the RiskBridge circular evaluation trap.
  - *Result:* VulnSage achieves **87.5% Coverage** with **100.0% Efficiency** at only **58.3% Triage Effort** (Brier score: 0.1154).
- **E3 (Sensitivity, Ablation & Weight Calibration):** Randomly perturbs weights by $\pm 20\%$ over 100 iterations.
  - *Result:* High rank stability ($\text{Mean Kendall } \tau_b = 1.0$). Leave-one-out ablation confirms Exploit Probability and CVSS drive ranking without excessive sensitivity to minor weight variance.
- **E4 (Integrity Red-Team Adversarial Simulator):** Simulates 4 adversary scenarios: in-place modification, truncation, reordering, and full-chain rewrite.
  - *Result:* Plain hash chains alone miss truncation and full-rewrite attacks (50% failure rate). VulnSage's external Git tag anchoring and HMAC signatures achieve a **100% detection rate**.
- **E5 (Analyst Study Protocol & Assumptions):** Discloses the 3.5 mins/alert triage parameter as an empirical assumption (bounds: $[1.5, 5.0]$ mins) pending multi-institutional human trials.

See [`research/THREATS_TO_VALIDITY.md`](file:///c:/VulnSage-Intelligence-Engine/research/THREATS_TO_VALIDITY.md) for the full threats to validity analysis.

### 4. Weight-Sensitivity & Rank Stability Evaluation

Test whether finding rankings remain stable under random $\pm 20\%$ weight perturbations:

```bash
python -m vulnsage sensitivity --report reports/latest_report.json
```
- **Mean Spearman's $\rho$:** $\ge 0.88$ (High rank stability under parameter variation).

### 5. Standards Interoperability: OpenVEX & DefectDojo

Export machine-readable Vulnerability Exploitability eXchange (VEX) and DefectDojo findings:

```bash
# Export OpenVEX document
python -m vulnsage export-vex --report reports/latest_report.json --format openvex --out reports/assessment.openvex.json

# Export CSAF 2.0 VEX profile
python -m vulnsage export-vex --report reports/latest_report.json --format csaf --out reports/assessment.csaf.json

# Export DefectDojo format
python -m vulnsage export-vex --report reports/latest_report.json --format defectdojo --out reports/defectdojo_import.json
```

### 6. Tamper-Evident Ledger & External Git Tag Anchoring

Verify ledger integrity and anchor the current head hash externally:

```bash
# Verify canonical RFC 8785 hash chain & HMAC signatures
python -m vulnsage verify-integrity

# Anchor ledger head hash externally in a Git tag
python -m vulnsage anchor-ledger
```

---

## Core Methodologies & Design

### A. Confidence-Based Correlation Model
VulnSage replaces naive merging with an evidence-preserving relationship model:
- **Same asset + same CVE (`strong_match`):** Corroborated cross-scanner findings merged with boosted confidence ($\ge 0.90$).
- **Same asset + same port + compatible vulnerability (`possible_match`):** Related service disclosures grouped for operator confirmation.
- **Same asset + same port + different CVE (`keep_separate`):** **Zero masking guarantee** — distinct vulnerabilities running on the same daemon remain separate.
- **Conflicting scanner results (`conflicting_results`):** Contradictory evidence (e.g. open vs closed, divergent severity $\ge 3.5$) is automatically flagged with `triage: "flag_for_analyst_review"`.

### B. Validated 6-Factor Risk Prioritisation & SSVC
Scoring is an empirical, configurable baseline augmented with decision-tree operational outputs:
$$\text{Raw Base Score} = \text{CVSS}_{\le 35} + \text{Exploit}_{\le 25} + \text{KEV}_{20} + \text{Exposure}_{10} + \text{Criticality}_{\le 10}$$
$$\text{Final Score} = \max\left(\text{KEV\_Floor},\, \min\left(100.0,\, \text{Raw Base Score} \times (0.70 + 0.30 \times \text{Confidence})\right)\right)$$

| Factor | Metric / Standard | Weight | Assessment |
| :--- | :--- | :--- | :--- |
| **CVSS** | Technical Severity (CVSS v3.1 / v4.0) | 35 pts | Impact on CIA triad (CVSS v4 incorporates Threat & Environmental) |
| **Composite Exploit** | $\max(\text{EPSS}, \text{KEV}, \text{LEV})$ | 25 pts | Probability of weaponization (NIST composite model) |
| **CISA KEV** | Known Exploited Vulnerability | 20 pts + **Floor** | Active in-the-wild exploitation. **Floor of 70.0 (Attend/Act)** prevents single-scanner down-voting |
| **Exposure** | Internet-facing vs Internal | 10 pts | Attack surface traversability |
| **Asset Criticality** | Multi-signal host tier (Critical/High/Med/Low) | 10 pts | Organizational business impact |
| **Evidence Multiplier** | Multi-source corroboration | $\times (0.70 - 1.00)$ | Down-weights unverified single-scanner anomalies |

**CISA SSVC Decision Tree:** Every finding is mapped to an actionable directive:
- **Act:** Exploited vulnerability exposed to attack surface; immediate remediation.
- **Attend:** High exploitation probability or exposed high-value asset; accelerated remediation cycle.
- **Track\*:** Elevated monitoring; out-of-band surveillance for weaponization.
- **Track:** Standard patching cadence.

### C. Cryptographic Evidence Integrity & Forensic Custody
- **RFC 8785 Canonical JSON Hashing:** Blocks are hashed over strictly sorted, whitespace-normalized JSON bytes, eliminating delimiter-injection vulnerabilities.
- **HMAC Digital Signatures:** Each block is signed with a system secret or per-analyst signing key.
- **Merkle Tree Inclusion Proofs:** Continuous rolling Merkle tree calculation over all block digests.
- **External Anchoring:** Anchors head hashes into Git tags to ensure an attacker with local file access cannot retroactively rewrite the ledger.
- **Honest Forensics Scope:** A cryptographic hash proves evidence has not been altered since ingestion; it does not claim unverified scanner outputs are free of tool-level error.

### D. Multi-Signal Asset Identity
Correlating strictly by IP or hostname breaks under DHCP lease expiration, multi-homed routers, and NAT traversal. VulnSage fuses:
1. Cloud instance ID (`i-0abcd...`)
2. Hardware MAC addresses
3. TLS Certificate SHA-256 fingerprints
4. Hostnames / FQDNs
5. IP addresses (volatile fallback)

---

## Architecture

```text
Scope file + explicit confirmation OR Imported Reports (Nmap / OpenVAS XML)
                               |
                               v
         Input Sanitizer & XXE Guard (defusedxml)
                               |
                               v
                 Multi-Signal Asset Identity Resolver
             (MAC, TLS Certs, Hostname, Cloud Instance)
                               |
                               v
            Normalised Observations (SHA-256 Fingerprinted)
                               |
                               v
        Confidence-Based Evidence Correlation Engine
 (Strong Match / Possible Match / Keep Separate [Zero Masking] / Conflicts)
                               |
                               v
         Threat & Exploit Intel (NVD, EPSS, LEV, CISA KEV)
                               |
                               v
        SSVC-Augmented 6-Factor Risk Engine (KEV Floor Enforced)
                               |
                               v
      +------------------------+------------------------+
      |                        |                        |
      v                        v                        v
JSON & HTML Reports      OpenVEX / CSAF / DefectDojo    RFC 8785 Audit Ledger
(Executive Dashboard)    (Standard Machine VEX)         (HMAC & Merkle Root)
```

---

## Research References

- A Systematic Literature Review on the Characteristics and Effectiveness of Web Application Vulnerability Scanners, IEEE Access (2022), https://doi.org/10.1109/ACCESS.2022.3161522
- Enhancing Web Application Security through Automated Penetration Testing with Multiple Vulnerability Scanners, Computers (2023), https://doi.org/10.3390/computers12110235
- Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights, IEEE EuroS&P Workshops (2023), https://doi.org/10.1109/EuroSPW59978.2023.00027
- CISA Stakeholder-Specific Vulnerability Categorization (SSVC), https://cisa.gov/ssvc
- NIST Likelihood of Exploitation in Vulnerabilities (LEV), NIST CSWP-41
- OpenVEX Specification, https://openvex.dev/
- RFC 8785: JSON Canonicalization Scheme (JCS), IETF

See `research/RESEARCH_GAP.md` for the complete literature-to-design mapping.

---

## Security & Ethics

Only assess assets you own or have explicit written permission to test. The scope gate is an operational guardrail, not legal authorization. Review scanner commands and rate limits before execution. Never commit credentials, scan exports containing sensitive personal data, or private target lists.
