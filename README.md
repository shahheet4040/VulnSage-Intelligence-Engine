# VulnSage Intelligence Engine

### Adaptive Vulnerability Intelligence, Multi-Scanner Correlation & Continuous VAPT Platform

**Discover. Correlate. Chain. Prioritise. Prove.**

VulnSage is an evidence-preserving vulnerability intelligence, correlation, and continuous security posture platform for **explicitly authorised enterprise applications, APIs, cloud manifests, and security labs**.

> **Platform Positioning:** VulnSage sits above network, web, code, container, and cloud scanners as a **zero-masking correlation, threat-intelligence, attack-path chaining, and cryptographic audit layer**. Active checks are strictly **scope-gated and non-destructive** (port/banner discovery, passive HTTP/TLS posture, and read-only metadata audits) — designed for forensic accountability, SIEM/SOAR orchestration, and CI/CD release gating rather than destructive exploitation.

---

## Core Capabilities

### 1. Zero-Install Discovery & Adaptive Behavioral VAPT
* **Built-in Pure-Python Scanners (`vulnsage-tcp-scanner`, `vulnsage-web-probe`, `vulnsage-dns-discovery`):** TCP port & service banner discovery, DNS endpoint resolution, HTTP/HTTPS security header checks (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`), cookie attribute checks, and TLS certificate validation — **zero external binaries required** (automatically uses `nmap` / `amass` if installed).
* **Adaptive Behavioral Sequencer (`adaptive_vapt.py`):** Dynamically adapts follow-up read-only probes when HTTP/HTTPS services are detected (auditing exposed `/.env`, `/.git/HEAD`, `/openapi.json`, `/swagger.json`, `/actuator/health`) and maps findings to **MITRE ATT&CK Tactics & Techniques** (`T1190`, `T1595`, `T1552`, `T1611`, `T1078`).
* **AI Behavioral VAPT Brief:** Generates grounded executive summaries linking kill chains, ATT&CK coverage, and immediate fixes (supports `GEMINI_API_KEY` for live LLM synthesis with a deterministic offline fallback).

### 2. Multi-Format Ingestion Bus (Browser Upload, CLI & API)
Drag and drop or ingest reports directly from:
* **Network & Infra:** Nmap XML, OpenVAS XML, Tenable Nessus (`.nessus`)
* **Web DAST:** Burp Suite XML, OWASP ZAP JSON, Nuclei JSON/JSONL
* **Code, Containers & SBOMs:** OASIS SARIF v2.1.0 (CodeQL, Semgrep, Bandit), Aqua Trivy JSON, CycloneDX & SPDX JSON SBOMs
* **Cloud-Native & IaC:** `Dockerfile`, Kubernetes YAML, Docker Compose, Terraform (`.tf`), Cloud IAM Policy JSON
* **Documents:** Security/Pentest **PDF** (`PyMuPDF` / `pdfplumber` / pure-Python `pypdf`, plus optional `pytesseract` OCR fallback) & TXT

### 3. Zero-Masking Correlation, Context Graphs & Conflict Copilot
* **Confidence-Based Correlation (`correlate.py`):**
  * `strong_match`: Corroborated findings sharing the same asset + CVE merged with boosted confidence.
  * `possible_match`: Compatible port/service observations grouped for analyst confirmation.
  * `keep_separate`: Distinct CVEs on the same port **never masked or collapsed**.
  * `conflicting_results`: Divergent scanner findings automatically flagged for review.
* **Attack-Path Chaining Context Graph (`attack_paths.py`):** Visualizes per-host 4-stage kill chains (**Entry Surface → Weakness / Config → Exploit / CVE → Asset Impact**) in an interactive SVG graph.
* **Conflict Resolution Copilot (`copilot.py`):** Displays side-by-side scanner disagreements and generates copy-ready CLI verification commands (`curl`, `nmap --script`, `openssl`) with expected vulnerable vs. safe outcomes.

### 4. Validated 6-Factor Risk Engine, SSVC & NIST LEV
$$\text{Raw Base Score} = \text{CVSS}_{\le 35} + \text{Exploit}_{\le 25} + \text{KEV}_{20} + \text{Exposure}_{10} + \text{Criticality}_{\le 10}$$
$$\text{Final Score} = \max\left(\text{KEV\_Floor},\, \min\left(100.0,\, \text{Raw Base Score} \times (0.70 + 0.30 \times \text{Confidence})\right)\right)$$

| Factor | Metric / Standard | Weight | Assessment |
| :--- | :--- | :--- | :--- |
| **CVSS** | Technical Severity (CVSS v3.1 & v4.0) | 35 pts | Technical impact on confidentiality, integrity, and availability |
| **Composite Exploit** | $\max(\text{EPSS}, \text{KEV}, \text{LEV})$ | 25 pts | Real-world exploitation likelihood (SQLite-backed NIST LEV over EPSS history) |
| **CISA KEV** | Known Exploited Vulnerabilities | 20 pts + **Floor** | Active exploitation confirmed; enforces a **70.0 minimum floor** |
| **Exposure** | Internet-facing vs. Internal | 10 pts | Attack surface reachability |
| **Asset Criticality** | Multi-signal tier (Critical / High / Med / Low) | 10 pts | Business impact tiering |
| **Evidence Multiplier** | Cross-source corroboration | $\times (0.70 - 1.00)$ | Modulates single-scanner anomalies without hiding KEV flaws |

Mapped directly to **CISA SSVC** directives: **Act**, **Attend**, **Track\***, and **Track**.

### 5. Multi-App Workspaces, Continuous Schedules & Unified Red/Blue Agents
* **SQLite App Workspaces (`storage.py`):** Isolate scans, attack chains, EPSS time-series, and remediation baselines per application (`+ New App` in UI).
* **Continuous Assessment Schedules:** Schedule recurring workspace posture checks (`POST /api/schedules`) to eliminate point-in-time blind spots.
* **Red & Blue Team Agents Hub (`agents_hub.py`):** Orchestrates 9 specialized agents end-to-end across discovery, adaptive checks, correlation, intel enrichment, CI/CD policy gating, SOAR webhooks, and custody signing.
* **Enterprise RBAC (`auth.py`):** Role-based API keys (`admin`, `analyst`, `viewer`), optionally enforced globally via `VULNSAGE_AUTH_REQUIRED=1`.

### 6. Cryptographic Integrity, Standards VEX, SIEM/SOAR & CI/CD Gate
* **Tamper-Evident Audit Ledger (`integrity.py`):** RFC 8785 canonical JSON hashing, HMAC-SHA256 + **Ed25519 asymmetric signatures**, rolling **Merkle tree roots**, and **Git tag anchoring**.
* **One-Click VEX & Risk Reduction Certificates (`vex.py`, `remediation_diff.py`):**
  * **OpenVEX v0.2.0** (automatically marks resolved CVEs from before/after scan diffs as `"fixed"`), **CSAF 2.0**, and **DefectDojo** Generic Findings JSON.
  * Printable **Before vs. After Risk Reduction Certificate** anchored to the ledger's Merkle root.
* **SIEM & SOAR Integration (`siem_soar.py`):** Export **Elastic Common Schema (ECS 8.11) / Wazuh JSON** and **Splunk / ArcSight CEF**, or dispatch urgent alerts to Slack / Teams / SOAR webhooks.
* **CI/CD Policy Gate (`gate.py`):** `vulnsage gate` exits with code `1` on unmitigated `SSVC == Act` or threshold breaches, honoring analyst VEX exemptions (`false_positive`, `remediated`, `accepted_risk`).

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

# Launch the Web Dashboard (clean workspace at http://127.0.0.1:8000)
python -m vulnsage ui --port 8000

# Run full test suite (23 isolated unit & integration tests)
python tests/test_core.py
```

---

## CLI Reference

| Command | Purpose | Example |
| :--- | :--- | :--- |
| **`ui`** | Launch Web Dashboard on localhost | `python -m vulnsage ui --port 8000` |
| **`import-reports`** | Correlate Nmap & OpenVAS XML exports | `python -m vulnsage import-reports --nmap scan.xml --openvas ov.xml --out reports` |
| **`assess`** | Run authorized scope assessment | `python -m vulnsage assess --scope examples/scope.example.json --confirm-scope` |
| **`gate`** | Enforce CI/CD release policy gate | `python -m vulnsage gate --report reports/latest_report.json --max-score 85 --fail-on-kev` |
| **`export-vex`** | Export OpenVEX, CSAF, or DefectDojo JSON | `python -m vulnsage export-vex --format openvex --out reports/app.openvex.json` |
| **`review`** | Record signed analyst triage decision | `python -m vulnsage review --group-id <ID> --status false_positive --analyst Alice --notes "Mitigated"` |
| **`verify-integrity`** | Validate RFC 8785 + HMAC + Ed25519 ledger | `python -m vulnsage verify-integrity` |
| **`anchor-ledger`** | Anchor ledger head hash into a Git tag | `python -m vulnsage anchor-ledger` |
| **`experiment`** | Run academic benchmark suite (E1–E5) | `python -m vulnsage experiment` |
| **`sensitivity`** | Run $\pm 20\%$ weight stability check | `python -m vulnsage sensitivity --report reports/latest_report.json` |
| **`doctor`** | Inspect built-in & optional tools + repair | `python -m vulnsage doctor` |
| **`reset-data`** | Clear runtime reports & reset to Genesis | `python -m vulnsage reset-data --yes` |
| **`demo`** | Generate synthetic offline demo report | `python -m vulnsage demo` |

See [`examples/vulnsage-gate.yml`](examples/vulnsage-gate.yml) for a ready-to-use GitHub Actions policy gate workflow.

---

## Academic Research Evaluation Suite (E1 – E5)

Execute the reproducible evaluation battery:

```bash
python -m vulnsage experiment
```

* **E1 (Cross-Scanner Masking Benchmark):** Evaluates 4 grouping strategies (`port_merge`, `cve_only_merge`, `defectdojo_hash`, `vulnsage_correlation`) across $N = 240$ lab-seeded multi-scanner vulnerabilities (`research/expanded_ground_truth.json`). VulnSage observes **0.0% masking** (95% Rule-of-Three upper bound: **`1.25%`**), compared to **25.0% masking** in naive `port_merge`.
* **E2 (Prospective Prioritisation — Non-Circular):** Evaluates forward 90-day KEV weaponization exclusively on CVEs unlisted at date $t$ (`kev=False` enforced) to avoid circular scoring bias.
* **E3 (Sensitivity & Ablation):** Perturbs factor weights $\pm 20\%$ across 100 trials ($\text{Mean Kendall } \tau_b = 1.0$) and measures leave-one-factor-out rank displacement.
* **E4 (Integrity Red-Team Simulator):** Tests block edits, deletions, reordering, and full-chain rewrites — plain hash chains miss 50% of rewrite/truncation attacks, while external anchoring + HMAC/Ed25519 achieves **100% detection**.
* **E5 (Analyst Study Protocol):** Transparently models review time savings as an assumption (3.5 mins/alert, sensitivity bounds $[1.5, 5.0]$ mins) pending multi-analyst human trials.

See [`research/THREATS_TO_VALIDITY.md`](research/THREATS_TO_VALIDITY.md) and [`research/RESEARCH_GAP.md`](research/RESEARCH_GAP.md) for full methodology and limitations.

---

## Architecture

```text
  Authorized Target (URL/Host) OR Uploaded Reports (PDF, SARIF, Trivy, SBOM, Burp, Nessus, Nmap, OpenVAS, Cloud IaC)
                                              |
                                              v
                  Zero-Install Scanners & XXE-Hardened Parsers (defusedxml)
                                              |
                                              v
                       Multi-Signal Asset Identity & SQLite Workspace Store
                                              |
                                              v
                   Zero-Masking Correlation Engine + Attack-Path Context Graph
                      (Strong / Possible / Keep Separate / Conflict Copilot)
                                              |
                                              v
                   Threat & Exploit Intel (NVD, EPSS History -> NIST LEV, CISA KEV)
                          + MITRE ATT&CK Mapper + SSVC 6-Factor Risk Engine
                                              |
         +--------------------+---------------+---------------+--------------------+
         v                    v                               v                    v
  Web Dashboard &       OpenVEX / CSAF /               SIEM (ECS / CEF) &     RFC 8785 + Ed25519
  Risk Certificates    DefectDojo / CI Gate              SOAR Webhooks         Audit Ledger (Merkle)
```

---

## Security & Ethics

Only assess assets you own or have explicit written authorization to test. Scope confirmation is an operational guardrail, not legal permission. Never commit credentials, private API keys, or sensitive client scan exports. All runtime artifacts under `reports/` are ignored by Git by default (except `.gitkeep`).
