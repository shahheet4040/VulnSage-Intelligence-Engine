# Threats to Validity

This document outlines the methodological assumptions, potential biases, and boundary conditions of the VulnSage evaluation framework (Experiments E1 through E5), adhering to academic reporting standards.

---

## 1. Internal Validity (Circularity & Confounding Factors)

### The RiskBridge Circularity Trap (Mitigated in E2)
- **The Pitfall:** In recent literature (e.g., RiskBridge, arXiv:2601.06201), prioritisation models evaluate precision/recall by using CISA KEV membership as the ground-truth target while simultaneously including KEV listing as a dominant input feature. This creates circular reasoning where high precision is trivial and uninformative.
- **VulnSage Mitigation (Experiment E2):** In prospective experiment E2, all evaluated vulnerabilities are strictly **unlisted in CISA KEV at date $t$** (`kev=False` is enforced in the model). Performance is evaluated solely on forward prospective weaponization within the subsequent 90 days ($t \to t+90$).

### Heuristic Weighting & Ablation (Experiment E3)
- **The Pitfall:** Point-based frameworks (such as VulnSage's 35/25/20/10/10 model) use heuristic weights that may be over-fitted to specific sample intuitions.
- **VulnSage Mitigation:** 
  1. Experiment E3 runs a random $\pm 20\%$ perturbation over 100 iterations, measuring rank stability via Kendall's $\tau_b$.
  2. Leave-one-factor-out ablation isolates the marginal rank displacement contributed by each individual parameter.
  3. Hand-set weights are compared against an empirically fitted logistic regression model.

---

## 2. Statistical Validity & The "Rule of Three"

### Zero-Error Interpretation
- **The Pitfall:** Claiming "100% precision", "100% recall", or "mathematically guaranteed zero masking" on an $N=8$ or $N=20$ benchmark gives a false sense of absolute correctness.
- **Hanley-Lipman Rule of Three:** If zero masking errors are observed in $N$ experimental trials, the 95% confidence upper bound on the true error rate is:
  $$p_{95} \approx \frac{3}{N}$$
  - For $N=6$: upper bound error rate is $\approx 50.0\%$.
  - For $N=20$: upper bound error rate is $\approx 15.0\%$.
  - For $N=1,000$: upper bound error rate is $\approx 0.3\%$.
- **VulnSage Wording Policy:** The platform avoids claiming absolute mathematical impossibility of errors. All evaluation reports state:
  > *"Zero masking observed on $N = \dots$ benchmark cases (95% Wilson confidence interval $[0.0\%, 3/N]$). Masking policy is enforced by deterministic correlation rules and verified by automated regression test suites."*

---

## 3. Construct Validity (Operational Metrics)

### Analyst Review Time Savings (Experiment E5)
- **The Pitfall:** Presenting "~20 minutes saved per assessment" as a measured empirical constant when no clinical user trial has been conducted.
- **VulnSage Mitigation:** Time savings are explicitly disclosed as an **empirically modeled assumption** based on an industry median of 3.5 minutes per raw alert triage (with sensitivity bounds evaluated between 1.5 and 5.0 minutes). A formal multi-analyst crossover study protocol is documented in `e5_analyst_protocol.py`.

### Correlation vs Deduplication (Experiment E1)
- VulnSage distinguishes between *deduplication* (suppressing redundant reports of the same finding) and *correlation* (linking related findings across different ports/tools while preserving separate underlying evidence).

---

## 4. External Validity (Generalizability)

- **Test Environments:** Ground-truth evaluations in E1 utilize Metasploitable 2, VulnHub images, and simulated enterprise networks. While these represent standard network vulnerability assessment targets, generalizability to complex multi-cloud architectures (AWS/Azure/GCP IAM flaws, serverless assets) requires future multi-modal scanner adapters.
- **Multi-Signal Asset Identity:** The asset identity engine utilizes MAC addresses, TLS certificates, and cloud instance IDs to mitigate DHCP/NAT churn, but requires scanner exports to provide these L2/L7 attributes.

---

## 5. Verifiability & Reproducibility

To ensure independent academic reproduction:
1. All benchmark datasets (`research/ground_truth_sample.json`, `research/prospective_dataset.json`) are version-controlled and public.
2. The entire experimental battery can be executed via a single reproducible CLI command:
   ```bash
   python -m vulnsage experiment --all
   ```
