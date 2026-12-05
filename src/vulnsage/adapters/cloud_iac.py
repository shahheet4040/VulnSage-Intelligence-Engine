import json
import re
from typing import Any

from ..models import Observation, utc_now

CLOUD_IAC_RULES = [
    (
        re.compile(r"privileged\s*:\s*true", re.IGNORECASE),
        "Privileged Container Execution Enabled (privileged: true)",
        8.4,
        "CWE-250",
        "Disable privileged mode and drop Linux capabilities (CAP_DROP ALL).",
    ),
    (
        re.compile(r"allowPrivilegeEscalation\s*:\s*true", re.IGNORECASE),
        "Container Privilege Escalation Permitted",
        7.5,
        "CWE-269",
        "Set securityContext.allowPrivilegeEscalation: false.",
    ),
    (
        re.compile(r"^\s*USER\s+(?:root|0)\b", re.IGNORECASE | re.MULTILINE),
        "Container Configured to Run as Root User",
        6.5,
        "CWE-250",
        "Create and switch to a non-root UID in Dockerfile (e.g. USER 10001).",
    ),
    (
        re.compile(r"^\s*FROM\s+[^\s:]+:latest\b", re.IGNORECASE | re.MULTILINE),
        "Unpinned Container Base Image (:latest tag)",
        4.3,
        "CWE-1104",
        "Pin base image to an immutable digest or specific semantic version tag.",
    ),
    (
        re.compile(r"(?:AWS_SECRET_ACCESS_KEY|PASSWORD|API_KEY|SECRET_KEY)\s*[:=]\s*['\"]?[A-Za-z0-9/+_\-]{8,}", re.IGNORECASE),
        "Hardcoded Secret or Credential in IaC / Container Manifest",
        8.6,
        "CWE-798",
        "Remove plaintext secret from manifest and inject via KMS/Vault/Secrets Manager.",
    ),
    (
        re.compile(r'acl\s*=\s*["\']public-read', re.IGNORECASE),
        "Public Cloud Storage Bucket ACL (public-read)",
        8.2,
        "CWE-284",
        "Block public bucket access and enforce least-privilege IAM bucket policies.",
    ),
    (
        re.compile(r"0\.0\.0\.0/0"),
        "Unrestricted Public Ingress CIDR (0.0.0.0/0)",
        7.3,
        "CWE-284",
        "Restrict security group ingress CIDRs to trusted VPN/VPC ranges.",
    ),
]


def parse_cloud_iac_bytes(
    raw_bytes: bytes,
    filename: str = "manifest.yaml",
    default_asset: str = "",
) -> list[Observation]:
    """
    Scan Dockerfiles, Kubernetes YAML, Docker Compose, Terraform (.tf), or AWS IAM Policy JSON
    for Cloud-Native & Container misconfigurations.
    """
    text = raw_bytes.decode("utf-8", errors="replace")
    asset = (default_asset or filename or "cloud-iac").strip()
    now = utc_now()
    observations: list[Observation] = []

    # 1. Line/regex checks across Dockerfile, YAML, Terraform
    for pattern, title, cvss, cwe, advice in CLOUD_IAC_RULES:
        m = pattern.search(text)
        if m:
            snippet = m.group(0).strip()
            observations.append(
                Observation(
                    asset=asset,
                    title=title,
                    source="vulnsage-cloud-iac",
                    evidence=f"[{filename}] Matched IaC risk pattern: {snippet}\nRemediation: {advice}",
                    observed_at=now,
                    service="cloud/iac",
                    tool_version="VulnSage Cloud-Native IaC Scanner v0.3",
                    cvss=cvss,
                    cwe_id=cwe,
                    exposed=("0.0.0.0/0" in snippet or "public-read" in snippet.lower()),
                    confidence=0.90,
                    details={"imported_file": filename, "advice": advice},
                )
            )

    # 2. Structured IAM Policy JSON audit ("Statement": [...])
    if filename.lower().endswith(".json") or '"Statement"' in text:
        try:
            doc = json.loads(text)
            stmts = doc.get("Statement") if isinstance(doc, dict) else None
            if isinstance(stmts, list):
                for idx, st in enumerate(stmts):
                    if not isinstance(st, dict):
                        continue
                    eff = str(st.get("Effect", "")).lower()
                    act = st.get("Action")
                    res = st.get("Resource")
                    act_wild = act == "*" or (isinstance(act, list) and "*" in act)
                    res_wild = res == "*" or (isinstance(res, list) and "*" in res)
                    if eff == "allow" and (act_wild or res_wild):
                        cvss_val = 9.0 if (act_wild and res_wild) else 7.2
                        observations.append(
                            Observation(
                                asset=asset,
                                title="Over-Permissive Cloud IAM Policy (Wildcard Allow)",
                                source="vulnsage-cloud-iam",
                                evidence=f"[{filename}] Statement #{idx} grants Effect=Allow with Action={act}, Resource={res}.",
                                observed_at=now,
                                service="cloud/iam",
                                tool_version="VulnSage Cloud IAM Auditor v0.3",
                                cvss=cvss_val,
                                cwe_id="CWE-269",
                                exposed=True,
                                confidence=0.95,
                            )
                        )
        except Exception:
            pass

    return observations
