import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any

from .models import Observation, utc_now
from .web_probe import parse_target_components

logger = logging.getLogger("vulnsage.adaptive_vapt")

# Non-destructive read-only metadata / API exposure paths commonly audited in authorized web VAPT
SAFE_API_EXPOSURE_PATHS = [
    ("/robots.txt", "Robots.txt Sensitive Path Hint", 0.0, ""),
    ("/.well-known/security.txt", "Security.txt Policy Presence Check", 0.0, ""),
    ("/openapi.json", "Public OpenAPI Specification Exposed", 3.1, "CWE-200"),
    ("/swagger.json", "Public Swagger API Specification Exposed", 3.1, "CWE-200"),
    ("/actuator/health", "Spring Boot Actuator Endpoint Exposed", 5.3, "CWE-200"),
    ("/.env", "Exposed Environment Secrets File (.env)", 9.1, "CWE-200"),
    ("/.git/HEAD", "Exposed Git Repository Metadata (.git/HEAD)", 7.5, "CWE-200"),
]

MITRE_ATTACK_RULES = [
    ("open service", "TA0043 Reconnaissance", "T1595", "Active Scanning / Exposed Service Enumeration"),
    ("active web service", "TA0043 Reconnaissance", "T1592", "Gather Victim Host Information"),
    ("missing content-security-policy", "TA0001 Initial Access", "T1189", "Drive-by / Script Execution Exposure"),
    ("missing strict-transport-security", "TA0006 Credential Access", "T1557", "Adversary-in-the-Middle Downgrade Risk"),
    ("cleartext http", "TA0006 Credential Access", "T1040", "Network Sniffing Over Unencrypted Channel"),
    ("backdoor", "TA0002 Execution", "T1190", "Exploit Public-Facing Application"),
    ("remote code execution", "TA0002 Execution", "T1190", "Exploit Public-Facing Application"),
    ("path traversal", "TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    ("heartbleed", "TA0006 Credential Access", "T1190", "Memory Disclosure via Public TLS Service"),
    ("sql injection", "TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    ("xss", "TA0001 Initial Access", "T1189", "Client-Side Script Injection"),
    (".env", "TA0006 Credential Access", "T1552", "Unsecured Credentials"),
    (".git", "TA0009 Collection", "T1213", "Data from Information Repositories"),
    ("privileged", "TA0004 Privilege Escalation", "T1611", "Escape to Host (Privileged Container)"),
    ("iam", "TA0004 Privilege Escalation", "T1078", "Valid Accounts / Over-Permissive IAM"),
    ("mysql", "TA0006 Credential Access", "T1110", "Database Authentication / Default Access"),
    ("anonymous ftp", "TA0001 Initial Access", "T1078", "Default / Anonymous Accounts"),
]


def map_finding_to_mitre(finding: dict[str, Any]) -> list[dict[str, str]]:
    """Map a finding's title/evidence/service into MITRE ATT&CK Tactics & Techniques."""
    haystack = (
        f"{finding.get('title', '')} {finding.get('service', '')} "
        f"{finding.get('vuln_id', '')}"
    ).lower()
    matched: list[dict[str, str]] = []
    seen: set[str] = set()
    for kw, tactic, tech_id, tech_name in MITRE_ATTACK_RULES:
        if kw in haystack and tech_id not in seen:
            seen.add(tech_id)
            matched.append({
                "tactic": tactic,
                "technique_id": tech_id,
                "technique_name": tech_name,
            })
    if not matched and finding.get("vuln_id"):
        matched.append({
            "tactic": "TA0001 Initial Access",
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
        })
    return matched


def run_adaptive_followups(
    raw_target: str,
    initial_observations: list[Observation],
    timeout: float = 2.5,
) -> tuple[list[Observation], list[dict[str, str]]]:
    """
    Adaptive VAPT Tactic Sequencer:
    Inspects initial observations; if HTTP/HTTPS services are observed, dynamically adapts to run
    read-only API/metadata exposure checks (.env, .git/HEAD, openapi.json, actuator) and Cookie flags.
    Strictly non-destructive (GET/HEAD read-only; no fuzzing or brute-force).
    """
    decisions: list[dict[str, str]] = []
    followup_obs: list[Observation] = []

    has_web = any(
        "http" in (o.service or "").lower()
        or str(o.port) in ("80", "443", "8000", "8080", "8443")
        or "web" in (o.title or "").lower()
        for o in initial_observations
    )
    if not has_web:
        decisions.append({
            "trigger": "No HTTP/HTTPS services observed",
            "adapted_action": "Skipped Web/API adaptive probe sequence; retained network/config focus.",
        })
        return followup_obs, decisions

    comp = parse_target_components(raw_target)
    base_url = comp["url"].rstrip("/")
    host = comp["host"]
    port = comp["port"]
    scheme = comp["scheme"]
    is_external = host not in ("127.0.0.1", "localhost", "::1") and not host.startswith(("10.", "192.168.", "172.16."))
    now = utc_now()

    decisions.append({
        "trigger": f"Web service detected on {base_url}",
        "adapted_action": "Adapted sequence to audit sensitive metadata/API paths (.env, .git/HEAD, OpenAPI/Swagger, Actuator) & Set-Cookie attributes.",
    })

    # 1. Check Set-Cookie security flags on landing response
    try:
        req = urllib.request.Request(base_url + "/", method="GET", headers={"User-Agent": "VulnSage-AdaptiveVAPT/0.3"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            cookies = resp.headers.get_all("Set-Cookie") or []
            for ck in cookies:
                ck_l = ck.lower()
                missing_flags = []
                if "httponly" not in ck_l:
                    missing_flags.append("HttpOnly")
                if scheme == "https" and "secure" not in ck_l:
                    missing_flags.append("Secure")
                if "samesite" not in ck_l:
                    missing_flags.append("SameSite")
                if missing_flags:
                    followup_obs.append(
                        Observation(
                            asset=host,
                            title=f"Insecure Cookie Flags ({', '.join(missing_flags)} missing)",
                            source="vulnsage-adaptive-vapt",
                            evidence=f"Response from {base_url}/ set cookie lacking: {', '.join(missing_flags)}",
                            observed_at=now,
                            port=port,
                            protocol="tcp",
                            service=f"tcp/{port}/{scheme}",
                            tool_version="VulnSage Adaptive Sequencer v0.3",
                            cvss=4.3,
                            cwe_id="CWE-614",
                            exposed=is_external,
                            confidence=0.88,
                        )
                    )
                    break
    except Exception:
        pass

    # 2. Read-only probe for accidentally exposed API specs or sensitive files
    for path, title, cvss_val, cwe in SAFE_API_EXPOSURE_PATHS:
        if cvss_val <= 0:
            continue
        target_url = f"{base_url}{path}"
        try:
            req = urllib.request.Request(target_url, method="GET", headers={"User-Agent": "VulnSage-AdaptiveVAPT/0.3"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    body_preview = resp.read(256).decode("utf-8", errors="ignore").lower()
                    # Guard against SPA catch-all HTML returning 200 for every unknown path
                    if "<html" in body_preview or "<!doctype html" in body_preview:
                        continue
                    if path == "/.git/HEAD" and "ref:" not in body_preview:
                        continue
                    if path == "/.env" and "=" not in body_preview:
                        continue
                    followup_obs.append(
                        Observation(
                            asset=host,
                            title=title,
                            source="vulnsage-adaptive-vapt",
                            evidence=f"HTTP 200 non-HTML content returned at {target_url} (preview length {len(body_preview)} chars).",
                            observed_at=now,
                            port=port,
                            protocol="tcp",
                            service=f"tcp/{port}/{scheme}",
                            tool_version="VulnSage Adaptive Sequencer v0.3",
                            cvss=cvss_val,
                            cwe_id=cwe,
                            exposed=True,
                            confidence=0.90,
                        )
                    )
        except Exception:
            continue

    return followup_obs, decisions


def synthesize_ai_vapt_brief(
    report: dict[str, Any],
    provider: str = "auto",
) -> dict[str, Any]:
    """
    Generate an AI-assisted Next-Gen VAPT Analyst Brief & Remediation Plan.
    Uses GEMINI_API_KEY or OPENAI_API_KEY if configured and reachable; otherwise uses a
    deterministic contextual behavioral synthesizer (offline-safe, zero-hallucination).
    """
    findings = report.get("findings", [])
    chains = report.get("attack_paths", [])
    mitre_summary: dict[str, dict[str, str]] = {}
    for f in findings:
        for m in f.get("mitre_attack") or map_finding_to_mitre(f):
            mitre_summary[m["technique_id"]] = m

    top_findings = [
        f"{f.get('title')} ({f.get('asset')}, Score {f.get('risk', {}).get('score')}, SSVC {f.get('risk', {}).get('ssvc_action')})"
        for f in findings[:5]
    ]

    # Optional Live LLM synthesis when API key is explicitly provided by the user
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    if provider in ("auto", "gemini") and gemini_key:
        try:
            prompt = (
                "You are a Principal Purple-Team Security Architect. Summarize this VAPT posture concisely in 4 bullet points "
                "(Top Attack Chain, Business Risk, Immediate 24h Fix, Blue-Team Detection Rule). "
                f"Findings: {json.dumps(top_findings)} | Chains: {len(chains)} | MITRE: {list(mitre_summary.keys())}"
            )
            body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
            req = urllib.request.Request(
                f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={gemini_key}",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                txt = data["candidates"][0]["content"]["parts"][0]["text"]
                return {
                    "engine": "Gemini Live AI Architect",
                    "mitre_techniques": list(mitre_summary.values()),
                    "narrative": txt,
                    "top_priorities": top_findings,
                }
        except Exception as exc:
            logger.debug(f"Live LLM brief fallback to deterministic synthesizer: {exc}")

    # Deterministic, evidence-grounded behavioral VAPT brief (works 100% offline)
    crit_high = [f for f in findings if f.get("risk", {}).get("level") in ("critical", "high")]
    lead_chain = chains[0]["narrative"] if chains else "No multi-stage host compromise chain linked yet."
    techniques_str = ", ".join(f"{t['technique_id']} ({t['tactic']})" for t in list(mitre_summary.values())[:4]) or "TA0043 Reconnaissance"

    narrative = (
        f"Behavioral Posture: {len(findings)} correlated findings ({len(crit_high)} Critical/High priority). "
        f"Primary Kill-Chain Path: {lead_chain}. "
        f"Observed ATT&CK Coverage: {techniques_str}. "
        f"Recommended Immediate Action: Prioritize SSVC 'Act'/'Attend' findings first, enforce missing HTTP security headers (CSP/HSTS), and verify conflicts via Copilot CLI."
    )
    return {
        "engine": "VulnSage Behavioral VAPT Synthesizer (Offline Deterministic Mode — set GEMINI_API_KEY for live LLM prose)",
        "mitre_techniques": list(mitre_summary.values()),
        "narrative": narrative,
        "top_priorities": top_findings,
    }
