from typing import Any


def _safe_host(asset: str) -> str:
    return (asset or "127.0.0.1").strip().split()[0]


def _safe_port(port: str, default: str = "") -> str:
    p = str(port or "").strip()
    return p if p.isdigit() else default


def build_verification_copilot(finding: dict[str, Any]) -> dict[str, Any]:
    """
    Generate a safe, non-destructive verification playbook for analysts:
    - Highlights scanner disagreements side-by-side when conflict_flag is set.
    - Generates exact, copy-ready CLI commands (curl, nmap --script, openssl) tailored to
      the finding's asset, port, protocol, CVE, and title.
    """
    asset = _safe_host(finding.get("asset", "127.0.0.1"))
    port = _safe_port(finding.get("port", ""))
    vuln_id = (finding.get("vuln_id") or "").strip().upper()
    title = (finding.get("title") or "").strip()
    title_l = title.lower()
    service = (finding.get("service") or "").lower()
    relationship = finding.get("relationship", "distinct_observation")
    conflict_flag = bool(finding.get("conflict_flag", False))
    evidence = finding.get("evidence", [])
    ssvc = finding.get("risk", {}).get("ssvc_action", "")
    analyst_status = finding.get("analyst_status", "unreviewed")

    # Determine why analyst attention is helpful
    if conflict_flag or relationship == "conflicting_results":
        cvss_vals = [f"{ev.get('source')}: CVSS {ev.get('cvss', 0)}" for ev in evidence]
        reason = f"Scanner Disagreement Detected ({' vs '.join(cvss_vals)}). Verify live service state to resolve conflict."
        mode = "conflict_resolution"
        needs_attention = True
    elif relationship == "possible_match":
        reason = "Possible Match across multiple scanners (no shared CVE). Confirm whether both observations point to the same root cause."
        mode = "possible_match_verification"
        needs_attention = True
    elif ssvc in ("Act", "Attend") and analyst_status == "unreviewed":
        reason = f"High-priority finding (SSVC: {ssvc}) awaiting analyst verification."
        mode = "priority_verification"
        needs_attention = True
    else:
        reason = "Standard verification command available to double-check service/finding state."
        mode = "standard_verification"
        needs_attention = False

    # Side-by-side evidence summary when multiple observations or conflicts exist
    comparisons = []
    if len(evidence) > 1 or conflict_flag:
        for ev in evidence:
            comparisons.append({
                "source": ev.get("source", "unknown"),
                "title": ev.get("title", title),
                "cvss": ev.get("cvss", 0.0),
                "confidence": ev.get("confidence", 0.0),
                "excerpt": (ev.get("evidence") or "")[:180],
            })

    commands: list[dict[str, str]] = []

    # 1. Heartbleed / OpenSSL / TLS
    if vuln_id == "CVE-2014-0160" or "heartbleed" in title_l or "tls" in title_l or port == "443":
        p = port or "443"
        if vuln_id == "CVE-2014-0160" or "heartbleed" in title_l:
            commands.append({
                "label": "Verify Heartbleed (Safe NSE Check)",
                "command": f"nmap -p {p} --script ssl-heartbleed {asset}",
                "expected_if_true": "Output reports 'State: VULNERABLE' for TLS heartbeat extension.",
                "expected_if_false": "No vulnerable state reported or heartbeat extension disabled.",
            })
        commands.append({
            "label": "Inspect TLS Protocol & Certificate",
            "command": f"openssl s_client -connect {asset}:{p} -servername {asset} < /dev/null",
            "expected_if_true": "Confirms negotiated TLS version (e.g. TLSv1.0/1.2) and certificate issuer/expiry.",
            "expected_if_false": "Modern TLSv1.3 with valid trusted certificate chain.",
        })

    # 2. FTP / vsftpd 2.3.4 / Anonymous FTP
    if "ftp" in service or "ftp" in title_l or port == "21" or vuln_id == "CVE-2011-2523":
        p = port or "21"
        commands.append({
            "label": "Check FTP Banner & Anonymous Login",
            "command": f"nmap -sV -p {p} --script ftp-anon,banner {asset}",
            "expected_if_true": "Banner displays 'vsftpd 2.3.4' or 'ftp-anon: Anonymous FTP login allowed'.",
            "expected_if_false": "Updated vsftpd 3.x banner and anonymous login rejected (530 Login incorrect).",
        })

    # 3. HTTP / Web Headers / Apache / PHP CGI / XSS / CSP
    if (
        "http" in service
        or "http" in title_l
        or "csp" in title_l
        or "hsts" in title_l
        or "x-frame-options" in title_l
        or "php" in title_l
        or "apache" in title_l
        or port in ("80", "8080", "8000", "443", "8443")
    ):
        p = port or "80"
        scheme = "https" if p in ("443", "8443") or "https" in service else "http"
        url_port = "" if (scheme == "http" and p == "80") or (scheme == "https" and p == "443") else f":{p}"
        commands.append({
            "label": "Inspect Live HTTP Response Headers & Server Banner",
            "command": f"curl -skI {scheme}://{asset}{url_port}/",
            "expected_if_true": "Reveals missing CSP/HSTS/X-Frame-Options headers or vulnerable Server/PHP version banner.",
            "expected_if_false": "Security headers present and Server version banner suppressed or patched.",
        })
        if "apache" in title_l or "php" in title_l or vuln_id in ("CVE-2021-41773", "CVE-2012-1823"):
            commands.append({
                "label": "Fingerprint Web Service Version Safely",
                "command": f"nmap -sV -p {p} --script http-server-header,http-headers {asset}",
                "expected_if_true": "Matches vulnerable Apache 2.4.49 or PHP CGI build string.",
                "expected_if_false": "Shows patched Apache >= 2.4.51 or non-vulnerable CGI handler.",
            })

    # 4. MySQL / Database Conflicts
    if "mysql" in service or "mysql" in title_l or "mariadb" in title_l or port == "3306":
        p = port or "3306"
        commands.append({
            "label": "Verify Database Banner & Auth Enforcement",
            "command": f"nmap -sV -p {p} --script mysql-info,mysql-empty-password {asset}",
            "expected_if_true": "Confirms unauthenticated/empty-password login or exact MySQL vs MariaDB product string.",
            "expected_if_false": "Connection requires strong authentication or Host is blocked from accessing MySQL.",
        })

    # 5. SSH
    if "ssh" in service or "ssh" in title_l or port == "22":
        p = port or "22"
        commands.append({
            "label": "Inspect SSH Version & Supported Algorithms",
            "command": f"nmap -sV -p {p} --script ssh2-enum-algos {asset}",
            "expected_if_true": "Shows exact OpenSSH version banner and weak/legacy ciphers if enabled.",
            "expected_if_false": "Patched OpenSSH release with modern AEAD ciphers only.",
        })

    # 6. Generic fallback command if nothing specific matched
    if not commands:
        target_port = f"-p {port}" if port else "--top-ports 100"
        commands.append({
            "label": "Verify Service & Version Banner",
            "command": f"nmap -sV {target_port} --script banner {asset}",
            "expected_if_true": f"Confirms service banner or vulnerable product version matching {vuln_id or title}.",
            "expected_if_false": "Port closed/filtered or patched version confirmed.",
        })

    return {
        "mode": mode,
        "needs_attention": needs_attention,
        "priority_reason": reason,
        "conflicting_observations": comparisons,
        "commands": commands,
    }
