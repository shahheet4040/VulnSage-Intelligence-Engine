import logging
import socket
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

from .models import Observation, utc_now

logger = logging.getLogger("vulnsage.web_probe")

COMMON_ENTERPRISE_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    1433: "ms-sql-s",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    27017: "mongod",
}

BANNER_PORTS = {21, 22, 25, 110, 143, 587, 3306}

SECURITY_HEADERS = [
    ("Strict-Transport-Security", "Missing HSTS Security Header", 5.3, "CWE-319"),
    ("Content-Security-Policy", "Missing Content-Security-Policy (CSP) Header", 4.3, "CWE-693"),
    ("X-Frame-Options", "Missing X-Frame-Options Header (Clickjacking Risk)", 4.3, "CWE-1021"),
    ("X-Content-Type-Options", "Missing X-Content-Type-Options Header", 3.5, "CWE-16"),
]


def parse_target_components(raw_target: str) -> dict[str, str]:
    """Normalize a raw IP, hostname, or URL into scheme, host, port, and normalized URL."""
    t = raw_target.strip()
    if t.lower().startswith(("http://", "https://")):
        u = urlparse(t)
        scheme = u.scheme.lower()
        host = u.hostname or t
        port = str(u.port) if u.port else ("443" if scheme == "https" else "80")
        url = t
    else:
        host = t.split("/")[0].split(":")[0]
        port = t.split(":")[1] if ":" in t and t.split(":")[1].isdigit() else "80"
        scheme = "https" if port == "443" else "http"
        url = f"{scheme}://{host}:{port}" if port not in ("80", "443") else f"{scheme}://{host}"
    return {"scheme": scheme, "host": host, "port": port, "url": url}


def probe_web_target(raw_target: str, timeout: float = 4.0) -> list[Observation]:
    """
    Perform a strictly conservative, non-intrusive HTTP/HTTPS header & TLS posture inspection.
    Does NOT send attack payloads, fuzzers, or brute-force requests.
    """
    comp = parse_target_components(raw_target)
    host = comp["host"]
    scheme = comp["scheme"]
    port = comp["port"]
    url = comp["url"]
    now = utc_now()
    observations: list[Observation] = []

    is_external = host not in ("127.0.0.1", "localhost", "::1") and not host.startswith(("10.", "192.168.", "172.16."))

    # 1. Inspect HTTP/HTTPS response headers
    headers_map: dict[str, str] = {}
    status_code = None
    try:
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "VulnSage-PassiveProbe/0.2.2"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status_code = resp.status
            headers_map = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as err:
        status_code = err.code
        headers_map = {k.lower(): v for k, v in (err.headers.items() if err.headers else [])}
    except Exception as exc:
        logger.debug(f"HTTP probe could not connect to {url}: {exc}")
        observations.append(
            Observation(
                asset=host,
                title=f"Target Scope Verified ({raw_target})",
                source="vulnsage-probe",
                evidence=f"Conservative probe attempted on {url}; endpoint unreachable or refused connection ({exc}).",
                observed_at=now,
                port=port,
                protocol="tcp",
                service=scheme,
                tool_version="v0.2.2",
                cvss=0.0,
                exposed=is_external,
                confidence=0.60,
            )
        )
        return observations

    # Record open web endpoint observation
    server_banner = headers_map.get("server", "")
    powered_by = headers_map.get("x-powered-by", "")
    header_summary = f"HTTP {status_code} at {url}"
    if server_banner:
        header_summary += f" | Server: {server_banner}"
    if powered_by:
        header_summary += f" | X-Powered-By: {powered_by}"

    observations.append(
        Observation(
            asset=host,
            title=f"Active Web Service Observed ({scheme.upper()}/{port})",
            source="vulnsage-web-probe",
            evidence=header_summary,
            observed_at=now,
            port=port,
            protocol="tcp",
            service=f"tcp/{port}/{scheme}",
            tool_version="v0.2.2",
            cvss=2.0 if (server_banner or powered_by) else 0.0,
            cwe_id="CWE-200" if (server_banner or powered_by) else "",
            exposed=is_external,
            confidence=0.90,
            details={"url": url, "status_code": status_code, "server": server_banner, "x_powered_by": powered_by},
        )
    )

    # Check missing defensive HTTP headers
    for hdr_name, title, cvss_val, cwe in SECURITY_HEADERS:
        if hdr_name.lower() not in headers_map:
            # HSTS only applies to HTTPS endpoints
            if hdr_name == "Strict-Transport-Security" and scheme != "https":
                continue
            observations.append(
                Observation(
                    asset=host,
                    title=title,
                    source="vulnsage-web-probe",
                    evidence=f"Target {url} returned HTTP {status_code} without the '{hdr_name}' defensive response header.",
                    observed_at=now,
                    port=port,
                    protocol="tcp",
                    service=f"tcp/{port}/{scheme}",
                    tool_version="v0.2.2",
                    cvss=cvss_val,
                    cwe_id=cwe,
                    exposed=is_external,
                    confidence=0.88,
                )
            )

    # Cleartext HTTP warning
    if scheme == "http" and is_external:
        observations.append(
            Observation(
                asset=host,
                title="Cleartext HTTP Service Exposed Without TLS",
                source="vulnsage-web-probe",
                evidence=f"Target {url} responded over unencrypted HTTP (port {port}).",
                observed_at=now,
                port=port,
                protocol="tcp",
                service=f"tcp/{port}/http",
                tool_version="v0.2.2",
                cvss=5.9,
                cwe_id="CWE-319",
                exposed=True,
                confidence=0.90,
            )
        )

    # 2. Passive TLS handshake inspection for HTTPS targets
    if scheme == "https":
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, int(port)), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    tls_ver = ssock.version() or "unknown"
                    cert = ssock.getpeercert() or {}
                    expires = cert.get("notAfter", "unknown")
                    if tls_ver in ("TLSv1", "TLSv1.1", "SSLv3"):
                        observations.append(
                            Observation(
                                asset=host,
                                title=f"Deprecated TLS Protocol Negotiated ({tls_ver})",
                                source="vulnsage-tls-probe",
                                evidence=f"TLS handshake with {host}:{port} negotiated legacy protocol {tls_ver}. Certificate expires: {expires}.",
                                observed_at=now,
                                port=port,
                                protocol="tcp",
                                service=f"tcp/{port}/https",
                                tool_version="v0.2.2",
                                cvss=5.9,
                                cwe_id="CWE-326",
                                exposed=is_external,
                                confidence=0.95,
                            )
                        )
        except ssl.SSLError as ssl_exc:
            observations.append(
                Observation(
                    asset=host,
                    title="TLS Certificate or Handshake Validation Issue",
                    source="vulnsage-tls-probe",
                    evidence=f"TLS validation warning on {host}:{port}: {ssl_exc}",
                    observed_at=now,
                    port=port,
                    protocol="tcp",
                    service=f"tcp/{port}/https",
                    tool_version="v0.2.2",
                    cvss=5.3,
                    cwe_id="CWE-295",
                    exposed=is_external,
                    confidence=0.85,
                )
            )
        except Exception:
            pass

    return observations


def scan_common_ports_python(
    raw_target: str,
    ports: list[int] | None = None,
    timeout: float = 0.6,
) -> list[Observation]:
    """
    Zero-install pure-Python TCP port & banner scanner (fallback when nmap is not installed).
    Scans common enterprise ports on the explicitly authorized host using non-blocking connect.
    """
    comp = parse_target_components(raw_target)
    host = comp["host"]
    if ports is not None:
        port_list = list(ports)
    else:
        port_list = list(COMMON_ENTERPRISE_PORTS.keys())
        if comp["port"].isdigit():
            p_int = int(comp["port"])
            if p_int not in port_list and 1 <= p_int <= 65535:
                port_list.append(p_int)

    is_external = host not in ("127.0.0.1", "localhost", "::1") and not host.startswith(("10.", "192.168.", "172.16."))
    now = utc_now()

    def _probe_port(p: int) -> tuple[int, str] | None:
        try:
            with socket.create_connection((host, p), timeout=timeout) as s:
                banner = ""
                if p in BANNER_PORTS:
                    s.settimeout(0.5)
                    try:
                        banner = s.recv(256).decode("utf-8", errors="replace").strip()
                    except Exception:
                        banner = ""
                return (p, banner)
        except Exception:
            return None

    open_ports: list[tuple[int, str]] = []
    with ThreadPoolExecutor(max_workers=12) as pool:
        futures = {pool.submit(_probe_port, p): p for p in port_list}
        for fut in as_completed(futures):
            res = fut.result()
            if res is not None:
                open_ports.append(res)

    open_ports.sort(key=lambda x: x[0])
    observations: list[Observation] = []
    for p, banner in open_ports:
        svc = COMMON_ENTERPRISE_PORTS.get(p, "custom-tcp")
        ev = f"TCP/{p} open ({svc}) detected by VulnSage built-in Python scanner."
        if banner:
            ev += f" Banner: {banner[:140]}"
        cvss = 3.5 if p in (21, 23, 445, 3306, 3389, 6379, 27017) and is_external else 0.0
        observations.append(
            Observation(
                asset=host,
                title=f"Open service: {svc}",
                source="vulnsage-tcp-scanner",
                evidence=ev,
                observed_at=now,
                port=str(p),
                protocol="tcp",
                service=f"tcp/{p}/{svc}",
                tool_version="VulnSage Python Port Scanner v0.2.2",
                cvss=cvss,
                exposed=is_external,
                confidence=0.85,
                details={"port": str(p), "protocol": "tcp", "banner": banner},
            )
        )
    return observations


def discover_asset_surface_python(raw_target: str) -> list[Observation]:
    """
    Zero-install pure-Python DNS & asset surface resolver (replaces amass for basic host mapping).
    """
    comp = parse_target_components(raw_target)
    host = comp["host"]
    now = utc_now()
    resolved_ips: list[str] = []
    try:
        infos = socket.getaddrinfo(host, None)
        resolved_ips = sorted({str(info[4][0]) for info in infos if info and info[4]})
    except Exception:
        pass

    if not resolved_ips:
        return []

    is_external = host not in ("127.0.0.1", "localhost", "::1") and not host.startswith(("10.", "192.168.", "172.16."))
    return [
        Observation(
            asset=host,
            title=f"DNS Asset Surface Resolved ({len(resolved_ips)} endpoint IP(s))",
            source="vulnsage-dns-discovery",
            evidence=f"Target '{host}' resolves via system DNS to: {', '.join(resolved_ips)}",
            observed_at=now,
            service="dns/asset-discovery",
            tool_version="VulnSage Python DNS Discovery v0.2.2",
            cvss=0.0,
            exposed=is_external,
            confidence=0.90,
            details={"resolved_ips": resolved_ips},
        )
    ]
