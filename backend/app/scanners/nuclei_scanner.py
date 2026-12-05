import ssl
import socket
from typing import Any, Dict, List
import httpx


async def run_vulnerability_audit(target: str) -> List[Dict[str, Any]]:
    clean_host = (
        target.strip()
        .replace("http://", "")
        .replace("https://", "")
        .split("/")[0]
        .split(":")[0]
    )

    base_candidates = (
        [target.rstrip("/")]
        if target.startswith(("http://", "https://"))
        else [f"http://{clean_host}:8000", f"https://{clean_host}", f"http://{clean_host}"]
    )

    findings: List[Dict[str, Any]] = []
    active_base = None
    root_resp = None

    async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=6.0) as client:
        for base in base_candidates:
            try:
                resp = await client.get(base)
                active_base = base
                root_resp = resp
                break
            except Exception:
                continue

        if not active_base or root_resp is None:
            return [
                {
                    "id": "INFO-UNREACHABLE",
                    "severity": "LOW",
                    "cvss": "0.0",
                    "endpoint": clean_host,
                    "title": f"No Reachable HTTP/HTTPS Service Detected on {clean_host}",
                    "description": (
                        f"The scanner could not establish an HTTP/HTTPS connection to {clean_host}. "
                        "If running on Render, ensure the target is publicly reachable (not a local 192.168.x.x/10.x.x.x LAN IP)."
                    ),
                    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                    "template": "vulnscan:reachability-check",
                    "remediation": "Verify the target host is online and reachable from the backend server.",
                }
            ]

        headers = {k.lower(): v for k, v in root_resp.headers.items()}

        # 1. Check Server Version Banner Disclosure
        server_hdr = headers.get("server", "")
        if any(char.isdigit() for char in server_hdr):
            findings.append({
                "id": "CWE-200-BANNER",
                "severity": "LOW",
                "cvss": "3.1",
                "endpoint": f"{active_base} (Server: {server_hdr})",
                "title": f"Server Software Version Disclosure ({server_hdr})",
                "description": f"The HTTP response from {clean_host} advertises exact server version metadata ('{server_hdr}').",
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "template": "vulnscan:http-server-banner",
                "remediation": "Configure server_tokens off (Nginx) or strip detailed Server headers at the reverse proxy.",
            })

        # 2. Check Missing Security Headers (CSP & HSTS)
        missing_headers = []
        if "content-security-policy" not in headers:
            missing_headers.append("Content-Security-Policy")
        if active_base.startswith("https://") and "strict-transport-security" not in headers:
            missing_headers.append("Strict-Transport-Security")
        if "x-content-type-options" not in headers:
            missing_headers.append("X-Content-Type-Options")

        if missing_headers:
            findings.append({
                "id": "CWE-693-HEADERS",
                "severity": "MEDIUM",
                "cvss": "5.4",
                "endpoint": f"{active_base} (HTTP Headers)",
                "title": f"Missing HTTP Security Headers ({', '.join(missing_headers)})",
                "description": f"{clean_host} omits recommended browser hardening headers: {', '.join(missing_headers)}.",
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "template": "vulnscan:missing-security-headers",
                "remediation": f"Configure your web server to send {', '.join(missing_headers)} on all responses.",
            })

        # 3. Check Exposed Sensitive Endpoints (.env, .git/HEAD, openapi.json, /docs)
        sensitive_probes = [
            ("/.env", "CVE-2023-28432", "CRITICAL", "9.1", "Exposed Environment Configuration File (/.env)",
             "The target serves a publicly accessible .env file containing environment configuration.",
             "Remove .env from the web root, rotate exposed credentials, and block dotfiles."),
            ("/.git/HEAD", "CWE-538-GIT", "HIGH", "7.5", "Exposed Git Repository Metadata (/.git/HEAD)",
             "The .git directory is readable over HTTP, risking source code and commit history disclosure.",
             "Deny all HTTP access to /.git paths in your web server configuration."),
            ("/openapi.json", "CWE-200-OPENAPI", "MEDIUM", "5.3", "Publicly Accessible OpenAPI Schema (/openapi.json)",
             "Interactive API schema documentation is exposed without authentication.",
             "Disable OpenAPI/Swagger routes in production or restrict them behind authentication."),
        ]

        for path, vuln_id, sev, cvss, title, desc, rem in sensitive_probes:
            try:
                probe = await client.get(f"{active_base}{path}", follow_redirects=False)
                if probe.status_code == 200 and len(probe.content) > 0:
                    body_sample = probe.text[:200].lower()
                    is_valid_match = (
                        (path == "/.env" and "=" in body_sample and "<html" not in body_sample)
                        or (path == "/.git/HEAD" and "ref:" in body_sample)
                        or (path == "/openapi.json" and "openapi" in body_sample)
                    )
                    if is_valid_match:
                        findings.append({
                            "id": vuln_id,
                            "severity": sev,
                            "cvss": cvss,
                            "endpoint": f"{active_base}{path}",
                            "title": title,
                            "description": desc,
                            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                            "template": f"vulnscan:exposure-{path.strip('/.')}",
                            "remediation": rem,
                        })
            except Exception:
                continue

        # 4. Check Overly Permissive CORS Policy
        try:
            cors_resp = await client.get(
                active_base,
                headers={"Origin": "https://untrusted-origin-check.example"},
            )
            acao = cors_resp.headers.get("access-control-allow-origin", "")
            acac = cors_resp.headers.get("access-control-allow-credentials", "").lower()
            if acao == "*" and acac == "true":
                findings.append({
                    "id": "CWE-942-CORS",
                    "severity": "HIGH",
                    "cvss": "7.4",
                    "endpoint": f"{active_base} (CORS Headers)",
                    "title": "Overly Permissive Cross-Origin Resource Sharing (CORS) Policy",
                    "description": f"{clean_host} allows wildcard origins alongside credentialed requests.",
                    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
                    "template": "vulnscan:cors-misconfiguration",
                    "remediation": "Restrict Access-Control-Allow-Origin to an explicit list of trusted domains.",
                })
        except Exception:
            pass

    # 5. Check TLS Availability if HTTPS wasn't active
    if not active_base.startswith("https://"):
        try:
            with socket.create_connection((clean_host, 443), timeout=3.0) as sock:
                ctx = ssl.create_default_context()
                with ctx.wrap_socket(sock, server_hostname=clean_host):
                    pass
        except Exception:
            findings.append({
                "id": "CWE-319-TLS",
                "severity": "MEDIUM",
                "cvss": "5.9",
                "endpoint": f"{clean_host}:80 (Cleartext HTTP)",
                "title": "Unencrypted HTTP Transport / No Valid HTTPS Listener on Port 443",
                "description": f"{clean_host} responded over plaintext HTTP without an active valid TLS certificate on port 443.",
                "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "template": "vulnscan:cleartext-http",
                "remediation": "Provision a valid TLS certificate and redirect all HTTP traffic to HTTPS.",
            })

    return findings