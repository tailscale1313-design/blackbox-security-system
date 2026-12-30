#!/usr/bin/env python3
"""MoneyRecon: a non-invasive black-box web security auditor."""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import html
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any

VERSION = "1.1.0"
USER_AGENT = "MoneyRecon/1.0 (+https://github.com/moneyrecon/moneyrecon)"
TIMEOUT = 12
MONEY_PORTS = [21, 22, 25, 80, 443, 3000, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017]
BANNER_PORTS = {3306: "MySQL", 6379: "Redis", 11211: "Memcached", 27017: "MongoDB"}
CRITICAL_PATHS = [
    "/.env", "/.env.local", "/.git/config", "/.git/HEAD", "/config.json", "/backup.zip", "/db.sql",
    "/dump.sql", "/phpinfo.php", "/server-status", "/.DS_Store", "/admin", "/phpmyadmin/",
    "/adminer.php", "/actuator/env", "/actuator/heapdump", "/swagger-ui.html", "/api/swagger.json",
    "/wp-config.php.bak", "/web.config", "/composer.json", "/package.json", "/metrics",
]
SECRET_PATTERNS = {
    "AWS access key": r"\bAKIA[0-9A-Z]{16}\b",
    "Stripe secret key": r"\bsk_live_[0-9A-Za-z]{16,}\b",
    "Google API key": r"\bAIza[0-9A-Za-z_-]{30,}\b",
    "GitHub token": r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b",
    "Slack token": r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
    "SendGrid key": r"\bSG\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    "Infura/Alchemy URL": r"https?://[^\s\"']+(?:infura\.io|alchemy\.com)[^\s\"']*",
    "Ethereum address": r"\b0x[a-fA-F0-9]{40}\b",
    "Bitcoin address": r"\b(?:bc1[a-zA-Z0-9]{20,}|[13][a-km-zA-HJ-NP-Z1-9]{25,39})\b",
    "PEM private key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
}


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def run_cmd(args: list[str], timeout: int = TIMEOUT) -> str:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        return (p.stdout or p.stderr or "").strip()
    except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
        return f"unavailable: {exc}"


def redact(text: str, limit: int = 500) -> str:
    text = text.replace("\x00", " ")
    for label, pattern in SECRET_PATTERNS.items():
        text = re.sub(pattern, f"[{label.upper()} REDACTED]", text, flags=re.IGNORECASE)
    text = re.sub(r"(?i)(password|passwd|secret|token|api[_-]?key)\s*([:=])\s*([^\s,;&]+)", r"\1\2[REDACTED]", text)
    return text[:limit]


def add(findings: list[dict[str, str]], severity: str, title: str, evidence: str, remediation: str, phase: str) -> None:
    findings.append({"severity": severity, "title": title, "evidence": redact(evidence), "remediation": remediation, "phase": phase})


def normalize_target(value: str) -> tuple[str, str]:
    value = value.strip()
    if "://" in value:
        value = urllib.parse.urlparse(value).hostname or value
    value = value.rstrip(".")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", value) or value.startswith(".") or value.endswith("."):
        raise ValueError("target must be a domain or IPv4 address")
    try:
        socket.gethostbyname(value)
    except socket.gaierror as exc:
        raise ValueError(f"target does not resolve: {value}") from exc
    return value, f"https://{value}"


def get(url: str, **kwargs: Any) -> requests.Response | None:
    try:
        return requests.get(url, timeout=TIMEOUT, headers={"User-Agent": USER_AGENT}, verify=False, allow_redirects=True, **kwargs)
    except requests.RequestException:
        return None


def phase_recon(target: str, base: str, findings: list[dict[str, str]]) -> dict[str, Any]:
    print("[1/5] RECON")
    data: dict[str, Any] = {"target": target, "timestamp": now()}
    if shutil.which("whois"):
        data["whois"] = run_cmd(["whois", target])[:6000]
    else:
        data["whois"] = "whois unavailable"
    dns: dict[str, str] = {}
    for record in ("A", "MX", "TXT", "NS"):
        tool = shutil.which("dig") or shutil.which("nslookup")
        if tool and Path(tool).name == "dig":
            dns[record] = run_cmd([tool, "+short", target, record])
        elif tool:
            dns[record] = run_cmd([tool, "-type=" + record, target])
        else:
            dns[record] = "DNS tool unavailable"
    data["dns"] = dns

    cert_resp = get(f"https://crt.sh/?q=%25.{urllib.parse.quote(target)}&output=json")
    names: set[str] = {target}
    if cert_resp and cert_resp.ok:
        try:
            for row in cert_resp.json():
                names.update(n.lstrip("*.").lower() for n in str(row.get("name_value", "")).splitlines() if n.endswith(target))
        except (ValueError, TypeError):
            pass
    live: list[str] = []
    for name in sorted(names):
        try:
            socket.create_connection((name, 443), timeout=4).close()
            live.append(name)
        except OSError:
            pass
    data["discovered_subdomains"] = sorted(names)
    data["live_https_subdomains"] = live

    try:
        context = ssl.create_default_context()
        with socket.create_connection((target, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=target) as tls:
                cert = tls.getpeercert()
                data["tls"] = {"issuer": cert.get("issuer"), "notAfter": cert.get("notAfter"), "subject": cert.get("subject")}
    except (OSError, ssl.SSLError) as exc:
        data["tls"] = {"error": str(exc)}

    root = get(base)
    if root:
        data["http"] = {"status": root.status_code, "server": root.headers.get("Server", ""), "x_powered_by": root.headers.get("X-Powered-By", "")}
    else:
        data["http"] = {"error": "HTTP request failed"}
    for path in ("/robots.txt", "/sitemap.xml"):
        response = get(base + path)
        data[path] = {"status": response.status_code if response else None, "present": bool(response and response.status_code < 400)}
    return data


def scan_port(host: str, port: int) -> tuple[int, bool]:
    try:
        with socket.create_connection((host, port), timeout=3):
            return port, True
    except OSError:
        return port, False


def banner(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=4) as sock:
            sock.settimeout(3)
            if port == 6379:
                sock.sendall(b"PING\r\n")
            elif port == 27017:
                sock.sendall(bytes.fromhex("3a000000d40700000000000061646d696e0000000000000000000000000000"))
            elif port == 11211:
                sock.sendall(b"version\r\n")
            elif port == 3306:
                return redact(sock.recv(512).decode("utf-8", "replace"))
            return redact(sock.recv(1024).decode("utf-8", "replace"))
    except OSError as exc:
        return f"no banner: {exc}"


def phase_scan(target: str, findings: list[dict[str, str]]) -> dict[str, Any]:
    print("[2/5] SCAN")
    ports = ",".join(map(str, MONEY_PORTS))
    nmap = run_cmd(["nmap", "-sT", "-Pn", "-T4", "-p", ports, target]) if shutil.which("nmap") else "nmap unavailable"
    open_ports: list[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        for port, is_open in pool.map(lambda p: scan_port(target, p), MONEY_PORTS):
            if is_open:
                open_ports.append(port)
    for port in open_ports:
        if port in (21, 22, 25, 3306, 3389, 5432, 5900, 6379, 11211, 27017):
            add(findings, "LOW", f"Open money-relevant port {port}", f"TCP connect succeeded on {port}", "Restrict exposure with a firewall and require authentication.", "SCAN")
    return {"nmap": nmap[:10000], "open_ports": open_ports, "banners": {str(p): banner(target, p) for p in open_ports if p in BANNER_PORTS}}


def phase_vuln(base: str, findings: list[dict[str, str]]) -> tuple[list[dict[str, Any]], list[str]]:
    print("[3/5] VULN")
    root = get(base)
    if root:
        for header, title, remediation in [
            ("Strict-Transport-Security", "Missing HSTS", "Enable HSTS with an appropriate max-age after validating HTTPS coverage."),
            ("Content-Security-Policy", "Missing CSP", "Deploy a restrictive Content-Security-Policy and tune it for the application."),
            ("X-Frame-Options", "Missing clickjacking protection", "Set X-Frame-Options or frame-ancestors in CSP."),
        ]:
            if not root.headers.get(header):
                add(findings, "MED", title, f"{header} is absent on {base}", remediation, "VULN")
        if root.headers.get("Access-Control-Allow-Origin", "").strip() == "*":
            add(findings, "HIGH", "Wildcard CORS policy", "Access-Control-Allow-Origin: *", "Allow only trusted origins and avoid wildcard access for credentialed APIs.", "VULN")
    def probe(path: str) -> tuple[str, requests.Response | None]:
        return path, get(base + path)
    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        for path, response in pool.map(probe, CRITICAL_PATHS):
            item = {"path": path, "status": response.status_code if response else None, "length": len(response.content) if response else 0}
            results.append(item)
            if response and response.status_code == 200:
                severity = "HIGH" if path in ("/.env", "/.git/config", "/.git/HEAD", "/backup.zip", "/db.sql", "/dump.sql", "/actuator/env", "/actuator/heapdump", "/wp-config.php.bak", "/web.config") else "MED"
                add(findings, severity, f"Accessible sensitive path {path}", f"HTTP 200 from {base + path}; body length {len(response.content)} bytes", "Remove the exposed resource, rotate any contained credentials, and enforce access controls.", "VULN")
    return results, [base + "/" + p.lstrip("/") for p in ("robots.txt", "sitemap.xml")]


def phase_exploit(base: str, host: str, paths: list[dict[str, Any]], findings: list[dict[str, str]]) -> list[dict[str, str]]:
    print("[4/5] EXPLOIT (safe proofs only)")
    proofs: list[dict[str, str]] = []
    for item in paths:
        if item["status"] == 200:
            response = get(base + item["path"])
            if response:
                proofs.append({"path": item["path"], "status": str(response.status_code), "evidence": redact(response.text)})
    if 6379 in [p for p, ok in (scan_port(host, p) for p in (6379,)) if ok]:
        result = banner(host, 6379)
        if "PONG" in result.upper() or "NOAUTH" not in result.upper():
            add(findings, "CRIT", "Redis responds without authentication", result, "Bind Redis to a private interface and require authentication/ACLs.", "EXPLOIT")
            proofs.append({"service": "Redis", "evidence": result})
    for path in ("/_cat/indices", "/_cat/nodes"):
        response = get("http://" + host + ":9200" + path)
        if response and response.ok:
            add(findings, "HIGH", "Unauthenticated Elasticsearch endpoint", f"GET {path} returned HTTP {response.status_code}", "Require authentication and restrict Elasticsearch network exposure.", "EXPLOIT")
            proofs.append({"service": "Elasticsearch", "evidence": redact(response.text)})
    bundles: set[str] = set()
    root = get(base)
    if root:
        bundles.update(urllib.parse.urljoin(base, src) for src in re.findall(r"(?:src|href)=['\"]([^'\"]+\.js(?:\?[^'\"]*)?)", root.text, re.I))
    for url in sorted(bundles)[:50]:
        response = get(url)
        if not response:
            continue
        for label, pattern in SECRET_PATTERNS.items():
            if re.search(pattern, response.text, re.I):
                add(findings, "CRIT" if "private key" in label.lower() else "HIGH", f"Potential {label} in JavaScript bundle", f"Bundle {url} matched {label}; value redacted", "Revoke and rotate the exposed credential, remove it from client-side code, and use server-side secret storage.", "EXPLOIT")
                proofs.append({"bundle": url, "match": label, "evidence": "match present; value redacted"})
    return proofs


def severity_key(f: dict[str, str]) -> tuple[int, str]:
    return ({"CRIT": 0, "HIGH": 1, "MED": 2, "LOW": 3}.get(f["severity"], 4), f["title"])


def write_reports(target: str, data: dict[str, Any], findings: list[dict[str, str]]) -> None:
    findings.sort(key=severity_key)
    report = {"moneyrecon_version": VERSION, "target": target, "generated_at": now(), "findings": findings, "data": data}
    lines = [f"# MoneyRecon report — `{target}`", "", f"Generated: `{report['generated_at']}`", "", "## Findings"]
    if not findings:
        lines.append("No findings were recorded by the enabled phases.")
    for i, f in enumerate(findings, 1):
        lines += [f"### {i}. [{f['severity']}] {f['title']}", f"- Phase: `{f['phase']}`", f"- Evidence: `{f['evidence'].replace('`', '\\`')}`", f"- Remediation: {f['remediation']}", ""]
    lines += ["## Recon and scan data", "", "```json", json.dumps(data, indent=2, default=str), "```", ""]
    Path("report.md").write_text("\n".join(lines), encoding="utf-8")
    body = "<h1>MoneyRecon report — <code>" + html.escape(target) + "</code></h1><p>Generated: <code>" + html.escape(report["generated_at"]) + "</code></p><h2>Findings</h2>"
    if not findings:
        body += "<p>No findings were recorded by the enabled phases.</p>"
    for f in findings:
        body += "<article><h3><span class='" + f["severity"].lower() + "'>[" + f["severity"] + "]</span> " + html.escape(f["title"]) + "</h3><p><b>Phase:</b> " + html.escape(f["phase"]) + "</p><p><b>Evidence:</b> <code>" + html.escape(f["evidence"]) + "</code></p><p><b>Remediation:</b> " + html.escape(f["remediation"]) + "</p></article>"
    body += "<h2>Recon and scan data</h2><pre>" + html.escape(json.dumps(data, indent=2, default=str)) + "</pre>"
    Path("report.html").write_text("<!doctype html><meta charset='utf-8'><title>MoneyRecon report</title><style>body{font:16px system-ui;max-width:1000px;margin:2rem auto;padding:0 1rem}article{border:1px solid #ddd;padding:1rem;margin:1rem 0}.crit{color:#a00}.high{color:#c50}.med{color:#a70}.low{color:#777}code{white-space:pre-wrap}</style>" + body, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Non-invasive black-box web security auditor")
    parser.add_argument("target", nargs="?", help="domain or IPv4 address")
    parser.add_argument("-t", "--target", dest="target_option", help="domain or IPv4 address")
    parser.add_argument("--ports-only", "--connect-only", dest="ports_only", action="store_true", help="run only TCP connect scan and report")
    parser.add_argument("--no-exploit", action="store_true", help="skip safe proof-of-concept checks")
    args = parser.parse_args()
    target_arg = args.target_option or args.target
    if not target_arg:
        print("need a target", file=sys.stderr)
        return 1
    try:
        global requests
        try:
            import requests
        except ImportError:
            print("MoneyRecon requires the 'requests' package. Install it with: pip install requests", file=sys.stderr)
            return 1
        requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
        target, base = normalize_target(target_arg)
    except KeyboardInterrupt:
        print("\ninterrupted; exiting cleanly", file=sys.stderr)
        return 130
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        findings: list[dict[str, str]] = []
        data: dict[str, Any] = {}
        data["recon"] = phase_recon(target, base, findings)
        data["scan"] = phase_scan(target, findings)
        if args.ports_only:
            print("--connect-only set; skipping VULN and EXPLOIT")
            print("[REPORT]")
            write_reports(target, data, findings)
            print(f"Wrote report.md and report.html ({len(findings)} finding(s))")
            return 0
        paths, _ = phase_vuln(base, findings)
        data["vuln"] = {"path_results": paths}
        if args.no_exploit:
            print("--no-exploit set; skipping safe EXPLOIT proofs")
            data["exploit"] = {"skipped": True}
        else:
            data["exploit"] = {"proofs": phase_exploit(base, target, paths, findings)}
        print("[5/5] REPORT")
        write_reports(target, data, findings)
        print(f"Wrote report.md and report.html ({len(findings)} finding(s))")
        return 0
    except KeyboardInterrupt:
        print("\ninterrupted; exiting cleanly", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
