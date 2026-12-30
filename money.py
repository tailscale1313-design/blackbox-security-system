#!/usr/bin/env python3
"""Blackbox Security System: authorized TCP connect-scan auditor."""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import html
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
from pathlib import Path
from typing import Any

VERSION = "1.1.0"
USER_AGENT = "BlackboxSecuritySystem/1.1"
TIMEOUT = 12
MONEY_PORTS = [21, 22, 25, 80, 443, 3000, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017]
BANNER_PORTS = {21: "FTP", 22: "SSH", 25: "SMTP", 3306: "MySQL", 6379: "Redis", 11211: "Memcached", 27017: "MongoDB"}


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def run_cmd(args: list[str], timeout: int = TIMEOUT) -> str:
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        return (result.stdout or result.stderr or "").strip()
    except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
        return f"unavailable: {exc}"


def normalize_target(value: str) -> str:
    value = value.strip()
    if "://" in value:
        value = value.split("://", 1)[1].split("/", 1)[0]
    value = value.rstrip(".")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", value) or value.startswith(".") or value.endswith("."):
        raise ValueError("target must be a domain or IPv4 address")
    try:
        socket.gethostbyname(value)
    except socket.gaierror as exc:
        raise ValueError(f"target does not resolve: {value}") from exc
    return value


def scan_port(host: str, port: int) -> tuple[int, bool]:
    try:
        with socket.create_connection((host, port), timeout=4):
            return port, True
    except OSError:
        return port, False


def banner(host: str, port: int) -> str:
    """Read a bounded greeting only after a successful TCP connect."""
    try:
        with socket.create_connection((host, port), timeout=4) as sock:
            sock.settimeout(2)
            if port == 6379:
                sock.sendall(b"PING\r\n")
            elif port == 11211:
                sock.sendall(b"version\r\n")
            elif port in (21, 22, 25, 3306):
                return sock.recv(256).decode("utf-8", "replace")[:256]
            else:
                return "connect succeeded; no probe payload sent"
            return sock.recv(256).decode("utf-8", "replace")[:256]
    except OSError as exc:
        return f"banner unavailable: {exc}"


def tls_summary(host: str) -> dict[str, Any]:
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                return {"issuer": cert.get("issuer"), "notAfter": cert.get("notAfter"), "subject": cert.get("subject")}
    except (OSError, ssl.SSLError) as exc:
        return {"error": str(exc)}


def finding(severity: str, title: str, evidence: str, remediation: str) -> dict[str, str]:
    return {"severity": severity, "title": title, "evidence": evidence[:500], "remediation": remediation, "phase": "SCAN"}


def scan(target: str) -> tuple[dict[str, Any], list[dict[str, str]]]:
    print("[1/2] RECON")
    data: dict[str, Any] = {"target": target, "timestamp": now()}
    data["resolved_addresses"] = sorted({item[4][0] for item in socket.getaddrinfo(target, None, socket.AF_INET)})
    data["tls_443"] = tls_summary(target)
    if shutil.which("whois"):
        data["whois_summary"] = run_cmd(["whois", target])[:2000]
    else:
        data["whois_summary"] = "whois unavailable"

    print("[2/2] CONNECT SCAN")
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda port: scan_port(target, port), MONEY_PORTS))
    open_ports = [port for port, is_open in results if is_open]
    data["ports"] = MONEY_PORTS
    data["open_ports"] = open_ports
    data["banners"] = {str(port): banner(target, port) for port in open_ports if port in BANNER_PORTS}
    findings: list[dict[str, str]] = []
    for port in open_ports:
        service = BANNER_PORTS.get(port, "TCP service")
        severity = "LOW" if port in (80, 443) else "MED"
        findings.append(finding(severity, f"Open {service} port {port}", f"TCP connect succeeded on {target}:{port}", "Restrict exposure with a firewall and require authentication where applicable."))
    return data, findings


def write_reports(target: str, data: dict[str, Any], findings: list[dict[str, str]]) -> None:
    findings.sort(key=lambda item: ({"CRIT": 0, "HIGH": 1, "MED": 2, "LOW": 3}[item["severity"]], item["title"]))
    lines = [f"# Blackbox Security System report — `{target}`", "", f"Generated: `{now()}`", "", "Scope: TCP connect scan only; no HTTP path probes, exploit attempts, brute force, or writes.", "", "## Findings"]
    if not findings:
        lines.append("No open money-relevant ports were observed.")
    for index, item in enumerate(findings, 1):
        lines += [f"### {index}. [{item['severity']}] {item['title']}", f"- Evidence: `{item['evidence']}`", f"- Remediation: {item['remediation']}", ""]
    lines += ["## Scan data", "", "```json", json.dumps(data, indent=2, default=str), "```", ""]
    Path("report.md").write_text("\n".join(lines), encoding="utf-8")
    body = "<h1>Blackbox Security System report — <code>" + html.escape(target) + "</code></h1><p>TCP connect scan only; no HTTP path probes, exploit attempts, brute force, or writes.</p><h2>Findings</h2>"
    for item in findings:
        body += "<article><h3>[" + item["severity"] + "] " + html.escape(item["title"]) + "</h3><p><b>Evidence:</b> <code>" + html.escape(item["evidence"]) + "</code></p><p><b>Remediation:</b> " + html.escape(item["remediation"]) + "</p></article>"
    body += "<h2>Scan data</h2><pre>" + html.escape(json.dumps(data, indent=2, default=str)) + "</pre>"
    Path("report.html").write_text("<!doctype html><meta charset='utf-8'><title>Blackbox Security System report</title><style>body{font:16px system-ui;max-width:1000px;margin:2rem auto;padding:0 1rem}article{border:1px solid #ddd;padding:1rem;margin:1rem 0}code{white-space:pre-wrap}</style>" + body, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Authorized black-box TCP connect-scan auditor")
    parser.add_argument("target", help="domain or IPv4 address")
    parser.add_argument("--ports-only", action="store_true", help="compatibility flag; connect scanning is always the only active scope")
    parser.add_argument("--no-exploit", action="store_true", help="compatibility flag; exploit checks are not implemented")
    args = parser.parse_args()
    try:
        target = normalize_target(args.target)
        data, findings = scan(target)
        write_reports(target, data, findings)
    except (ValueError, socket.gaierror, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote report.md and report.html ({len(findings)} finding(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
