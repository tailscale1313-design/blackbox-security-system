# Blackbox Security System

Blackbox Security System (MoneyRecon v1.1.0) is a single-file Python 3 CLI for authorized, black-box web security auditing.

It does not install an agent, require root, require an API key, brute-force, log in, upload files, or modify the target. It is suitable only for sites you own or have explicit written permission to test.

## SCOPE

Both operating scopes are black-box and non-invasive. Neither mode writes to the target.

| Scope | Behavior | Target verbs / socket activity | Report |
| --- | --- | --- | --- |
| Default | All five phases: RECON, SCAN, VULN, EXPLOIT (safe proofs only), REPORT | GET and HEAD only; Redis `PING`/`INFO` and MongoDB `listDatabases` are read-only socket probes | `report.md` and `report.html` |
| `--connect-only` / `--ports-only` | RECON, TCP connect SCAN, REPORT; stops before VULN and EXPLOIT | TCP connect scan plus bounded read-only banner checks; no target writes | `report.md` and `report.html` |

For web traffic, the tool never sends POST, PUT, or DELETE requests, never attempts a login, never uploads a file, never brute-forces credentials, and never writes to the target. The Redis `PING`/`INFO` checks and MongoDB `listDatabases` check are read-only socket probes performed only as safe proof-of-concept checks; they do not change target state.

The default run executes all five ordered phases: RECON, SCAN, VULN, EXPLOIT (safe proofs only), and REPORT. `--connect-only` is an alias of `--ports-only`; it executes RECON and the TCP connect scan, then writes both reports without running VULN or EXPLOIT.

## Requirements

- Python 3.9 or newer
- `requests`
- Optional local tools: `nmap`, `whois`, and `dig`/`nslookup`
- Termux on Android aarch64 is supported

## Install

```sh
pkg install python nmap dnsutils whois
pip install requests
git clone https://github.com/tailscale1313-design/blackbox-security-system.git
cd blackbox-security-system
chmod +x money.py
```

## Usage

```sh
python3 money.py example.com
python3 money.py example.com --connect-only
python3 money.py example.com --ports-only
python3 money.py example.com --no-exploit
```

Example output:

```text
[1/5] RECON
[2/5] SCAN
[3/5] VULN
[4/5] EXPLOIT (safe proofs only)
[5/5] REPORT
Wrote report.md and report.html (13 finding(s))
```

## Findings and reports

The tool writes `report.md` and `report.html` locally. Findings are sorted CRIT, HIGH, MED, LOW. Each finding carries a bounded evidence snippet and a one-line remediation. Known credential-like values are redacted in evidence. Generated reports are ignored by Git.

## Legal note

Only scan systems you own or have explicit written permission to test. Even ordinary GET/HEAD requests and TCP connects can trigger alerts or affect a service. Respect authorization, rate limits, and the target owner’s rules. You are responsible for interpreting results.

## License

MIT License. See [LICENSE](LICENSE).
