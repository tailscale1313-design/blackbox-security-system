# Blackbox Security System

Blackbox Security System (MoneyRecon v1.1.0) is a single-file Python 3 CLI for authorized, black-box TCP connect scanning.

It is non-invasive: it does not install an agent, require root, require an API key, brute-force, send exploit payloads, probe application paths, or modify the target. It resolves the target, gathers limited certificate/WHOIS context when available, performs a bounded TCP connect scan against money-relevant ports, reads only small service greetings after a successful connection, and writes local Markdown and HTML reports. Use it only on systems you own or have written permission to test.

## Requirements

- Python 3.9 or newer
- Optional local tool: `whois`
- Termux on Android aarch64 is supported

## Install

```sh
pkg install python whois
git clone https://github.com/tailscale1313-design/blackbox-security-system.git
cd blackbox-security-system
chmod +x money.py
```

No `requests` package or API key is required.

## Usage

```sh
python3 money.py example.com
python3 money.py 203.0.113.10
```

The compatibility flags `--ports-only` and `--no-exploit` are accepted, but the settled v1.1.0 scope is always connect-scan-only:

```sh
python3 money.py example.com --ports-only
```

Example output:

```text
[1/2] RECON
[2/2] CONNECT SCAN
Wrote report.md and report.html (2 finding(s))
```

## Scan scope

The scan covers ports 21, 22, 25, 80, 443, 3000, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, and 27017. It uses TCP connect mode only. Redis and Memcached greetings are bounded service checks after connection; no write command is sent and no authentication is bypassed.

## Reports and severity

Reports are written locally as `report.md` and `report.html`, sorted CRIT, HIGH, MED, LOW. Open money-relevant services are normally LOW for HTTP/HTTPS and MED for other services. Evidence is limited to connection status and bounded greeting text. Generated reports are ignored by Git.

## Legal note

Only scan systems you own or have explicit written permission to test. Even connect scans can trigger alerts or affect a service. Respect authorization, rate limits, and the target owner’s rules. You are responsible for interpreting results.

## License

MIT License. See [LICENSE](LICENSE).
