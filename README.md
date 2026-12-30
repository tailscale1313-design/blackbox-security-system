# Blackbox Security System

Blackbox Security System (MoneyRecon v1.0.0) is a single-file Python 3 CLI for non-invasive black-box web security auditing.

Blackbox Security System does not install an agent on the target, does not require root, does not require an API key, and does not modify the target. It only issues ordinary HTTP requests and a connect-mode port scan—the same traffic a browser and a normal visitor generate. It is suitable for auditing sites you own or have written permission to test.

## Requirements

- Python 3.9 or newer
- The `requests` package
- Optional local tools: `nmap`, `whois`, and `dig`/`nslookup`
- Termux on Android aarch64 is supported; for example: `pkg install python nmap dnsutils whois`

## Install

```sh
pip install requests
chmod +x money.py
```

## Usage

The tool accepts exactly one target positional argument, plus the documented flags:

```sh
python3 money.py example.com
python3 money.py example.com --ports-only
python3 money.py example.com --no-exploit
```

Example progress output:

```text
[1/5] RECON
[2/5] SCAN
[3/5] VULN
[4/5] EXPLOIT (safe proofs only)
[5/5] REPORT
Wrote report.md and report.html (0 finding(s))
```

The default run writes `report.md` and `report.html` in the current directory. `--ports-only` performs only RECON and SCAN and skips report generation. `--no-exploit` performs RECON, SCAN, VULN, and REPORT but skips safe proof checks.

## How to read severity

- **CRIT** — direct evidence of a highly damaging exposure, such as an unauthenticated secret or private key.
- **HIGH** — a sensitive resource or service is exposed and could materially increase compromise risk.
- **MED** — a meaningful security control is missing or a potentially sensitive endpoint is reachable.
- **LOW** — informational exposure or an open service that should generally be restricted.

Findings are sorted CRIT, HIGH, MED, LOW. Evidence is bounded and known credential-like values are redacted in reports.

## Legal note

Only scan systems you own or have explicit written permission to test. Unauthorized scanning, accessing exposed data, or using discovered credentials may be illegal. This tool performs no brute force and no writes, but even ordinary requests and connect scans can trigger alerts or affect a service. You are responsible for authorization, rate limits, and interpreting results.

## License

MIT License. See [LICENSE](LICENSE).
