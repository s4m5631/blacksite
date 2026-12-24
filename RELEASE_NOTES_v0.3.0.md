# BLACKSITE v0.3.0: Nmap integration

Adds an optional, tightly guarded **Nmap** scan to Vulnerability Intelligence.

- Service and version detection plus **7 safe scripts only** (`banner`, `http-title`, `http-methods`, `http-server-header`, `ssl-cert`, `sslv2`, `ssh-hostkey`)
- Always plain TCP connects (`-sT -Pn -n`); no raw packets, OS detection, UDP, or `vuln`/`exploit`/`intrusive`/`brute`/`dos`/`auth` scripts
- Private/loopback ranges inside your registered scope only; workspace rate limit becomes `--max-rate`
- Nmap is **killed** on emergency stop, scope removal or a time limit (tested with the real binary, plus a mutation test proving the check can fail)
- Results become normal assets, services and findings with the Nmap output as evidence. BLACKSITE does not match CVEs: compare versions with advisories yourself
- `vulnerabilities nmap` CLI command and a UI panel; the Nmap panel explains when Nmap is not installed (`brew install nmap`)

## Verification
223 backend/CLI tests (SQLite), 219 on PostgreSQL 16, 76 real-browser checks, bandit clean, npm audit clean.

## Read before use
- One documented `pip-audit` finding: Pillow CVE-2026-137940 (ImageMath crash on crafted TIFF, no fixed release available). Not reachable in BLACKSITE; uploads are decoded as PNG only.
- Docker images still have not been built by the author (the image now also installs nmap).
- Live internet DNS/crt.sh and Firefox/Safari remain untested. See `docs/KNOWN_LIMITATIONS.md`.

Only scan systems you own or are authorised in writing to test.
