# BLACKSITE v0.3.0 — Guarded Nmap Integration

**Release date:** 23 December 2026

BLACKSITE v0.3.0 adds optional, tightly constrained Nmap service and version detection to the scope-first assessment workflow.

## Highlights

- **Guarded Nmap integration:** service/version detection through TCP connect mode, with seven allow-listed safe scripts.
- **Scope enforcement:** BLACKSITE performs its own guarded discovery first; Nmap is limited to registered private/loopback lab ranges.
- **Emergency-stop handling:** Nmap is terminated when the emergency stop is engaged, scope is removed, or the wall-clock limit is reached.
- **Evidence-backed results:** XML output is parsed with `defusedxml`; findings include identified versions, cleartext services and SSLv2.
- **CLI and UI:** use `blacksite vulnerabilities nmap` or the Nmap panel on the Vulnerabilities page.
- **Simulation preview:** simulation mode displays the planned command line without sending traffic.

## Verification recorded for this release

- 14 Nmap tests using the real Nmap binary, including process-termination checks.
- 76 browser checks.
- The full project test and environment limitations are documented in [Testing](docs/TESTING.md) and [Known limitations](docs/KNOWN_LIMITATIONS.md).

## Important limitations

- BLACKSITE does **not** perform CVE matching.
- Docker images were not built in the reported environment.
- Live internet DNS and crt.sh were not queried.
- Firefox and Safari were not tested.

## Upgrade

Follow the [Installation guide](docs/INSTALL.md) for setup and configuration. Review [SECURITY.md](SECURITY.md) and use the project only on systems you own or have explicit written permission to assess.

**Full changelog:** [CHANGELOG.md](CHANGELOG.md)  
**Source:** [v0.3.0 tag](https://github.com/s4m5631/blacksite/tree/v0.3.0)  
**License:** MIT
