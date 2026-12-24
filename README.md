<!--
  BLACKSITE README
  Visual identity: charcoal / deep teal / mint.
  Keep claims aligned with docs/KNOWN_LIMITATIONS.md and the tested project state.
-->

<p align="center">
  <img src="docs/assets/blacksite-banner.svg" alt="BLACKSITE — authorised security assessment platform" width="100%">
</p>

<p align="center">
  <a href="https://github.com/s4m5631/blacksite/releases"><img src="https://img.shields.io/github/v/release/s4m5631/blacksite?style=flat-square&color=00b887&label=release" alt="Latest release"></a>
  <a href="https://github.com/s4m5631/blacksite/blob/main/LICENSE"><img src="https://img.shields.io/github/license/s4m5631/blacksite?style=flat-square&color=00b887" alt="MIT license"></a>
  <a href="https://github.com/s4m5631/blacksite/stargazers"><img src="https://img.shields.io/github/stars/s4m5631/blacksite?style=flat-square&color=00b887" alt="GitHub stars"></a>
  <a href="https://github.com/s4m5631/blacksite/issues"><img src="https://img.shields.io/github/issues/s4m5631/blacksite?style=flat-square&color=00b887" alt="Issues"></a>
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12">
  <img src="https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black" alt="React 18">
  <img src="https://img.shields.io/badge/TypeScript-Strict-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript strict">
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#capabilities">Capabilities</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#safety-model">Safety model</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#documentation">Documentation</a>
</p>

<p align="center">
  <a href="https://readme-typing-svg.demolab.com"><img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=500&size=16&pause=1100&color=61E8C5&center=true&vCenter=true&width=720&lines=Scope-first+security+assessment.;Evidence-backed+findings+and+attack+paths.;Simulation+by+default.+Explicit+authorisation." alt="Scope-first security assessment; evidence-backed findings and attack paths; simulation by default"></a>
</p>

# BLACKSITE

**An authorised cyber-intelligence and security assessment platform, built scope-first.**

BLACKSITE brings public-domain intelligence, lab infrastructure assessment, evidence-backed findings, a controlled research lab, attack-path visualisation and PDF reporting into one workspace.

> [!IMPORTANT]
> **Authorised use only.** Use BLACKSITE only on systems you own or have explicit written permission to assess. Scans start in simulation mode. Active checks are constrained by the application's scope and safety controls. Read [SECURITY.md](SECURITY.md) before use.

## Overview

BLACKSITE is designed around a simple principle: **scope before activity, evidence before conclusions**. Assessments are organised into workspaces; findings retain supporting evidence and remediation guidance; and the platform records operations in an audit log.

The project includes a FastAPI backend, React interface and CLI that share the same application modules.

## Capabilities

| Area | What it provides |
|---|---|
| **Command Center** | Workspace overview, assessment activity, assets, findings, risk distribution and system health. |
| **Digital Intelligence** | DNS records, SPF/DMARC/CAA/NS analysis, certificate-transparency names, reverse DNS, passive technology clues and TLS metadata. |
| **Infrastructure Recon** | Host discovery and service identification using TCP connections within registered private/loopback ranges; asset categorisation and topology. |
| **Vulnerability Intelligence** | Evidence-backed checks for security headers, cookies, CORS, HTTP methods, exposed files, directory listing and TLS configuration. |
| **Guarded Nmap integration** | Optional service/version detection with a restricted safe-script selection and lab-range constraints. BLACKSITE does **not** perform CVE matching. |
| **Exploit Research Lab** | A deliberately vulnerable local application and patched twin, using fake data, for controlled learning and comparison. |
| **Attack Path Intelligence** | Cytoscape graph connecting assets, services, findings and identities; edges distinguish verified from potential relationships and retain evidence. |
| **Reporting** | PDF reports with scope, methodology, assets, findings, evidence, remediation and attack-path context. Sample-data reports are watermarked. |
| **CLI** | Typer-based command-line interface using the same application code as the API. |

## Screenshots

The screenshots below are from the repository. Items marked **sample** show the clearly labelled demo workspace; they are not represented as live scan output.

| Command Center | Scope management |
|:--:|:--:|
| ![Command Center](docs/screenshots/02-command-center.png) | ![Scope management](docs/screenshots/04-scope-management.png) |

| Digital Intelligence · sample | Infrastructure Recon · live local test |
|:--:|:--:|
| ![Digital Intelligence](docs/screenshots/06-intelligence.png) | ![Infrastructure Recon](docs/screenshots/07-recon.png) |

| Vulnerability findings · live local test | Exploit Research Lab · local |
|:--:|:--:|
| ![Vulnerability findings](docs/screenshots/08-vulnerabilities.png) | ![Exploit Research Lab](docs/screenshots/09-exploit-lab.png) |

| Attack paths · sample | PDF reports · sample |
|:--:|:--:|
| ![Attack paths](docs/screenshots/10-attack-paths.png) | ![PDF reports](docs/screenshots/11-reports.png) |

| Audit log | Responsive mobile interface |
|:--:|:--:|
| ![Audit log](docs/screenshots/05-audit-log.png) | ![Mobile command center](docs/screenshots/12-mobile-command-center.png) |

More screenshots: [Login](docs/screenshots/01-login.png) · [Workspaces](docs/screenshots/03-workspaces.png).

## Safety model

Safety is part of the application design, not a usage footnote.

- **Scope-first workflow:** targets require an authorisation note and explicit confirmation.
- **Simulation by default:** simulation mode previews a plan without sending traffic or storing scan results.
- **Runtime scope checks:** scope, emergency-stop state and workspace rate limits are checked during operations.
- **Connection safeguards:** DNS resolution is validated and connections are pinned to the validated address.
- **Constrained active checks:** port scanning, Nmap and input testing are restricted to private/loopback lab ranges.
- **Restricted Nmap scripts:** intrusive, exploit, brute-force, denial-of-service and related script categories are not selectable.
- **Auditability:** operations are recorded in a hash-chained audit log.

No tool can guarantee safety in every environment. Review the code, configure the workspace carefully and use isolated systems you are authorised to test.

## Architecture

```mermaid
flowchart TB
    U[Operator] --> UI[React 18 + TypeScript]
    U --> CLI[Typer CLI]
    UI --> API[FastAPI]
    CLI --> CORE[Shared application modules]
    API --> CORE
    CORE --> SCOPE[Scope and runtime safety checks]
    CORE --> MOD[Assessment modules]
    MOD --> DB[(PostgreSQL 16 / SQLite dev)]
    MOD --> EVID[Evidence and findings]
    EVID --> AUDIT[Hash-chained audit log]
    EVID --> REPORT[PDF reporting]
    MOD --> LAB[Local research lab]
```

## Quick start

The quickest supported path uses Docker Compose:

```bash
./scripts/setup-env.sh
docker compose up --build -d
```

Then open **http://localhost:8080**, create the first operator account and use **Workspaces → Load sample data** to explore the interface.

For local development, PostgreSQL setup, configuration and troubleshooting, follow the complete [Installation guide](docs/INSTALL.md). For a guided first assessment, see [Usage](docs/USAGE.md).

## Verification and known limitations

The project documentation records the current test evidence:

- 223 backend/CLI tests on SQLite.
- 219 backend tests on PostgreSQL 16.
- 76 browser checks.
- Tests use local HTTP/HTTPS/DNS/certificate-transparency test services and the real Nmap binary where applicable.

**Known limitations:** Docker images were not built in the reported environment; live internet DNS and crt.sh were not queried; Firefox and Safari were not tested. See [Known limitations](docs/KNOWN_LIMITATIONS.md) and [Testing](docs/TESTING.md) for details. These figures describe the documented test run, not a guarantee of defect-free operation.

## Technology

<p>
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/FastAPI-API-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL">
  <img src="https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black" alt="React">
  <img src="https://img.shields.io/badge/TypeScript-Strict-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript">
  <img src="https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Compose">
</p>

Python 3.12 · FastAPI · SQLAlchemy 2 · Alembic · PostgreSQL 16 (SQLite for development) · dnspython · cryptography · ReportLab · bcrypt · PyJWT · Typer · Rich · React 18 · TypeScript · Tailwind CSS · Cytoscape.js · Vite · pytest · Playwright · Docker Compose · nginx.

## Documentation

| Guide | Description |
|---|---|
| [Installation](docs/INSTALL.md) | Setup, dependencies, configuration and local development. |
| [Usage](docs/USAGE.md) | Walkthrough of a first assessment. |
| [Architecture](docs/ARCHITECTURE.md) | Components, modules and data flow. |
| [Testing](docs/TESTING.md) | Test suites and verification notes. |
| [Known limitations](docs/KNOWN_LIMITATIONS.md) | Explicitly documented gaps and unverified areas. |
| [Security policy](SECURITY.md) | Responsible use and security reporting. |
| [Contributing](CONTRIBUTING.md) | Contribution workflow. |
| [Changelog](CHANGELOG.md) | Project history. |
| [MIT License](LICENSE) | License terms. |

## Repository layout

```text
backend/    FastAPI application, modules, migrations and tests
frontend/   React interface, styles and nginx configuration
cli/        Typer command-line interface
docs/       Guides, architecture notes and screenshots
tools/      Browser end-to-end and screenshot harness
scripts/    Setup and project utility scripts
```

## Releases

Current repository version: **v0.3.0**.

- [v0.3.0 — guarded Nmap integration](https://github.com/s4m5631/blacksite/releases/tag/v0.3.0)
- [v0.2.0](https://github.com/s4m5631/blacksite/releases/tag/v0.2.0)
- [v0.1.0](https://github.com/s4m5631/blacksite/releases/tag/v0.1.0)

## Contributing

Issues, bug reports and focused improvements are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and follow the responsible-use requirements in [SECURITY.md](SECURITY.md).

---

<p align="center">
  <strong>BLACKSITE</strong><br>
  <sub>Scope first. Evidence always. Authorised use only.</sub><br><br>
  <a href="https://github.com/s4m5631/blacksite/releases">Releases</a> ·
  <a href="https://github.com/s4m5631/blacksite/issues">Issues</a> ·
  <a href="https://github.com/s4m5631/blacksite/blob/main/LICENSE">MIT License</a>
</p>
