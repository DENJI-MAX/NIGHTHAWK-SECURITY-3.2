<div align="center">

# NIGHTHAWK-X

### WEB SECURITY ASSESSMENT PLATFORM

**A lightweight, multilingual, detection-only web security assessment platform. Every finding connects observed evidence, attacker impact, and practical remediation.**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-black?style=flat-square&logo=flask)](https://flask.palletsprojects.com/)
[![Version](https://img.shields.io/badge/Version-3.2.0-C47A43?style=flat-square)](https://github.com/DENJI-MAX/NIGHTHAWK-SECURITY-3.2)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)

**OBSERVE · ANALYZE · EXPLAIN · REMEDIATE**

[Overview](#overview) · [Features](#features) · [Screenshots](#screenshots) · [Installation](#installation) · [CLI](#command-line-interface) · [Safety](#security-and-responsible-use)

</div>

---

## Overview

NIGHTHAWK-X is a Python-based web security assessment platform for identifying observable security configuration weaknesses on websites you own or are explicitly authorized to assess.

Version **3.2.0** combines a Flask dashboard and command-line interface (CLI), using a shared assessment engine. It is designed for low-impact, detection-only checks. It does not attempt to exploit discovered issues.

### At a glance

- **15 assessment check modules** covering transport security, headers, cookies, HTML, JavaScript libraries, secrets exposure, DNS, subdomains, and more.
- **Passive** and **Safe Active** assessment profiles.
- **71 sensitive-path checks** with content-signature verification.
- **DNS-only subdomain inventory** with exposure and dangling-CNAME hints.
- **Finding explanations** with observed evidence, impact context, remediation guidance, and CWE/OWASP references.
- **Three report formats:** standalone HTML, JSON, and Markdown.
- **Four dashboard languages:** English, Persian (RTL), Russian, and Chinese.
- **Local report history** using SQLite and JSON files.

> NIGHTHAWK-X is a detection and assessment tool, not an exploitation framework. It does not perform brute force, submit forms, execute exploit payloads, or intentionally change target data.

## Features

| Area | What it checks |
|---|---|
| Transport & TLS | Certificate validity and expiry, TLS versions and cipher posture, HTTPS and HSTS |
| Security headers | CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP/COEP and related headers |
| Header analysis | Risky header values, CSP hardening opportunities, cache policy signals |
| CORS | Observable cross-origin policy issues using a limited safe-active check |
| Cookies | Secure, HttpOnly and SameSite attributes; session identifier quality hints |
| Technology fingerprinting | Server, framework, CMS and library indicators exposed by responses |
| HTML audit | Forms, mixed content, third-party scripts, SRI, comments and internal-address disclosures |
| JavaScript libraries | Detected library names, versions and known version-risk hints |
| Secret-pattern detection | Potential exposed key or credential patterns, with report evidence redacted |
| Well-known resources | robots.txt, security.txt, sitemap and selected standard discovery resources |
| DNS email security | SPF, DMARC, CAA and MX records |
| Subdomain inventory | DNS lookups for common names and dangling-CNAME risk hints |
| HTTP methods | Limited OPTIONS-based method disclosure check |
| Sensitive paths | 71 read-only paths checked with response-signature verification |
| Crawler | Limited same-host crawl for selected page-level disclosures |

### Assessment profiles

**Passive**

A low-impact profile focused on the primary page, TLS information, DNS records and selected public metadata.

**Safe Active**

Adds limited same-host crawling and read-only GET/OPTIONS checks for selected paths and configuration signals. It does not submit forms or perform state-changing actions.

The number of requests can vary by target and the checks that are applicable.

## Screenshots

### Dashboard
![NIGHTHAWK-X dashboard](dashboard.png)

### Assessment results
![NIGHTHAWK-X scan results](scan-results.png)

### Finding analysis
![Finding attack-path analysis](attack-analysis.png)

### Standalone HTML report
![Standalone HTML report](html-report.png)

### Persian interface (RTL)
![Persian RTL dashboard](persian-rtl.png)

## How findings are presented

Each finding is intended to help a site owner understand and address an observed issue. Depending on the check, a finding can include:

1. **Title and severity** to summarize the issue.
2. **Evidence** describing the response or configuration that was observed.
3. **Impact context** explaining why the condition may matter.
4. **Remediation** with practical defensive guidance.
5. **References** such as relevant CWE and OWASP categories.

Findings are indicators for investigation, not proof that a site has been compromised.

## Project structure

The repository currently keeps its Python modules and dashboard assets in the project root:

```text
NIGHTHAWK-SECURITY-3.2/
├── app.py                 # Flask dashboard and API
├── cli.py                 # Command-line interface
├── engine.py              # Shared assessment orchestration
├── config.py              # Application configuration and version
├── scope.py               # Target and scope validation
├── http_client.py         # Controlled HTTP request layer
├── minidns.py             # DNS resolver
├── transport.py           # TLS and transport checks
├── headers.py             # Security headers and CORS checks
├── headers_extra.py       # Header value analysis
├── cookies.py             # Cookie checks
├── fingerprint.py         # Technology fingerprinting
├── html_audit.py          # HTML and form inspection
├── js_libraries.py        # JavaScript library inventory
├── secrets_scan.py        # Redacted secret-pattern checks
├── wellknown.py           # Well-known resource checks
├── wellknown_ext.py       # Extended well-known checks
├── dns_records.py         # DNS email-security checks
├── subdomains.py          # DNS-only subdomain inventory
├── http_methods.py        # HTTP method disclosure check
├── disclosure.py          # Sensitive-path checks
├── crawler.py             # Limited same-host crawler
├── finding.py             # Finding representation
├── report.py              # HTML and Markdown report rendering
├── storage.py             # SQLite and JSON persistence
├── index.html              # Dashboard page
├── app.js                  # Dashboard behavior and translations
├── style.css               # Dashboard styling
├── requirements.txt        # Runtime dependencies
├── pyproject.toml           # Python project metadata
├── test_scope.py            # Scope validation tests
├── dashboard.png            # Dashboard screenshot
├── scan-results.png         # Results screenshot
├── attack-analysis.png      # Finding analysis screenshot
├── html-report.png          # HTML report screenshot
├── persian-rtl.png          # Persian dashboard screenshot
├── installation.md          # Installation notes
├── architecture.md          # Architecture notes
├── modules.md               # Module reference
├── checks.md                # Check catalog
├── safety.md                # Safety guidelines
└── LICENSE
```

## Installation

### Requirements

- Python **3.11 or newer**
- pip
- Windows 10/11 or Linux
- Internet access to install the Python dependencies

### 1. Clone this repository

```bash
git clone https://github.com/DENJI-MAX/NIGHTHAWK-SECURITY-3.2.git
cd NIGHTHAWK-SECURITY-3.2
```

### 2. Create and activate a virtual environment

**Windows PowerShell**

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The runtime dependencies are Flask, Requests, and Beautiful Soup. The DNS resolver uses Python's standard library.

### 4. Start the dashboard

```bash
python app.py
```

Then open:

[`http://127.0.0.1:5000`](http://127.0.0.1:5000)

Only run the dashboard in an environment you trust. The default configuration is intended for local use.

## Command-line interface

The CLI requires an explicit authorization confirmation.

**Passive assessment**

```bash
python cli.py https://example.com --confirm-authorized
```

**Safe Active assessment**

```bash
python cli.py https://example.com --profile safe-active --confirm-authorized
```

**Export reports**

```bash
python cli.py https://example.com --confirm-authorized \
  --html report.html \
  --json report.json \
  --md report.md
```

Replace `example.com` with a website you own or have explicit permission to assess. Do not scan systems without authorization.

## Reports and local data

- Assessment history is stored locally in SQLite.
- Full assessment data is stored as JSON report files.
- The dashboard and CLI can produce standalone HTML, JSON, and Markdown reports.

Reports may contain information about the assessed website. Review them before sharing and store them appropriately.

## Security and responsible use

NIGHTHAWK-X is intended for authorized defensive assessment and security education.

Built-in safeguards include:

- An explicit authorization confirmation in the dashboard and CLI.
- Validation that rejects private, loopback, link-local, reserved, and multicast destinations.
- Restricted HTTP/HTTPS destination ports.
- Redirects are not automatically followed.
- Forms are inspected but never submitted.
- No brute force, credential harvesting, exploit payload execution, or destructive testing.
- Bounded response reads and assessment time limits.
- Redaction of detected secret-like values in evidence.
- DNS-only subdomain lookups; the subdomain inventory does not initiate HTTP scans against discovered names.

**Important limitation:** no automated scanner can guarantee that a website is secure. DNS and network behavior can also change between validation and connection. Treat results as leads for manual review, not as a certification.

Read the [Safety Guidelines](safety.md) before running an assessment.

## Testing

Run the scope validation tests with:

```bash
python -m unittest test_scope -v
```

## Documentation

| Document | Description |
|---|---|
| [Installation](installation.md) | Setup and launch instructions |
| [Architecture](architecture.md) | Assessment engine and request flow |
| [Modules](modules.md) | Implemented modules |
| [Checks reference](checks.md) | Check categories and references |
| [Safety guidelines](safety.md) | Responsible-use rules |
| [Plugin notes](plugins.md) | Plugin-related project notes |

## Roadmap

Potential future directions:

- Read-only API/OpenAPI assessment
- GraphQL surface inventory
- CVE/CWE intelligence integration
- Assessment scheduling and result comparison
- SARIF export
- Extensible check/plugin framework

These are roadmap ideas, not promises of currently available functionality.

## License

NIGHTHAWK-X is distributed under the MIT License. See [LICENSE](LICENSE).

---

<div align="center">

### NIGHTHAWK-X 3.2.0

**Engineered for visibility. Built for responsible assessment.**

<sub>© NIGHTHAWK-X · Open Source Security Assessment Project</sub>

</div>
