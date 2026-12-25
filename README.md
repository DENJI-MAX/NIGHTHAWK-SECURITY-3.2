<div align="center">

# NIGHTHAWK-X

### WEB SECURITY ASSESSMENT PLATFORM

**A lightweight, multilingual, detection-only security assessment engine — every finding pairs the attacker's path with the fix.**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-black?style=flat-square&logo=flask)](https://flask.palletsprojects.com/)
[![Version](https://img.shields.io/badge/Version-3.2.0-C47A43?style=flat-square)](https://github.com/DENJI-MAX/-NIGHTHAWK-X-3.0.0)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)

**OBSERVE · ANALYZE · EXPLAIN · REMEDIATE**

</div>

---

## 01 / Overview

NIGHTHAWK-X is a Python-powered web security assessment platform that provides structured, evidence-based visibility into the observable security posture of public web infrastructure.

Version 3.2.0 is the widest detection release of the 3.x engine — everything a full recon-and-analysis pass can do **without a single exploit payload**:

- **15 check modules** — all modules of 3.1 plus six new: JavaScript library & version risk inventory, hard-coded secret pattern scan (redacted evidence), header value-level analysis, HTTP methods disclosure, DNS-only subdomain inventory with dangling-CNAME takeover hints, and extended .well-known coverage.
- **71 sensitive-path exposure probes** (up from 33) with content-signature verification to suppress false positives — `.git`, `.env` variants, SSH keys, logs, Tomcat/Solr/Kibana panels, WordPress surfaces, directory listings, and more.
- **Subdomain reconnaissance via pure DNS** — 40 common names resolved, non-production exposure flagged, dangling CNAMEs against takeover-prone services reported. Zero web requests to the target for this module.
- **Attack-path analysis for every finding** — each report entry explains *how a real attacker would abuse the observed weakness* and *exactly how to fix it*, with CWE + OWASP Top-10 (2021) mappings.
- **A raw-socket DNS resolver** (no extra dependencies) for A / CNAME / TXT / MX / CAA inspection.
- **Three export formats** — standalone printable HTML report, JSON, and Markdown — from both the dashboard and the CLI.
- **A redesigned animated dashboard** — dark charcoal with orange accents, a live particle-network background, a radar sweep overlay while scanning, an animated score gauge, staggered finding reveals, four languages (English, Persian RTL, Russian, Chinese), severity chips, and one-click report downloads. A `prefers-reduced-motion` mode disables all animation for accessibility.
- **Operational safety** — a scan time budget, reachability fast-fail, and strict scope validation.

> The platform focuses on identifying observable security configuration issues. It deliberately does **not** perform exploitation, payload injection, form submission, brute force, or destructive testing.

## 02 / What the assessment covers

| Module | Checks (selection) | Findings reference |
|---|---|---|
| Transport / TLS | certificate validation & expiry horizon, protocol version, weak ciphers, HSTS coverage + max-age quality | CWE-319/324/327, OWASP A02 |
| Security headers | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, COEP | CWE-79/1021/430, OWASP A03/A05 |
| Header value analysis | weak Referrer-Policy values, `*=()` Permissions-Policy, deprecated `ALLOW-FROM`, CSP hardening directives, public cacheability | CWE-200/693/732, OWASP A05 |
| CSP deep audit | report-only mode, `unsafe-inline` / `unsafe-eval`, wildcard sources, missing `object-src` / `base-uri` | CWE-79, OWASP A03 |
| CORS posture | reflected-origin, `*` + credentials, exposed cookie headers | CWE-942, OWASP A05 |
| Cookies | per-cookie Secure / HttpOnly / SameSite audit, `SameSite=None` without Secure, **session-ID entropy estimation** | CWE-1004/330/352 |
| Technology fingerprint | server banners, version strings, CMS / framework / CDN markers in HTML and cookies | CWE-200, OWASP A06 |
| HTML audit | form action & method risks, mixed content, SRI on third-party scripts, sensitive comments, internal IPs, cache-control on form pages | CWE-311/598/353 |
| JS libraries *(new)* | library inventory + versions, documented CVE risk hints (e.g. jQuery < 3.5.0), EOL library warnings, third-party script host inventory | CWE-1104, OWASP A06 |
| Secret scan *(new)* | AWS/Stripe/GitHub/Slack/Google key patterns, private key blocks, hard-coded credentials in script, internal hostnames — evidence redacted | CWE-798/321, OWASP A02 |
| Well-known files | robots.txt sensitive-directory disclosure, security.txt, sitemap | CWE-538 |
| .well-known extension *(new)* | OIDC discovery exposure, RFC 9116 security.txt quality (Contact/Expires), change-password convention, sitemap URL inventory & privileged paths | CWE-200/1051/538 |
| DNS email security | SPF, DMARC policy, CAA issuance constraints, MX inventory | CWE-290/295, OWASP A07 |
| Subdomain recon *(new, DNS-only)* | 40 common subdomain resolutions, non-production exposure, dangling CNAME → takeover-prone service hints | CWE-350, OWASP A05 |
| HTTP methods *(safe-active, new)* | single OPTIONS → Allow disclosure, TRACE / write-method exposure | CWE-650, OWASP A05 |
| Sensitive paths *(safe-active)* | **71 probes** — `.git` (HEAD/config/index), `.env` variants, backup archives, SQL dumps, SSH keys, `.bash_history`, logs, phpinfo, actuator (root/health/env/heapdump), Tomcat/Solr/Kibana panels, WordPress surfaces, directory listings, and more — **detection only, content-signature verified** | CWE-541/548, OWASP A05/A06 |
| Crawler *(safe-active)* | same-host limited crawl (≤ 8 pages), 5xx leaks, mixed content and internal IPs on internal pages | CWE-209/200 |

### Assessment profiles

**Passive** — one page fetch, TLS handshake, DNS lookups (email records + subdomain inventory, pure DNS), robots/security.txt: roughly 4 HTTP requests total.

**Safe Active** — adds the same-host crawl, the 71 sensitive-path probes, one CORS origin observation, one OPTIONS methods query, and extended .well-known files: read-only GET/OPTIONS traffic only.

## 03 / Attack-path analysis (the point of the report)

Every finding carries five components:

```text
┌────────────────────────────────────────────────────────────┐
│ F-01  [Medium]  HSTS not enabled                           │
│ refs: CWE-319 · OWASP A02:2021                             │
│                                                            │
│ ⚔ Attack scenario — how an attacker uses this             │
│   Without HSTS, a user who types the domain makes at       │
│   least one plaintext request before the redirect. An     │
│   on-path attacker hijacks that first request and keeps    │
│   the victim on http:// for the whole session (SSL strip). │
│                                                            │
│ 🔭 Evidence observed: no Strict-Transport-Security header │
│ ✓ Remediation: send max-age=31536000; includeSubDomains   │
└────────────────────────────────────────────────────────────┘
```

The report is written for **defenders**: it describes the attacker's technique so owners understand *why* the finding matters, then gives the concrete fix.

## 04 / Dashboard

![Dashboard](screenshots/dashboard.png)

The dashboard is dark, animated and quiet: a five-item sidebar (Scan, Findings, Recon, History, About), a drifting particle-network background with a soft amber aurora, a single assessment card, and results that render inline. While the engine runs, a radar-sweep overlay ticks through the live assessment phases; when results arrive, the score gauge fills in an animated arc with a counting score and findings reveal one after another.

![Scan results with attack-path analysis](screenshots/attack-analysis.png)

Findings expand in place to show the full attack scenario, observed evidence, remediation, and CWE/OWASP references — no page reloads.

![Standalone HTML report](screenshots/html-report.png)

Reports are self-contained HTML (also JSON / Markdown) — printable, archivable, and safe to email to a client.

### Language support

Four languages ship in the dashboard: English (`en`), Persian (`fa`, full RTL), Russian (`ru`), Chinese (`zh`).

![Persian RTL dashboard](screenshots/persian-rtl.png)

## 05 / Architecture

```text
NIGHTHAWK-X/
│
├── app.py                    Flask dashboard + REST API
├── cli.py                    command-line workflow
├── config.py                 tunables (timeouts, budgets, limits)
│
├── scanner/
│   ├── engine.py             orchestrator, scoring, risk grade
│   ├── scope.py              public-target validation
│   ├── http_client.py        strict low-impact HTTP layer
│   ├── minidns.py            raw-socket DNS (A/CNAME/TXT/MX/CAA)
│   ├── storage.py            SQLite history + JSON files
│   ├── report.py             HTML / Markdown renderers
│   └── checks/
│       ├── transport.py      TLS / certificate / HSTS
│       ├── headers.py        security headers + CSP + CORS
│       ├── headers_extra.py  header value-level analysis
│       ├── cookies.py        per-cookie flags + session entropy
│       ├── fingerprint.py    technology detection
│       ├── html_audit.py    forms, mixed content, SRI, comments
│       ├── js_libraries.py   JS library inventory + risk hints
│       ├── secrets_scan.py   credential pattern scan (redacted)
│       ├── wellknown.py      robots.txt / security.txt
│       ├── wellknown_ext.py  OIDC / change-password / sitemap
│       ├── dns_records.py    SPF / DMARC / CAA / MX
│       ├── subdomains.py     DNS-only subdomain recon
│       ├── http_methods.py  OPTIONS → Allow disclosure
│       ├── disclosure.py     sensitive-path probes (71)
│       └── crawler.py        same-host limited crawl
│
├── templates/index.html      dashboard
├── static/app.js             i18n × 4 languages, rendering
├── static/style.css          dark minimal theme
│
├── data/reports/             JSON report storage
├── docs/                     architecture, safety, modules, checks
├── tests/test_scope.py       scope-validation unit tests
└── screenshots/             images used by this README
```

### Execution flow

```text
        USER
         |
   DASHBOARD / CLI
         |
  SCOPE VALIDATION ── rejects private/reserved IPs, odd ports, non-DNS targets
         |
   ASSESSMENT ENGINE ── time budget, reachability fast-fail
         |
    CHECK MODULES (15)
         |
  FINDINGS + ATTACK-PATH ANALYSIS
         |
  SQLITE + JSON / HTML / MD EXPORTS
```

## 06 / Installation

### Requirements

- Python 3.11 or newer
- pip
- Windows 10/11 or Linux
- Internet connection for dependency installation

### Step 1. Clone the repository

```bash
git clone https://github.com/DENJI-MAX/-NIGHTHAWK-X-3.0.0.git
cd NIGHTHAWK-X-3.0.0
```

### Step 2. Create a virtual environment

**Windows (PowerShell):**

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Step 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### Step 4. Launch the dashboard

```bash
python app.py
```

Open <http://127.0.0.1:5000>, pick a profile, confirm authorization, and assess.

## 07 / Command-line interface

```bash
# passive assessment
python cli.py https://example.com --confirm-authorized

# safe-active (crawl + sensitive paths + CORS observation)
python cli.py https://example.com --profile safe-active --confirm-authorized

# export every format
python cli.py https://example.com --confirm-authorized \
    --html report.html --json report.json --md report.md
```

Sample console output:

```text
NIGHTHAWK-X 3.2.0 | https://example.com | profile: safe-active
Risk: Medium | score 33/100 | grade B | 3.6s
Findings: 10 (Medium: 3 · Low: 3 · Info: 4)
  [Medium ] F-01 HSTS not enabled
  [Medium ] F-02 Missing security header: Content-Security-Policy
  ...
Checks executed: 32 | requests issued: 81
```

Replace the example target with a website you own or have explicit permission to assess.

## 08 / Data & storage

- Assessment history: `data/nighthawk.sqlite3` (SQLite)
- Full reports: `data/reports/<scan_id>.json`
- Exports: dashboard download buttons or CLI flags — HTML / JSON / Markdown

All data stays on your machine.

## 09 / Security & responsible use

NIGHTHAWK-X is developed for **authorized security assessment and defensive research**.

Safety restrictions implemented in this release:

- Explicit authorization confirmation before every assessment.
- Public-destination validation; private, loopback, link-local, reserved and multicast IPs are rejected; DNS-resolved addresses must be public.
- Only HTTP/HTTPS on ports 80/443; no query strings, fragments, or embedded credentials in targets.
- No automatic redirect following.
- No HTML form submission — forms are inventoried, never posted.
- No credential or session-cookie collection.
- No brute force, no exploit payload execution, no destructive or state-changing checks.
- Body reads are capped; requests are issued with a fixed user-agent and a scan time budget.

**Known limitation:** DNS validation and the subsequent HTTP connection are not pinned to the same resolved address, so DNS rebinding remains a theoretical concern.

An assessment result is not a guarantee that a website is secure. Findings require interpretation and validation by a human professional.

Read [Safety Guidelines](docs/safety.md) before using the platform.

## 10 / Testing

```bash
python -m unittest discover -s tests -v
```

The suite covers target scope validation (private-IP rejection, scheme/port/query restrictions, public resolution acceptance).

## 11 / Roadmap

- [ ] API security assessment (OpenAPI-driven, read-only)
- [ ] GraphQL surface inventory
- [ ] CVE/CWE intelligence feed integration
- [ ] Assessment scheduling and diffing between scans
- [ ] SARIF export
- [ ] Plugin framework for community checks

## 12 / Documentation

| Document | Description |
|---|---|
| [Installation](docs/installation.md) | Setup details |
| [Architecture](docs/architecture.md) | Engine and module design |
| [Modules](docs/modules.md) | Implemented modules |
| [Checks reference](docs/checks.md) | Full catalog of checks, severities, references |
| [Safety](docs/safety.md) | Safety restrictions and responsible use |

## 13 / License

NIGHTHAWK-X is distributed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

<div align="center">

### NIGHTHAWK-X 3.2.0

**Engineered for visibility. Built for responsible assessment.**

<sub>© NIGHTHAWK-X · Open Source Security Assessment Project</sub>

</div>
