<div align="center">\n\n<img src="https://capsule-render.vercel.app/api?type=venom&height=240&color=0%3A08090d%2C48%3A241207%2C100%3Aff7a18&text=NIGHTHAWK-X&fontColor=ffffff&fontSize=54&fontAlignY=43&desc=WEB%20SECURITY%20ASSESSMENT%20PLATFORM&descAlignY=65&descSize=17&animation=fadeIn&font=Orbitron" width="100%" alt="NIGHTHAWK-X animated banner" />\n\n</div>\n\n<div align="center">

# NIGHTHAWK-X

### WEB SECURITY ASSESSMENT PLATFORM

**See the security posture. Understand the exposure. Know what to fix.**

A multilingual, detection-only web security assessment platform built with Python. NIGHTHAWK-X brings a web dashboard, command-line interface, modular checks, and detailed reports together in one local tool.

<p>
  <a href="https://github.com/DENJI-MAX/NIGHTHAWK-SECURITY-3.2"><img src="https://img.shields.io/badge/Release-3.2.0-ff8a3d?style=for-the-badge" alt="Release 3.2.0"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+"></a>
  <a href="https://flask.palletsprojects.com/"><img src="https://img.shields.io/badge/Flask-3.x-222222?style=for-the-badge&logo=flask" alt="Flask 3"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2ea44f?style=for-the-badge" alt="MIT License"></a>
</p>

**OBSERVE · ANALYZE · EXPLAIN · REMEDIATE**

[Overview](#-overview) · [Screenshots](#-screenshots) · [Features](#-features) · [Installation](#-installation) · [Usage](#-usage) · [Architecture](#-how-it-works) · [Safety](#-security--responsible-use)

</div>

---

## 🦅 Overview

NIGHTHAWK-X is a Python-based platform for reviewing the externally observable security posture of websites. It helps website owners and authorized security teams identify configuration weaknesses, understand why those weaknesses matter, and prioritize defensive fixes.

Version **3.2.0** provides two ways to work:

- **Web dashboard:** a visual interface for starting assessments, reviewing findings, exploring technology and scan metadata, and managing local report history.
- **Command-line interface (CLI):** a terminal-based workflow for running an assessment and exporting reports.

Both interfaces use the same assessment engine, so the core checks and report structure remain consistent.

NIGHTHAWK-X is designed for **low-impact, detection-only assessment**. It is not an exploitation framework and does not attempt to break into systems.

### Project highlights

| Capability | Description |
|---|---|
| Assessment engine | Shared engine used by the dashboard and CLI |
| Assessment profiles | Passive and Safe Active |
| Check coverage | 15 documented assessment check modules |
| Sensitive-path review | 71 read-only path checks with content-signature verification |
| Technology visibility | Observable server, framework, and JavaScript-library indicators |
| Finding context | Severity, evidence, attack scenario, remediation, and references |
| Export formats | Standalone HTML, JSON, and Markdown |
| Dashboard languages | English, Persian (RTL), Russian, and Chinese |
| Local history | SQLite index with JSON report files |
| Runtime | Python 3.11+, Flask, Requests, and Beautiful Soup |

> **Core principle:** a finding should explain more than what looks wrong. It should show what was observed, why it may matter, and what the owner can do to address it.

---

## 📸 Screenshots

The screenshots below are stored in this repository and show the dashboard, assessment output, finding details, exported report, and Persian right-to-left interface.

### Main dashboard

<div align="center">
  <img src="dashboard.png" alt="NIGHTHAWK-X main dashboard" width="92%">
  <br>
  <sub>Main dashboard · Assessment workspace and navigation</sub>
</div>

### Assessment results

<div align="center">
  <img src="scan-results.png" alt="NIGHTHAWK-X assessment results" width="92%">
  <br>
  <sub>Assessment results · Findings and risk overview</sub>
</div>

### Finding analysis

<div align="center">
  <img src="attack-analysis.png" alt="NIGHTHAWK-X finding analysis" width="92%">
  <br>
  <sub>Finding analysis · Scenario, evidence, and remediation context</sub>
</div>

### Standalone HTML report

<div align="center">
  <img src="html-report.png" alt="NIGHTHAWK-X standalone HTML report" width="92%">
  <br>
  <sub>HTML report · A self-contained report designed for viewing and printing</sub>
</div>

### Persian interface

<div align="center">
  <img src="persian-rtl.png" alt="NIGHTHAWK-X Persian right-to-left interface" width="92%">
  <br>
  <sub>Persian interface · Right-to-left layout</sub>
</div>

---

## ✨ Features

### 1. Transport security and TLS

Reviews observable transport configuration, including:

- HTTPS availability and enforcement signals
- TLS certificate validity and expiration
- Supported TLS protocol versions
- Cipher-suite security indicators
- HTTP Strict Transport Security (HSTS) configuration and policy quality

### 2. HTTP security headers

Checks the presence and configuration of important browser security headers, including:

- Content-Security-Policy (CSP)
- Strict-Transport-Security (HSTS)
- X-Frame-Options and CSP frame-ancestors
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy
- Cross-Origin-Opener-Policy (COOP)
- Cross-Origin-Embedder-Policy (COEP)

It also reviews selected header values and highlights hardening opportunities.

### 3. CORS posture

Reviews observable Cross-Origin Resource Sharing behavior using a limited safe-active check. Results are reported as configuration signals for the site owner to verify.

### 4. Cookie security

Inspects cookie attributes such as:

- Secure
- HttpOnly
- SameSite

It also provides session-identifier quality hints where sufficient observable information is available. It does not collect or attempt to reuse session credentials.

### 5. Technology fingerprinting

Identifies technology indicators exposed through public responses, such as:

- Web server and framework hints
- CMS and application markers
- Technology-related response headers
- Cookie and HTML indicators
- Visible software and library versions

Fingerprint results are observations, not guaranteed identification.

### 6. HTML and page-level review

Reviews selected page content for defensive signals, including:

- Forms and their configuration
- Mixed-content references
- Third-party scripts
- Subresource Integrity (SRI) attributes
- Potentially sensitive HTML comments
- Internal-address disclosures
- Selected cache-control concerns

Forms are inventoried only. They are never submitted.

### 7. JavaScript library inventory

Identifies recognizable JavaScript libraries and versions exposed by a page, then reports selected known version-risk and lifecycle indicators.

### 8. Secret-pattern detection

Looks for patterns that may indicate accidentally exposed credentials or private-key material in inspected page content.

**Sensitive evidence is redacted in reports.** A finding is an exposure warning to investigate, not proof that a discovered string is valid or usable.

### 9. Well-known resource checks

Reviews selected public resources, including:

- robots.txt
- security.txt
- sitemap.xml
- Standard discovery and account-related resources covered by the relevant checks

### 10. DNS and email-security review

Reviews selected DNS records and email-security configuration:

- SPF
- DMARC
- CAA
- MX

The results help identify missing or permissive policy signals that administrators may want to review.

### 11. Subdomain inventory

Performs DNS-based discovery for selected common subdomain names and reports relevant DNS observations, including potential dangling-CNAME indicators.

Subdomain discovery is DNS-only. It does not automatically launch HTTP assessments against discovered subdomains.

### 12. HTTP method visibility

Uses a limited OPTIONS-based review to report methods disclosed by the target's HTTP response.

### 13. Sensitive-path exposure review

Includes **71 read-only path checks** with content-signature verification. The purpose is to identify responses that may indicate unintentionally exposed files or diagnostic resources.

A path name or HTTP status alone is not treated as sufficient proof of exposure. Findings depend on the response evidence and signature checks.

### 14. Limited same-host crawler

The Safe Active profile can perform a bounded crawl of the same host to review selected page-level security signals. The crawler is constrained by page and request limits.

---

## 🎯 Assessment profiles

NIGHTHAWK-X provides two assessment profiles. Choose the profile appropriate to the authorized review and the target's operational constraints.

| Profile | Purpose | General behavior |
|---|---|---|
| **Passive** | Initial, low-impact review | Focuses on the primary target and applicable public configuration signals |
| **Safe Active** | Expanded defensive review | Adds limited same-host crawling and selected read-only GET/OPTIONS checks |

Safe Active does not mean exploitation. It does not submit forms, perform brute force, execute exploit payloads, or intentionally modify target data.

The actual checks and request count depend on the target's responses and which checks apply.

---

## 📊 Findings, risk score, and reports

NIGHTHAWK-X organizes observations into findings so that a site owner can review and act on them.

### Finding details

Depending on the check, a finding can include:

| Field | Meaning |
|---|---|
| Finding ID | A short identifier for the report entry |
| Severity | Critical, High, Medium, Low, or Info |
| Category | The security area associated with the observation |
| Confidence | The check's confidence assessment |
| Evidence | The response or configuration signal observed |
| Attack scenario | A defensive explanation of how the weakness could be abused |
| Remediation | Recommended steps for the system owner |
| References | Relevant CWE and OWASP references, where available |

### Risk score

The current engine uses the following weighted score:

```text
Score = min(100,
    Critical × 30 +
    High     × 18 +
    Medium   ×  8 +
    Low      ×  3
)
```

Informational findings do not add points to this score.

The score is a prioritization aid, not a probability of compromise, a compliance certification, or a guarantee of security. Always review the individual findings and their evidence.

### Report formats

Reports can be exported in three formats:

- **HTML:** a standalone, styled report suitable for browser viewing and printing.
- **JSON:** structured assessment data for programmatic review and integration.
- **Markdown:** a portable text report for documentation and issue tracking.

The dashboard also provides local assessment history. The application stores report data as JSON and maintains a SQLite index for listing saved assessments.

---

## 🧭 How it works

The dashboard and CLI share the same assessment flow:

```text
        Web Dashboard / CLI
                 |
                 v
          Assessment Engine
                 |
                 v
          Target Validation
                 |
                 v
       Shared Check Modules
                 |
                 v
      Findings + Risk Calculation
                 |
                 v
       Local Report Persistence
                 |
                 v
       HTML / JSON / Markdown
```

### Main components

| Component | Responsibility |
|---|---|
| `app.py` | Flask dashboard routes and assessment API |
| `cli.py` | Command-line interface |
| `engine.py` | Shared assessment orchestration and risk calculation |
| `scope.py` | Target URL, hostname, DNS, and destination validation |
| `http_client.py` | Shared bounded HTTP request handling |
| `minidns.py` | DNS resolver used by DNS-related checks |
| Check modules | Individual transport, header, cookie, HTML, DNS, and other reviews |
| `finding.py` | Finding representation |
| `report.py` | HTML and Markdown report rendering |
| `storage.py` | SQLite history and JSON report persistence |
| `index.html`, `app.js`, `style.css` | Dashboard interface, behavior, translations, and styling |

For additional technical detail, see [architecture.md](architecture.md) and [modules.md](modules.md).

---

## 🛠️ Installation

### Requirements

- Python **3.11 or newer**
- pip
- Windows 10/11 or Linux
- Network access for installing dependencies

### 1. Clone the repository

```bash
git clone https://github.com/DENJI-MAX/NIGHTHAWK-SECURITY-3.2.git
cd NIGHTHAWK-SECURITY-3.2
```

### 2. Create a virtual environment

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

The runtime dependencies are:

- Flask
- Requests
- Beautiful Soup

The DNS resolver uses Python's standard library.

### 4. Launch the dashboard

```bash
python app.py
```

Open the local dashboard in your browser:

**http://127.0.0.1:5000**

The application is configured to bind to the local loopback interface by default.

---

## 🚀 Usage

Only assess websites that you own or for which you have explicit permission.

### Dashboard workflow

1. Start the application with `python app.py`.
2. Open `http://127.0.0.1:5000`.
3. Enter the authorized website target.
4. Select the appropriate assessment profile.
5. Confirm that you own the target or have explicit written permission.
6. Start the assessment.
7. Review findings, evidence, and remediation guidance.
8. Export the report in the format you need.

### Command-line interface

The CLI requires the explicit `--confirm-authorized` flag.

**Run a Passive assessment**

```bash
python cli.py https://example.com --confirm-authorized
```

**Run a Safe Active assessment**

```bash
python cli.py https://example.com --profile safe-active --confirm-authorized
```

**Export HTML, JSON, and Markdown reports**

```bash
python cli.py https://example.com --confirm-authorized \
  --html report.html \
  --json report.json \
  --md report.md
```

Replace `example.com` with a domain you are authorized to assess. These examples demonstrate the interface; they are not permission to assess a third-party system.

---

## 🔐 Security & responsible use

NIGHTHAWK-X is intended for authorized defensive assessment, learning, and security configuration review.

### Built-in safety boundaries

The current implementation includes safeguards such as:

- Explicit authorization confirmation in the dashboard and CLI.
- HTTP and HTTPS target validation.
- Restriction to standard web ports 80 and 443.
- Rejection of private, loopback, link-local, reserved, multicast, and other non-public destinations.
- DNS resolution checks before assessment.
- Automatic redirects are disabled.
- TLS certificate verification remains enabled.
- Bounded response-body reading and request timeouts.
- A configured overall assessment time budget.
- A limited same-host crawl.
- Forms are inventoried, never submitted.
- No brute force, credential harvesting, exploit-payload execution, or destructive testing.
- Secret-like evidence is redacted in reports.
- Subdomain inventory uses DNS queries rather than automatically probing discovered hosts over HTTP.

### Important limitations

- A clean report does not prove that a website is secure.
- Automated checks can produce false positives and false negatives.
- Some weaknesses require authenticated, manual, or application-specific review.
- A finding describes an observed condition and its potential security impact; it does not confirm that an attack has occurred.
- DNS and network conditions can change. Scope validation is not a substitute for authorization and careful operational judgment.
- NIGHTHAWK-X is not a replacement for a professional penetration test, code review, or comprehensive security audit.

**Use the tool only within the scope of your authorization.** Read [safety.md](safety.md) before conducting an assessment.

---

## 🧪 Testing

The repository includes scope validation tests.

Run them with:

```bash
python -m unittest test_scope -v
```

---

## 📁 Repository structure

The current project keeps its main application modules and dashboard assets in the repository root.

```text
NIGHTHAWK-SECURITY-3.2/
├── app.py
├── app.js
├── index.html
├── style.css
├── cli.py
├── config.py
├── engine.py
├── scope.py
├── http_client.py
├── minidns.py
├── transport.py
├── headers.py
├── headers_extra.py
├── cookies.py
├── fingerprint.py
├── html_audit.py
├── js_libraries.py
├── secrets_scan.py
├── wellknown.py
├── wellknown_ext.py
├── dns_records.py
├── subdomains.py
├── http_methods.py
├── disclosure.py
├── crawler.py
├── finding.py
├── report.py
├── storage.py
├── test_scope.py
├── requirements.txt
├── pyproject.toml
├── dashboard.png
├── scan-results.png
├── attack-analysis.png
├── html-report.png
├── persian-rtl.png
├── installation.md
├── architecture.md
├── modules.md
├── checks.md
├── safety.md
├── plugins.md
└── LICENSE
```

---

## 📚 Documentation

| File | Description |
|---|---|
| [installation.md](installation.md) | Installation and launch notes |
| [architecture.md](architecture.md) | Internal architecture and assessment flow |
| [modules.md](modules.md) | Implemented assessment modules |
| [checks.md](checks.md) | Check catalog, severity examples, and references |
| [safety.md](safety.md) | Safety boundaries and responsible-use guidance |
| [plugins.md](plugins.md) | Notes on the planned plugin framework |

---

## 🗺️ Roadmap

The following items are ideas for future development. They are **not included as completed features in version 3.2.0**.

- Read-only API and OpenAPI surface inventory
- GraphQL surface inventory
- CVE/CWE intelligence integration
- Assessment scheduling and result comparison
- SARIF report export
- Declarative community check/plugin framework

---

## 🤝 Contributing

Contributions, documentation improvements, bug reports, and defensive security check ideas are welcome.

When opening an issue or proposing a change:

1. Describe the behavior clearly and include relevant context.
2. Avoid sharing real credentials, private tokens, or sensitive target data.
3. Keep proposed checks low-impact and suitable for authorized assessment.
4. Include tests or reproducible details when practical.

Please do not submit changes that add credential theft, brute force, destructive testing, or unauthorized exploitation.

---

## 📄 License

NIGHTHAWK-X is distributed under the **MIT License**. See the [LICENSE](LICENSE) file for details.

---

<div align="center">

## NIGHTHAWK-X 3.2.0

**Engineered for visibility. Built for responsible assessment.**

<sub>Open-source · Python · Defensive Security · Detection-Only</sub>

</div>
