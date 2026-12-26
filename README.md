<div align="center">

<img src="https://capsule-render.vercel.app/api?type=venom&height=270&color=0%3A070B14%2C50%3A14283D%2C100%3A20C7B5&text=NIGHTHAWK-X%203.2&fontColor=ffffff&fontSize=68&fontAlignY=42&desc=WEB%20SECURITY%20ASSESSMENT%20PLATFORM&descAlignY=66&descSize=17&animation=fadeIn&font=Orbitron" width="100%" alt="NIGHTHAWK-X 3.2 project title banner" />

<h1 align="center"><strong>🦅 NIGHTHAWK-X 3.2</strong></h1>

<p align="center"><strong>WEB SECURITY ASSESSMENT PLATFORM</strong></p>

![Subsection](https://img.shields.io/badge/◆-WEB%20SECURITY%20ASSESSMENT%20PLATFORM-168F85?style=flat-square&labelColor=1B2430)

### Web Security Assessment Platform

**OBSERVE · ANALYZE · EXPLAIN · REMEDIATE**

See the security posture. Understand the exposure. Know what to fix.

A multilingual, detection-only web security assessment platform built with Python, combining a web dashboard, CLI, modular checks, and detailed reports.

<p>
  <a href="https://github.com/DENJI-MAX/NIGHTHAWK-SECURITY-3.2"><img src="https://img.shields.io/badge/Release-3.2.0-20C7B5?style=for-the-badge" alt="Release 3.2.0"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+"></a>
  <a href="https://flask.palletsprojects.com/"><img src="https://img.shields.io/badge/Flask-3.x-222222?style=for-the-badge&logo=flask" alt="Flask 3"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2ea44f?style=for-the-badge" alt="MIT License"></a>
</p>

[Overview](#-overview) · [Screenshots](#-screenshots) · [Features](#-features) · [Installation](#-installation) · [Usage](#-usage) · [Architecture](#-how-it-works) · [Safety](#-security--responsible-use)

</div>

<div align="center">

<table>
<tr>
<td align="center"><strong>15 CHECK MODULES</strong><br><sub>Defensive visibility</sub></td>
<td align="center"><strong>4 LANGUAGES</strong><br><sub>Including Persian RTL</sub></td>
<td align="center"><strong>3 EXPORTS</strong><br><sub>HTML · JSON · Markdown</sub></td>
</tr>
</table>

<img src="dashboard.png" width="94%" alt="NIGHTHAWK-X 3.2 dashboard preview">

<sub>RELEASE 3.2 · SECURITY WORKSPACE · TEAL ACCENTS</sub>

</div>

---

![Section 1](https://img.shields.io/badge/SECTION%2001%20%E2%80%A2%20OVERVIEW-20C7B5?style=for-the-badge&labelColor=111827)

## 🦅 Overview

NIGHTHAWK-X is a Python-based platform for reviewing the externally observable security posture of websites. It helps website owners and authorized security teams identify configuration weaknesses, understand why those weaknesses matter, and prioritize defensive fixes.

Version **3.2.0** provides two ways to work:

- **Web dashboard:** a visual interface for starting assessments, reviewing findings, exploring technology and scan metadata, and managing local report history.
- **Command-line interface (CLI):** a terminal-based workflow for running an assessment and exporting reports.

Both interfaces use the same assessment engine, so the core checks and report structure remain consistent.

NIGHTHAWK-X is designed for **low-impact, detection-only assessment**. It is not an exploitation framework and does not attempt to break into systems.

![Subsection](https://img.shields.io/badge/◆-PROJECT%20HIGHLIGHTS-168F85?style=flat-square&labelColor=1B2430)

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

![Section 2](https://img.shields.io/badge/SECTION%2002%20%E2%80%A2%20SCREENSHOTS-20C7B5?style=for-the-badge&labelColor=111827)

## 📸 Screenshots

The screenshots below are stored in this repository and show the dashboard, assessment output, finding details, exported report, and Persian right-to-left interface.

![Subsection](https://img.shields.io/badge/◆-MAIN%20DASHBOARD-168F85?style=flat-square&labelColor=1B2430)

### Main dashboard

<div align="center">
  <img src="dashboard.png" alt="NIGHTHAWK-X main dashboard" width="92%">
  <br>
  <sub>Main dashboard · Assessment workspace and navigation</sub>
</div>

![Subsection](https://img.shields.io/badge/◆-ASSESSMENT%20RESULTS-168F85?style=flat-square&labelColor=1B2430)

### Assessment results

<div align="center">
  <img src="scan-results.png" alt="NIGHTHAWK-X assessment results" width="92%">
  <br>
  <sub>Assessment results · Findings and risk overview</sub>
</div>

![Subsection](https://img.shields.io/badge/◆-FINDING%20ANALYSIS-168F85?style=flat-square&labelColor=1B2430)

### Finding analysis

<div align="center">
  <img src="attack-analysis.png" alt="NIGHTHAWK-X finding analysis" width="92%">
  <br>
  <sub>Finding analysis · Scenario, evidence, and remediation context</sub>
</div>

![Subsection](https://img.shields.io/badge/◆-STANDALONE%20HTML%20REPORT-168F85?style=flat-square&labelColor=1B2430)

### Standalone HTML report

<div align="center">
  <img src="html-report.png" alt="NIGHTHAWK-X standalone HTML report" width="92%">
  <br>
  <sub>HTML report · A self-contained report designed for viewing and printing</sub>
</div>

![Subsection](https://img.shields.io/badge/◆-PERSIAN%20INTERFACE-168F85?style=flat-square&labelColor=1B2430)

### Persian interface

<div align="center">
  <img src="persian-rtl.png" alt="NIGHTHAWK-X Persian right-to-left interface" width="92%">
  <br>
  <sub>Persian interface · Right-to-left layout</sub>
</div>

---

![Section 3](https://img.shields.io/badge/SECTION%2003%20%E2%80%A2%20FEATURES-20C7B5?style=for-the-badge&labelColor=111827)

## ✨ Features

![Subsection](https://img.shields.io/badge/◆-1.%20TRANSPORT%20SECURITY%20AND%20TLS-168F85?style=flat-square&labelColor=1B2430)

### 1. Transport security and TLS

Reviews observable transport configuration, including:

- HTTPS availability and enforcement signals
- TLS certificate validity and expiration
- Supported TLS protocol versions
- Cipher-suite security indicators
- HTTP Strict Transport Security (HSTS) configuration and policy quality

![Subsection](https://img.shields.io/badge/◆-2.%20HTTP%20SECURITY%20HEADERS-168F85?style=flat-square&labelColor=1B2430)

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

![Subsection](https://img.shields.io/badge/◆-3.%20CORS%20POSTURE-168F85?style=flat-square&labelColor=1B2430)

### 3. CORS posture

Reviews observable Cross-Origin Resource Sharing behavior using a limited safe-active check. Results are reported as configuration signals for the site owner to verify.

![Subsection](https://img.shields.io/badge/◆-4.%20COOKIE%20SECURITY-168F85?style=flat-square&labelColor=1B2430)

### 4. Cookie security

Inspects cookie attributes such as:

- Secure
- HttpOnly
- SameSite

It also provides session-identifier quality hints where sufficient observable information is available. It does not collect or attempt to reuse session credentials.

![Subsection](https://img.shields.io/badge/◆-5.%20TECHNOLOGY%20FINGERPRINTING-168F85?style=flat-square&labelColor=1B2430)

### 5. Technology fingerprinting

Identifies technology indicators exposed through public responses, such as:

- Web server and framework hints
- CMS and application markers
- Technology-related response headers
- Cookie and HTML indicators
- Visible software and library versions

Fingerprint results are observations, not guaranteed identification.

![Subsection](https://img.shields.io/badge/◆-6.%20HTML%20AND%20PAGE-LEVEL%20REVIEW-168F85?style=flat-square&labelColor=1B2430)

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

![Subsection](https://img.shields.io/badge/◆-7.%20JAVASCRIPT%20LIBRARY%20INVENTORY-168F85?style=flat-square&labelColor=1B2430)

### 7. JavaScript library inventory

Identifies recognizable JavaScript libraries and versions exposed by a page, then reports selected known version-risk and lifecycle indicators.

![Subsection](https://img.shields.io/badge/◆-8.%20SECRET-PATTERN%20DETECTION-168F85?style=flat-square&labelColor=1B2430)

### 8. Secret-pattern detection

Looks for patterns that may indicate accidentally exposed credentials or private-key material in inspected page content.

**Sensitive evidence is redacted in reports.** A finding is an exposure warning to investigate, not proof that a discovered string is valid or usable.

![Subsection](https://img.shields.io/badge/◆-9.%20WELL-KNOWN%20RESOURCE%20CHECKS-168F85?style=flat-square&labelColor=1B2430)

### 9. Well-known resource checks

Reviews selected public resources, including:

- robots.txt
- security.txt
- sitemap.xml
- Standard discovery and account-related resources covered by the relevant checks

![Subsection](https://img.shields.io/badge/◆-10.%20DNS%20AND%20EMAIL-SECURITY%20REVIEW-168F85?style=flat-square&labelColor=1B2430)

### 10. DNS and email-security review

Reviews selected DNS records and email-security configuration:

- SPF
- DMARC
- CAA
- MX

The results help identify missing or permissive policy signals that administrators may want to review.

![Subsection](https://img.shields.io/badge/◆-11.%20SUBDOMAIN%20INVENTORY-168F85?style=flat-square&labelColor=1B2430)

### 11. Subdomain inventory

Performs DNS-based discovery for selected common subdomain names and reports relevant DNS observations, including potential dangling-CNAME indicators.

Subdomain discovery is DNS-only. It does not automatically launch HTTP assessments against discovered subdomains.

![Subsection](https://img.shields.io/badge/◆-12.%20HTTP%20METHOD%20VISIBILITY-168F85?style=flat-square&labelColor=1B2430)

### 12. HTTP method visibility

Uses a limited OPTIONS-based review to report methods disclosed by the target's HTTP response.

![Subsection](https://img.shields.io/badge/◆-13.%20SENSITIVE-PATH%20EXPOSURE%20REVIEW-168F85?style=flat-square&labelColor=1B2430)

### 13. Sensitive-path exposure review

Includes **71 read-only path checks** with content-signature verification. The purpose is to identify responses that may indicate unintentionally exposed files or diagnostic resources.

A path name or HTTP status alone is not treated as sufficient proof of exposure. Findings depend on the response evidence and signature checks.

![Subsection](https://img.shields.io/badge/◆-14.%20LIMITED%20SAME-HOST%20CRAWLER-168F85?style=flat-square&labelColor=1B2430)

### 14. Limited same-host crawler

The Safe Active profile can perform a bounded crawl of the same host to review selected page-level security signals. The crawler is constrained by page and request limits.

---

![Section 4](https://img.shields.io/badge/SECTION%2004%20%E2%80%A2%20ASSESSMENT%20PROFILES-20C7B5?style=for-the-badge&labelColor=111827)

## 🎯 Assessment profiles

NIGHTHAWK-X provides two assessment profiles. Choose the profile appropriate to the authorized review and the target's operational constraints.

| Profile | Purpose | General behavior |
|---|---|---|
| **Passive** | Initial, low-impact review | Focuses on the primary target and applicable public configuration signals |
| **Safe Active** | Expanded defensive review | Adds limited same-host crawling and selected read-only GET/OPTIONS checks |

Safe Active does not mean exploitation. It does not submit forms, perform brute force, execute exploit payloads, or intentionally modify target data.

The actual checks and request count depend on the target's responses and which checks apply.

---

![Section 5](https://img.shields.io/badge/SECTION%2005%20%E2%80%A2%20FINDINGS%2C%20RISK%20SCORE%2C%20AND%20REPORTS-20C7B5?style=for-the-badge&labelColor=111827)

## 📊 Findings, risk score, and reports

NIGHTHAWK-X organizes observations into findings so that a site owner can review and act on them.

![Subsection](https://img.shields.io/badge/◆-FINDING%20DETAILS-168F85?style=flat-square&labelColor=1B2430)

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

![Subsection](https://img.shields.io/badge/◆-RISK%20SCORE-168F85?style=flat-square&labelColor=1B2430)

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

![Subsection](https://img.shields.io/badge/◆-REPORT%20FORMATS-168F85?style=flat-square&labelColor=1B2430)

### Report formats

Reports can be exported in three formats:

- **HTML:** a standalone, styled report suitable for browser viewing and printing.
- **JSON:** structured assessment data for programmatic review and integration.
- **Markdown:** a portable text report for documentation and issue tracking.

The dashboard also provides local assessment history. The application stores report data as JSON and maintains a SQLite index for listing saved assessments.

---

![Section 6](https://img.shields.io/badge/SECTION%2006%20%E2%80%A2%20HOW%20IT%20WORKS-20C7B5?style=for-the-badge&labelColor=111827)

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

![Subsection](https://img.shields.io/badge/◆-MAIN%20COMPONENTS-168F85?style=flat-square&labelColor=1B2430)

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

![Section 7](https://img.shields.io/badge/SECTION%2007%20%E2%80%A2%20%EF%B8%8F%20INSTALLATION-20C7B5?style=for-the-badge&labelColor=111827)

## 🛠️ Installation

NIGHTHAWK-X requires **Python 3.11 or newer**. Follow the steps for your operating system.

### Requirements

- Python 3.11+
- pip
- Git (or download the repository as a ZIP)
- Windows 10/11 or Linux
- Internet access to install dependencies

### 1. Download the project

```bash
git clone https://github.com/DENJI-MAX/NIGHTHAWK-SECURITY-3.2.git
cd NIGHTHAWK-SECURITY-3.2
```

You can also use **Code → Download ZIP** on GitHub, extract it, and open a terminal in the extracted folder. The terminal must be in the directory containing `app.py`, `cli.py`, and `requirements.txt`.

### 2. Create and activate a virtual environment

**Windows PowerShell**

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use Command Prompt:

```bat
.venv\Scripts\activate.bat
```

**Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

Run these commands after activating the virtual environment:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The listed runtime dependencies are Flask, Requests, and Beautiful Soup.

### 4. Start the dashboard

```bash
python app.py
```

Then open **http://127.0.0.1:5000** in your browser. The application is configured to listen on the local computer.

### 5. Use the CLI (optional)

Only assess a website you own or have explicit permission to assess. The CLI requires the `--confirm-authorized` flag.

**Passive profile**

```bash
python cli.py https://example.com --confirm-authorized
```

**Safe Active profile**

```bash
python cli.py https://example.com --profile safe-active --confirm-authorized
```

**Export reports**

```bash
python cli.py https://example.com --confirm-authorized --html report.html --json report.json --md report.md
```

### Troubleshooting

| Error or issue | What to do |
|---|---|
| `python` is not recognized | On Windows, try `py -3.11`. Make sure Python was added to PATH. |
| `No module named flask` | Activate `.venv` and run `python -m pip install -r requirements.txt` again. |
| Port 5000 is already in use | Close the other local application using that port. |
| The dashboard does not open | Check that the server started successfully, then visit `http://127.0.0.1:5000`. |
| `No module named scanner` or `scanner.checks` | This is a missing project-package issue, not a pip issue. See the important note below. |

> **Important repository note:** The current committed source tree is not yet runnable as-is. `app.py` and `cli.py` import `scanner.engine`, `scanner.report`, and `scanner.storage`, but the repository root does not currently contain a `scanner/` package. The engine also expects `scanner.checks`. Installing dependencies cannot create these missing project modules. The source layout must be repaired before the launch commands will work.

---

## 🚀 Usage

Only assess websites that you own or for which you have explicit permission.

![Subsection](https://img.shields.io/badge/◆-DASHBOARD%20WORKFLOW-168F85?style=flat-square&labelColor=1B2430)

### Dashboard workflow

1. Start the application with `python app.py`.
2. Open `http://127.0.0.1:5000`.
3. Enter the authorized website target.
4. Select the appropriate assessment profile.
5. Confirm that you own the target or have explicit written permission.
6. Start the assessment.
7. Review findings, evidence, and remediation guidance.
8. Export the report in the format you need.

![Subsection](https://img.shields.io/badge/◆-COMMAND-LINE%20INTERFACE-168F85?style=flat-square&labelColor=1B2430)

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

![Section 9](https://img.shields.io/badge/SECTION%2009%20%E2%80%A2%20SECURITY%20%26%20RESPONSIBLE%20USE-20C7B5?style=for-the-badge&labelColor=111827)

## 🔐 Security & responsible use

NIGHTHAWK-X is intended for authorized defensive assessment, learning, and security configuration review.

![Subsection](https://img.shields.io/badge/◆-BUILT-IN%20SAFETY%20BOUNDARIES-168F85?style=flat-square&labelColor=1B2430)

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

![Subsection](https://img.shields.io/badge/◆-IMPORTANT%20LIMITATIONS-168F85?style=flat-square&labelColor=1B2430)

### Important limitations

- A clean report does not prove that a website is secure.
- Automated checks can produce false positives and false negatives.
- Some weaknesses require authenticated, manual, or application-specific review.
- A finding describes an observed condition and its potential security impact; it does not confirm that an attack has occurred.
- DNS and network conditions can change. Scope validation is not a substitute for authorization and careful operational judgment.
- NIGHTHAWK-X is not a replacement for a professional penetration test, code review, or comprehensive security audit.

**Use the tool only within the scope of your authorization.** Read [safety.md](safety.md) before conducting an assessment.

---

![Section 10](https://img.shields.io/badge/SECTION%2010%20%E2%80%A2%20TESTING-20C7B5?style=for-the-badge&labelColor=111827)

## 🧪 Testing

The repository includes scope validation tests.

Run them with:

```bash
python -m unittest test_scope -v
```

---

![Section 11](https://img.shields.io/badge/SECTION%2011%20%E2%80%A2%20REPOSITORY%20STRUCTURE-20C7B5?style=for-the-badge&labelColor=111827)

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

![Section 12](https://img.shields.io/badge/SECTION%2012%20%E2%80%A2%20DOCUMENTATION-20C7B5?style=for-the-badge&labelColor=111827)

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

![Section 13](https://img.shields.io/badge/SECTION%2013%20%E2%80%A2%20%EF%B8%8F%20ROADMAP-20C7B5?style=for-the-badge&labelColor=111827)

## 🗺️ Roadmap

The following items are ideas for future development. They are **not included as completed features in version 3.2.0**.

- Read-only API and OpenAPI surface inventory
- GraphQL surface inventory
- CVE/CWE intelligence integration
- Assessment scheduling and result comparison
- SARIF report export
- Declarative community check/plugin framework

---

![Section 14](https://img.shields.io/badge/SECTION%2014%20%E2%80%A2%20CONTRIBUTING-20C7B5?style=for-the-badge&labelColor=111827)

## 🤝 Contributing

Contributions, documentation improvements, bug reports, and defensive security check ideas are welcome.

When opening an issue or proposing a change:

1. Describe the behavior clearly and include relevant context.
2. Avoid sharing real credentials, private tokens, or sensitive target data.
3. Keep proposed checks low-impact and suitable for authorized assessment.
4. Include tests or reproducible details when practical.

Please do not submit changes that add credential theft, brute force, destructive testing, or unauthorized exploitation.

---

![Section 15](https://img.shields.io/badge/SECTION%2015%20%E2%80%A2%20LICENSE-20C7B5?style=for-the-badge&labelColor=111827)

## 📄 License

NIGHTHAWK-X is distributed under the **MIT License**. See the [LICENSE](LICENSE) file for details.

---

<div align="center">

![Section 16](https://img.shields.io/badge/SECTION%2016%20%E2%80%A2%20NIGHTHAWK-X%203.2.0-20C7B5?style=for-the-badge&labelColor=111827)

## NIGHTHAWK-X 3.2.0

**Engineered for visibility. Built for responsible assessment.**

<sub>Open-source · Python · Defensive Security · Detection-Only</sub>

</div>

---

![Persian](https://img.shields.io/badge/🇮🇷-نسخه%20فارسی-20C7B5?style=for-the-badge&labelColor=111827)

<div dir="rtl" align="right">

## 🇮🇷 راهنمای فارسی NIGHTHAWK-X 3.2

**پلتفرم ارزیابی امنیت وب با رویکرد دفاعی و تشخیص‌محور**

NIGHTHAWK-X یک پلتفرم مبتنی بر پایتون برای بررسی وضعیت امنیتی قابل مشاهده وب‌سایت‌هاست. این ابزار به مدیران وب‌سایت و تیم‌های امنیتی مجاز کمک می‌کند ضعف‌های پیکربندی را شناسایی کنند، اهمیت آن‌ها را بفهمند و اصلاحات دفاعی را اولویت‌بندی کنند.

نسخه 3.2.0 از دو رابط استفاده می‌کند:
- **داشبورد وب:** شروع ارزیابی، مشاهده یافته‌ها، بررسی اطلاعات اسکن و مدیریت تاریخچه گزارش‌ها.
- **رابط خط فرمان (CLI):** اجرای ارزیابی از ترمینال و خروجی گرفتن از گزارش‌ها.

هر دو رابط از یک موتور ارزیابی مشترک استفاده می‌کنند.

### ✨ ویژگی‌های برجسته

- ۱۵ ماژول بررسی با تمرکز بر مشاهده دفاعی.
- پشتیبانی از چهار زبان، از جمله فارسی با چیدمان راست‌به‌چپ.
- سه قالب خروجی گزارش: HTML، JSON و Markdown.
- تحلیل یافته‌ها همراه با شواهد و راهکار اصلاح.
- داشبورد تیره با جزئیات فیروزه‌ای.
- تاریخچه محلی ارزیابی‌ها و گزارش‌ها.
- محدودیت محدوده هدف و درخواست‌های کم‌اثر.

### 📸 تصاویر محیط برنامه

تصاویر موجود در بخش انگلیسی README، داشبورد اصلی، نتایج ارزیابی، تحلیل یافته‌ها، گزارش مستقل HTML و رابط فارسی را نمایش می‌دهند.

### 🔍 حوزه‌های بررسی

این نسخه حوزه‌های زیر را بررسی می‌کند:

1. **امنیت ارتباط و TLS:** در دسترس بودن HTTPS، اعتبار و انقضای گواهی، نسخه‌های TLS، نشانه‌های رمزنگاری ضعیف و کیفیت HSTS.
2. **هدرهای امنیتی HTTP:** CSP، HSTS، X-Frame-Options، X-Content-Type-Options، Referrer-Policy، Permissions-Policy، COOP و COEP.
3. **وضعیت CORS:** مشاهده رفتار اشتراک منابع بین مبدأها و نشانه‌های پیکربندی پرریسک.
4. **امنیت کوکی‌ها:** بررسی ویژگی‌های Secure، HttpOnly و SameSite.
5. **شناسایی فناوری‌ها:** مشاهده نشانه‌های وب‌سرور، فریم‌ورک، CMS، نسخه‌ها و فناوری‌های قابل تشخیص از پاسخ عمومی.
6. **بررسی HTML و صفحات:** فهرست فرم‌ها، محتوای ترکیبی، اسکریپت‌های شخص ثالث، ویژگی SRI، توضیحات حساس و نشانه‌های افشای IP داخلی.
7. **فهرست کتابخانه‌های JavaScript:** شناسایی کتابخانه‌ها و نسخه‌های قابل مشاهده و نمایش هشدارهای مرتبط.
8. **تشخیص الگوهای اسرار:** جست‌وجوی نشانه‌هایی که ممکن است به افشای ناخواسته اطلاعات محرمانه اشاره کنند؛ شواهد حساس در گزارش پوشانده می‌شوند.
9. **منابع شناخته‌شده:** بررسی منابع عمومی مانند robots.txt، security.txt و sitemap.xml.
10. **امنیت DNS و ایمیل:** بررسی رکوردهای SPF، DMARC، CAA و MX.
11. **فهرست زیر دامنه‌ها:** بررسی DNS برای نام‌های رایج و گزارش نشانه‌های مرتبط؛ این بخش به‌صورت DNS-only است.
12. **نمایش متدهای HTTP:** مشاهده متدهایی که پاسخ سرور اعلام می‌کند.
13. **بررسی افشای مسیرهای حساس:** بررسی فقط‌خواندنی مسیرهای منتخب همراه با اعتبارسنجی امضای محتوا.
14. **خزنده محدود هم‌میزبان:** پیمایش محدود صفحات همان میزبان برای بررسی نشانه‌های امنیتی منتخب.

### 🎯 پروفایل‌های ارزیابی

| پروفایل | کاربرد |
|---|---|
| Passive | بررسی اولیه و کم‌اثر روی هدف و تنظیمات عمومی قابل مشاهده |
| Safe Active | بررسی دفاعی گسترده‌تر با خزنده محدود و درخواست‌های منتخب فقط‌خواندنی GET و OPTIONS |

Safe Active به معنی بهره‌برداری نیست. برنامه فرم‌ها را ارسال نمی‌کند، brute-force انجام نمی‌دهد، payload اجرایی تزریق نمی‌کند و عمداً داده‌های مقصد را تغییر نمی‌دهد.

### 📊 یافته‌ها، امتیاز ریسک و گزارش‌ها

یافته‌ها می‌توانند شامل شناسه، شدت، دسته‌بندی، میزان اطمینان، شواهد، سناریوی اثرگذاری، راهکار اصلاح و ارجاع‌های فنی باشند.

امتیاز ریسک برای کمک به اولویت‌بندی یافته‌ها استفاده می‌شود و به‌تنهایی احتمال نفوذ، گواهی انطباق یا تضمین امنیت نیست. هر یافته و شواهد آن باید جداگانه بررسی شود.

سه قالب گزارش:
- **HTML:** گزارش مستقل و قابل مشاهده و چاپ در مرورگر
- **JSON:** داده ساختاریافته برای پردازش و یکپارچه‌سازی
- **Markdown:** گزارش متنی مناسب مستندسازی و پیگیری

داشبورد همچنین تاریخچه محلی ارزیابی‌ها را نگه می‌دارد؛ داده گزارش‌ها در قالب JSON ذخیره و فهرست آن‌ها با SQLite مدیریت می‌شود.

### 🧭 روند کار برنامه

```text
داشبورد وب یا CLI
       |
اعتبارسنجی محدوده هدف
       |
موتور ارزیابی
       |
ماژول‌های بررسی مشترک
       |
یافته‌ها و محاسبه ریسک
       |
ذخیره محلی گزارش
       |
خروجی HTML / JSON / Markdown
```

### 🧩 اجزای اصلی

| فایل یا بخش | مسئولیت |
|---|---|
| `app.py` | مسیرهای داشبورد Flask و API ارزیابی |
| `cli.py` | رابط خط فرمان |
| `engine.py` | هماهنگی ارزیابی و محاسبه ریسک |
| `scope.py` | اعتبارسنجی URL، میزبان، DNS و مقصد |
| `http_client.py` | مدیریت درخواست‌های HTTP محدود |
| `minidns.py` | حل‌کننده DNS |
| ماژول‌های بررسی | بررسی TLS، هدرها، کوکی‌ها، HTML، DNS و موارد دیگر |
| `finding.py` | ساختار داده یافته‌ها |
| `report.py` | تولید گزارش HTML و Markdown |
| `storage.py` | ذخیره تاریخچه SQLite و گزارش JSON |
| فایل‌های رابط | ساختار، رفتار و ظاهر داشبورد |

برای جزئیات بیشتر، مستندات [architecture.md](architecture.md) و [modules.md](modules.md) را ببینید.

### ⚙️ پیش‌نیازها و نصب

- Python نسخه 3.11 یا جدیدتر
- pip
- ویندوز 10/11 یا لینوکس
- دسترسی شبکه برای نصب وابستگی‌ها

دریافت پروژه:

```bash
git clone https://github.com/DENJI-MAX/NIGHTHAWK-SECURITY-3.2.git
cd NIGHTHAWK-SECURITY-3.2
```

ساخت و فعال‌سازی محیط مجازی:

**ویندوز PowerShell:**

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
```

**لینوکس:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

نصب وابستگی‌ها و اجرای داشبورد:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python app.py
```

سپس آدرس زیر را باز کنید:

```text
http://127.0.0.1:5000
```

برنامه به‌صورت پیش‌فرض روی رابط محلی سیستم اجرا می‌شود.

### 🚀 راهنمای استفاده

**روند کار با داشبورد:**

1. برنامه را با دستور `python app.py` اجرا کنید.
2. نشانی محلی داشبورد را باز کنید.
3. هدفی را وارد کنید که مجوز ارزیابی آن را دارید.
4. پروفایل مناسب را انتخاب کنید.
5. مالکیت یا مجوز صریح بررسی را تأیید کنید.
6. ارزیابی را شروع کنید.
7. یافته‌ها، شواهد و راهکارها را مرور کنید.
8. گزارش را در قالب موردنیاز خروجی بگیرید.

**نمونه اجرای Passive از CLI:**

```bash
python cli.py https://example.com --confirm-authorized
```

**نمونه اجرای Safe Active:**

```bash
python cli.py https://example.com --profile safe-active --confirm-authorized
```

**خروجی گرفتن در سه قالب:**

```bash
python cli.py https://example.com --confirm-authorized \
  --html report.html \
  --json report.json \
  --md report.md
```

دامنه نمونه را با دامنه‌ای جایگزین کنید که مجوز بررسی آن را دارید. این فرمان‌ها صرفاً نمونه استفاده از رابط برنامه هستند.

### 🛡️ ایمنی و استفاده مسئولانه

محافظت‌های فعلی شامل موارد زیر هستند:

- تأیید مجوز در داشبورد و CLI
- اعتبارسنجی هدف HTTP و HTTPS
- محدودیت پورت‌های استاندارد وب ۸۰ و ۴۴۳
- رد مقصدهای خصوصی، loopback، link-local، رزروشده و غیرعمومی
- بررسی DNS پیش از ارزیابی
- غیرفعال بودن دنبال‌کردن خودکار redirect
- فعال ماندن اعتبارسنجی گواهی TLS
- محدودیت زمان درخواست و اندازه پاسخ
- محدودیت زمانی کلی برای ارزیابی
- خزنده محدود به همان میزبان
- فهرست‌برداری از فرم‌ها بدون ارسال آن‌ها
- نداشتن brute-force، جمع‌آوری اعتبارنامه، اجرای payload یا آزمون مخرب
- پوشاندن شواهدی که شبیه اطلاعات محرمانه هستند
- بررسی زیر دامنه‌ها از طریق DNS، بدون شروع خودکار بررسی HTTP روی میزبان‌های کشف‌شده

محدودیت‌های مهم:

- گزارش بدون یافته، امن بودن کامل وب‌سایت را اثبات نمی‌کند.
- بررسی خودکار ممکن است مثبت یا منفی کاذب داشته باشد.
- بعضی ضعف‌ها به بررسی دستی، احراز هویت یا شناخت اختصاصی برنامه نیاز دارند.
- مشاهده یک نشانه به معنی وقوع حمله یا اثبات آسیب‌پذیری قابل بهره‌برداری نیست.
- اعتبارسنجی محدوده جایگزین مجوز و قضاوت عملیاتی دقیق نیست.
- این ابزار جایگزین تست نفوذ حرفه‌ای، بازبینی کد یا ممیزی جامع امنیتی نیست.

پیش از ارزیابی، فایل [safety.md](safety.md) را مطالعه کنید و فقط در محدوده مجاز خود فعالیت کنید.

### 🧪 آزمون‌ها

برای اجرای آزمون‌های محدوده هدف:

```bash
python -m unittest test_scope -v
```

### 📁 ساختار مخزن و مستندات

مخزن شامل فایل‌های برنامه، ماژول‌های بررسی، داشبورد، تصاویر محیط، آزمون‌ها و مستندات است. مستندات اصلی:

| فایل | توضیح |
|---|---|
| [installation.md](installation.md) | نصب و راه‌اندازی |
| [architecture.md](architecture.md) | معماری و جریان اجرا |
| [modules.md](modules.md) | ماژول‌های پیاده‌سازی‌شده |
| [checks.md](checks.md) | فهرست بررسی‌ها و ارجاع‌ها |
| [safety.md](safety.md) | محدودیت‌های ایمنی و استفاده مسئولانه |
| [plugins.md](plugins.md) | توضیحات چارچوب افزونه برنامه‌ریزی‌شده |

### 🗺️ نقشه راه

موارد زیر ایده‌های توسعه آینده‌اند و قابلیت تکمیل‌شده نسخه 3.2.0 محسوب نمی‌شوند:

- فهرست‌برداری فقط‌خواندنی API و OpenAPI
- فهرست‌برداری سطح GraphQL
- اتصال اطلاعات CVE و CWE
- زمان‌بندی ارزیابی و مقایسه نتایج
- خروجی SARIF
- چارچوب افزونه‌های قابل تعریف برای جامعه توسعه‌دهندگان

### 🤝 مشارکت در پروژه

بهبود مستندات، گزارش باگ و پیشنهاد بررسی‌های دفاعی پذیرفته می‌شود. هنگام ثبت مسئله یا پیشنهاد تغییر، رفتار را روشن توضیح دهید، اطلاعات محرمانه و توکن واقعی منتشر نکنید، بررسی‌ها را کم‌اثر نگه دارید و در صورت امکان آزمون یا نمونه قابل تکرار ارائه کنید.

### 📄 مجوز

NIGHTHAWK-X تحت مجوز **MIT** منتشر شده است. برای جزئیات فایل [LICENSE](LICENSE) را مطالعه کنید.

</div>

