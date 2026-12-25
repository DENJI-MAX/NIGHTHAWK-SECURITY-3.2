# Modules

## Implemented (3.2.0)

- `scanner/checks/transport` — TLS/transport security (incl. HSTS max-age quality)
- `scanner/checks/headers` — security headers, CSP audit, CORS posture
- `scanner/checks/headers_extra` — value-level analysis of present headers
- `scanner/checks/cookies` — cookie attribute audit + session-ID entropy
- `scanner/checks/fingerprint` — technology fingerprinting
- `scanner/checks/html_audit` — HTML/form/asset audit
- `scanner/checks/js_libraries` — JS library inventory + version-risk hints
- `scanner/checks/secrets_scan` — credential pattern scan (redacted evidence)
- `scanner/checks/wellknown` — robots.txt / security.txt / sitemap
- `scanner/checks/wellknown_ext` — OIDC discovery / change-password / sitemap audit (safe-active)
- `scanner/checks/dns_records` — SPF / DMARC / CAA / MX
- `scanner/checks/subdomains` — DNS-only subdomain recon + takeover hints
- `scanner/checks/http_methods` — OPTIONS → Allow disclosure (safe-active)
- `scanner/checks/disclosure` — sensitive-path exposure, 71 probes (safe-active)
- `scanner/checks/crawler` — same-host limited crawl (safe-active)
- `scanner/minidns` — raw-socket DNS resolver (A/CNAME/TXT/MX/CAA, no third-party dependency)
- `scanner/report` — HTML + Markdown report renderers
- `scanner/storage` — SQLite history and JSON persistence

## Planned

- API/OpenAPI assessment module
- GraphQL surface inventory
- CVE/CWE intelligence feed
- Scan scheduling and result diffing
- SARIF export
- Community plugin framework
