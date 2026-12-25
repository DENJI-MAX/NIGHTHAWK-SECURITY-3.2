# Checks reference

Full catalog of assessment checks in 3.2.0. Severities reflect the *typical* worst case; every emitted finding is contextualized with an attack scenario, evidence, remediation and CWE/OWASP references.

## Transport / TLS

| Check | Typical finding | Severity | References |
|---|---|---|---|
| HTTPS enforcement | unencrypted HTTP | High | CWE-319, OWASP A02 |
| Certificate validation | self-signed/misissued cert | Critical | CWE-295, OWASP A02 |
| Certificate expiry | expired / <7 days / <30 days | Critical / High / note | CWE-324 |
| TLS protocol | TLS 1.0/1.1 accepted | High | CWE-327 |
| TLS cipher | legacy suites (RC4/3DES/NULL/EXPORT) | High | CWE-327 |
| HSTS (multi-page) | not enabled / missing includeSubDomains | Medium | CWE-319 |
| HSTS max-age | shorter than 6 months / zero | Low | CWE-319 |

## Security headers

| Check | Typical finding | Severity | References |
|---|---|---|---|
| Content-Security-Policy | missing | Medium | CWE-79, OWASP A03 |
| CSP quality | unsafe-inline / unsafe-eval / wildcards / missing object-src, base-uri | Medium | CWE-79 |
| CSP mode | report-only (not enforced) | Medium | CWE-79 |
| X-Frame-Options / frame-ancestors | missing (clickjacking) | Medium | CWE-1021, OWASP A05 |
| X-Content-Type-Options | missing (MIME sniffing) | Low | CWE-430 |
| Referrer-Policy | missing (URL/token leakage) | Low | CWE-200, OWASP A01 |
| Permissions-Policy | missing (camera/mic/geolocation prompts) | Low | CWE-732 |
| COOP / COEP | missing | Info | CWE-1022 |
| Server banners | version disclosure | Info | CWE-200, OWASP A05 |
| CORS (safe-active) | reflected arbitrary origins; `*` with credentials | High / Critical | CWE-942, OWASP A05 |

## Header value analysis

| Check | Typical finding | Severity | References |
|---|---|---|---|
| Referrer-Policy value | `unsafe-url` / `no-referrer-when-downgrade` | Low | CWE-200, OWASP A01 |
| Permissions-Policy value | sensitive features granted to all origins (`*=()`) | Medium | CWE-732, OWASP A05 |
| X-Frame-Options value | deprecated `ALLOW-FROM` (ignored by browsers) | Low | CWE-1021 |
| CSP hardening directives | missing `upgrade-insecure-requests` / `form-action` / `object-src` | Info | CWE-693 |
| Cache-Control value | data-bearing response marked cacheable public | Low | CWE-524 |

## Cookies

| Check | Typical finding | Severity | References |
|---|---|---|---|
| Per-cookie attributes | session cookie missing Secure/HttpOnly/SameSite | Medium | CWE-1004, CWE-352 |
| SameSite=None | without Secure | Medium | CWE-352 |
| Session ID entropy | predictable / short session identifiers | Medium | CWE-330/331 |

## Technology fingerprint

| Check | Typical finding | Severity | References |
|---|---|---|---|
| Header/HTML/cookie markers | stack identified (informational) | Info | — |
| Version disclosure | exact version of jQuery/WordPress/etc. visible | Medium | CWE-200, OWASP A06 |

## JavaScript libraries

| Check | Typical finding | Severity | References |
|---|---|---|---|
| Library inventory | loaded libraries + versions (informational) | Info | — |
| Version risk | jQuery < 3.5.0 (CVE-2020-11022/11023), Bootstrap < 3.4.1 (CVE-2019-8331) | Medium | CWE-1104, OWASP A06 |
| Lifecycle | AngularJS 1.x / Vue 2 / Moment.js end-of-life | Low | CWE-1104 |

## Secret scan (page source)

| Check | Typical finding | Severity | References |
|---|---|---|---|
| Cloud/service keys | AWS `AKIA…`, Stripe `sk_live_…`, GitHub `ghp_…`, Slack `xox…`, Google `AIza…` | Critical/High | CWE-798, OWASP A02 |
| Private key blocks | `-----BEGIN PRIVATE KEY-----` in markup | Critical | CWE-321 |
| Hard-coded assignments | `api_key = "…"` in inline script | Medium | CWE-798 |
| Internal hostnames | `*.local` / `*.internal` / `*.corp` in markup | Low | CWE-200 |

Evidence is always redacted (first 8 characters + length only).

## HTML audit

| Check | Typical finding | Severity | References |
|---|---|---|---|
| Form action | submits to HTTP | High | CWE-319 |
| Password via GET | password in URL/logs | Medium | CWE-598 |
| Mixed content | HTTP subresources on HTTPS page | Medium | CWE-311 |
| Subresource Integrity | third-party scripts without hashes | Low | CWE-353, OWASP A08 |
| HTML comments | sensitive keywords | Low | CWE-200 |
| Internal IPs | private addresses in markup | Low | CWE-200 |
| Cache-Control | form pages cacheable by shared proxies | Low | CWE-524 |

## Well-known files

| Check | Typical finding | Severity | References |
|---|---|---|---|
| robots.txt | sensitive Disallow entries disclosed | Low | CWE-538 |
| security.txt / sitemap | existence notes | Info | — |

## DNS email security

| Check | Typical finding | Severity | References |
|---|---|---|---|
| SPF | missing / `+all` permissive | Medium / High | CWE-290, OWASP A07 |
| DMARC | missing / `p=none` monitor-only | Medium / Low | CWE-290 |
| CAA | no issuance constraints | Info | CWE-295 |
| MX | inventory | Info | — |

## Sensitive paths (safe-active)

71 read-only probes with content-signature verification: `.git/HEAD`, `.git/config`, `.env`, `.env.backup`, `.aws/credentials`, `config.php.bak`, `backup.zip`, `backup.tar.gz`, `dump.sql`, `db.sql`, `.htaccess`, `.htpasswd`, `.DS_Store`, `phpinfo.php`, `info.php`, `server-status`, `server-info`, `/actuator`, `/actuator/health`, `composer.json`, `composer.lock`, `package.json`, `web.config`, `WEB-INF/web.xml`, `.svn/entries`, `.svn/wc.db`, `swagger.json`, `openapi.json`, `graphql`, `phpmyadmin`, `admin`, `wp-login.php`, `debug`.

| Severity class | Example | Severity | References |
|---|---|---|---|
| Credential/source files | `.git`, `.env`, `.aws/credentials`, SQL dumps | Critical | CWE-541, OWASP A05 |
| Debug/config surfaces | phpinfo, actuator, `WEB-INF/web.xml` | High/Medium | CWE-200/489 |
| Dependency manifests | composer/package files | Low/Medium | CWE-200, OWASP A06 |
| Panels/endpoints | admin, wp-login, graphql | Info | CWE-798 |

## Crawler (safe-active)

| Check | Typical finding | Severity | References |
|---|---|---|---|
| Internal 5xx | stack-trace disclosure | Medium | CWE-209 |
| Mixed content on pages | HTTP subresources | Medium | CWE-311 |
| Internal IPs on pages | topology leak | Low | CWE-200 |
