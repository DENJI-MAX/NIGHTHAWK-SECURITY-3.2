# Architecture

NIGHTHAWK-X 3.2.0 uses a shared assessment engine for both the dashboard and the CLI.

```text
app.py / cli.py
      |
      v
engine.assess(target, profile)
      |
      v
scope.validate_target()      # public-destination validation
      |
      v
checks.run_checks()          # 9 modules, shared Ctx (time budget, counters)
      |
      v
scoring + risk grade         # weighted severity model
      |
      v
storage.save_report()        # SQLite history + data/reports/<id>.json
      |
      v
report.render_*()            # HTML / Markdown exports
```

## Check modules

Each module receives a `Ctx` object carrying the target, profile, lazy main response, time budget and shared metadata. Modules are independent; a failure in one never aborts the run.

| Module | Responsibility |
|---|---|
| `transport` | TLS handshake, certificate expiry/validity, protocol & cipher review, HSTS finalize |
| `headers` | security-header presence, CSP directive audit, CORS probe (safe-active) |
| `cookies` | per-cookie Secure/HttpOnly/SameSite audit |
| `fingerprint` | technology detection from headers, HTML, cookies |
| `html_audit` | forms, mixed content, SRI, comments, internal IPs, cache-control |
| `wellknown` | robots.txt, security.txt, sitemap |
| `dns_records` | SPF / DMARC / CAA / MX via `minidns` |
| `disclosure` | 33 sensitive-path probes (safe-active, signature-verified) |
| `crawler` | same-host crawl ≤ 8 pages (safe-active) |

## Scoring model

`score = min(100, Critical×30 + High×18 + Medium×8 + Low×3)`; letter grades map 0–19 → A, 20–39 → B, 40–59 → C, 60–79 → D, 80+ → F.

## HTTP layer

`http_client` performs single GET/OPTIONS requests with `allow_redirects=False`, certificate verification on, a 600 KB body cap and an 8 s timeout. Every request increments a shared counter so reports can state exactly how much traffic the assessment generated.
