"""Security headers + Content-Security-Policy deep analysis + CORS probe."""
import re
from urllib.parse import urlparse

from .finding import finding

HEADER_TESTS = [
    ("Content-Security-Policy", "content-security-policy", "Medium", "CWE-79",
     "OWASP A03:2021 - Injection", "XSS"),
    ("Strict-Transport-Security", "strict-transport-security", "Medium", "CWE-319",
     "OWASP A02:2021", "Transport"),  # presence itself logged in transport.finalize
    ("X-Frame-Options / frame-ancestors", "x-frame-options", "Medium", "CWE-1021",
     "OWASP A05:2021 - Security Misconfiguration", "Clickjacking"),
    ("X-Content-Type-Options", "x-content-type-Options", "Low", "CWE-430",
     "OWASP A05:2021", "HTTP headers"),
    ("Referrer-Policy", "referrer-policy", "Low", "CWE-200",
     "OWASP A01:2021 - Broken Access Control", "Information disclosure"),
    ("Permissions-Policy", "permissions-policy", "Low", "CWE-732",
     "OWASP A05:2021", "HTTP headers"),
    ("Cross-Origin-Opener-Policy", "cross-origin-opener-policy", "Info", "CWE-1022",
     "OWASP A05:2021", "HTTP headers"),
    ("Cross-Origin-Embedder-Policy", "cross-origin-embedder-policy", "Info", "CWE-1022",
     "OWASP A05:2021", "HTTP headers"),
]


def run(ctx):
    resp = ctx.main()
    if not resp:
        ctx.add("Security headers", "INFO", "No main response available.")
        return
    headers = resp.headers

    for label, key, severity, cwe, owasp, category in HEADER_TESTS:
        if key == "strict-transport-security":
            continue  # handled by transport.finalize for multi-page coverage
        if key not in headers:
            ctx.add(label, "WARN", "Header not observed.",
                    _missing_finding(label, severity, cwe, owasp, category))
        else:
            ctx.add(label, "PASS", headers[key][:120])

    csp_analyze(ctx, headers)
    server_banner(ctx, headers)


def _missing_finding(label, severity, cwe, owasp, category):
    scenarios = {
        "Content-Security-Policy": (
            "Without CSP, a single successful HTML injection — via a comment field, a URL "
            "parameter reflected into the page, or a compromised third-party script — lets "
            "the attacker execute arbitrary JavaScript in visitors' browsers: cookie theft "
            "(session hijack), credential capture on fake overlays, keylogging, and "
            "full DOM control. CSP would have blocked the inline/foreign script."),
        "X-Frame-Options / frame-ancestors": (
            "The site can be silently embedded inside an attacker-controlled page with a "
            "transparent overlay. The victim believes they are clicking a harmless button but "
            "actually click a real element of your site (login button, 'delete account', "
            "payment confirm) — classic clickjacking / UI redress attack."),
        "X-Content-Type-Options": (
            "If a JSON or text endpoint is ever sniffed as HTML by older browsers, an "
            "attacker who can influence that content gains stored script execution. "
            "'nosniff' closes that ambiguity."),
        "Referrer-Policy": (
            "Your URLs — including reset-password tokens, session IDs in paths, or admin "
            "paths — leak as Referer to every third-party link and analytics script on the "
            "page; an attacker who compromises one of those scripts harvests them."),
        "Permissions-Policy": (
            "Every iframe or embedded ad on the page can silently request camera, "
            "microphone, or geolocation permission prompts styled to look like your site, "
            "harvesting sensitive data in your name."),
        "Cross-Origin-Opener-Policy": (
            "A link the user clicks to an attacker page keeps a window handle to your site "
            "(same-opener window), letting the attacker page navigate your tab to a "
            "phishing clone — used in tab-nabbing attacks."),
        "Cross-Origin-Embedder-Policy": (
            "Without COEP/COOP hardening, Spectre-class side-channel issues in browsers "
            "remain easier to exploit against your visitors through cross-origin isolation gaps."),
    }
    fixes = {
        "Content-Security-Policy": "Start with default-src 'self'; object-src 'none'; "
                                   "base-uri 'self'; frame-ancestors 'self' — tighten in Report-Only mode first.",
        "X-Frame-Options / frame-ancestors": "Send frame-ancestors 'self' via CSP, or X-Frame-Options: SAMEORIGIN.",
        "X-Content-Type-Options": "Send X-Content-Type-Options: nosniff on all responses.",
        "Referrer-Policy": "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer for sensitive pages).",
        "Permissions-Policy": "Send Permissions-Policy: camera=(), microphone=(), geolocation=() plus only what the app uses.",
        "Cross-Origin-Opener-Policy": "Send Cross-Origin-Opener-Policy: same-origin.",
        "Cross-Origin-Embedder-Policy": "Evaluate COEP: require-corp if cross-origin isolation is desired.",
    }
    key_label = label.split(" /")[0]
    return finding(f"Missing security header: {label}", severity, "High", category,
                    scenarios.get(label, "The header's protection is not active, leaving the "
                                   "corresponding browser-side attack path unmitigated."),
                    f"{label} absent from main response.", fixes.get(label, f"Deploy {key_label} appropriately."),
                    [cwe, owasp])


def csp_analyze(ctx, headers):
    csp = headers.get("content-security-policy", "")
    report_only = headers.get("content-security-report-only", "")
    if not csp:
        if report_only:
            ctx.add("CSP mode", "WARN", "CSP present but Report-Only (not enforced).",
                    finding("CSP is report-only, not enforced", "Medium", "High", "CSP",
                            "Report-Only CSP logs violations but blocks nothing — the browser "
                            "still executes every injected script.",
                            f"content-security-report-only: {report_only[:200]}",
                            "Promote the policy to the enforced Content-Security-Policy header "
                            "after reviewing reports.", ["CWE-79", "OWASP A03:2021"]))
        return
    ctx.add("Content-Security-Policy", "PASS", "Present; analyzing directives.")
    issues = []
    has_strict_default = "default-src" in csp and "'none'" in csp.split("default-src", 1)[1].split(";", 1)[0]
    script_part = csp.split("script-src", 1)[1].split(";", 1)[0] if "script-src" in csp else ""
    nonce_or_hash = "nonce-" in csp or "sha256-" in csp
    # unsafe-inline is ignored by browsers when a nonce/hash is present — not a real weakness then
    if "unsafe-inline" in csp and not nonce_or_hash:
        issues.append("unsafe-inline")
    if "unsafe-eval" in csp:
        issues.append("unsafe-eval")
    import re
    if re.search(r"script-src[^;]*\*", csp) or re.search(r"default-src[^;]*\*", csp):
        issues.append("wildcard source")
    # object-src/base-uri inherit from a restrictive default-src — only flag when they don't
    if "object-src" not in csp and not has_strict_default:
        issues.append("object-src unset")
    if "base-uri" not in csp and not has_strict_default:
        issues.append("base-uri unset")
    if issues:
        detail = "; ".join(issues)
        ctx.add("CSP quality", "WARN", f"Weak directives: {detail}",
                finding("Content-Security-Policy contains weak directives", "Medium", "High",
                         "CSP",
                         "With unsafe-inline/unsafe-eval or wildcard sources in script-src, an "
                         "attacker who injects HTML (e.g. via an unsanitized comment or "
                         "reflected parameter) can execute their JavaScript from those "
                         "permitted contexts, defeating CSP: session-cookie theft, DOM "
                         "rewriting and credential phishing overlays remain fully possible.",
                         f"CSP: {csp[:300]}",
                         "Remove unsafe-inline/unsafe-eval from script-src (use nonces or "
                         "hashes), replace wildcards with exact origins, and declare "
                         "object-src 'none' and base-uri 'self'.",
                         ["CWE-79", "OWASP A03:2021"]))
    else:
        ctx.add("CSP quality", "PASS", "No weak directives detected.")


def server_banner(ctx, headers):
    banner = []
    for key in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                "x-generator", "x-runtime", "x-version", "x-drupal-cache", "via"):
        if headers.get(key):
            banner.append(f"{key}: {headers[key]}")
    if not banner:
        return
    text = "; ".join(banner)
    ctx.meta["technologies"].extend(banner)
    versioned = [b for b in banner if re.search(r"/?\d+\.\d+", b)]
    ctx.add("Technology banners", "WARN" if versioned else "INFO", text,
            finding("Server technology version disclosed in headers", "Info", "High",
                    "Information disclosure",
                    "Precise version strings let an attacker query public CVE databases for "
                    "the exact known vulnerabilities of that release, skipping discovery "
                    "and going straight to a proven exploit for your stack.",
                    text, "Remove version details from Server/X-Powered-By and similar headers.",
                    ["CWE-200", "OWASP A05:2021"]))


def cors_probe(ctx):
    """Safe-active: one GET with a foreign Origin; observe the CORS response headers."""
    resp = ctx.main()
    if not resp:
        return
    probe = getattr(ctx, "_probe_response", None)
    if probe is None:
        from ..http_client import safe_fetch
        probe = safe_fetch(ctx.url, extra_headers={"Origin": "https://nighthawk-origin-test.example"})
        ctx._probe_response = probe
        ctx.meta["crawl"]["requests"] += 1
    if not probe:
        return
    acao = probe.header("access-control-allow-origin")
    acac = probe.header("access-control-allow-credentials", "")
    allow = probe.header("access-control-allow-headers")
    expose = probe.header("access-control-expose-headers")
    if acao == "*" and "true" in acac.lower():
        ctx.add("CORS configuration", "FAIL", "ACAO:* with credentials:true.",
                finding("CORS allows any origin together with credentials", "Critical",
                        "High", "CORS",
                        "Any website the victim visits can make authenticated requests to "
                        "your site with the victim's cookies and read the full responses: the "
                        "attacker page reads the CSRF-token, private profile data or JSON "
                        "API responses cross-origin — no exploit payload required, the "
                        "browser itself cooperates.",
                        f"ACAO: {acao}; ACAC: {acac}",
                        "Never combine Access-Control-Allow-Origin: * with credentials; "
                        "reflect only an explicit allow-list of origins.",
                        ["CWE-942", "OWASP A05:2021"]))
    elif acao and acao.startswith("https://") and "nighthawk-origin-test" in acao:
        ctx.add("CORS configuration", "FAIL", f"Origin reflected: {acao}",
                finding("CORS reflects arbitrary origins", "High", "High", "CORS",
                        "The server reflects any supplied Origin back as allowed origin, so "
                        "every attacker site becomes 'trusted' and can read authenticated "
                        "responses cross-origin — same impact as a fully open CORS policy.",
                        f"ACAO: {acao}",
                        "Validate the Origin against a strict allow-list before reflecting it.",
                        ["CWE-942", "OWASP A05:2021"]))
    elif acao == "*":
        ctx.add("CORS configuration", "INFO", f"ACAO:* (public, no credentials).")
    elif acao:
        ctx.add("CORS configuration", "INFO", f"ACAO: {acao[:80]}")
    else:
        ctx.add("CORS configuration", "INFO", "No CORS policy on main document (typical).")
    if expose and any(h.strip().lower() in ("set-cookie", "cookie") for h in expose.split(",")):
        ctx.add("CORS exposed headers", "WARN", f"Expose: {expose[:80]}")
