"""HTML markup audit: forms, mixed content, SRI, comments, internal IPs, autocomplete."""
import re
from urllib.parse import urljoin, urlparse

from .finding import finding

IPV4_PRIVATE = re.compile(rb"(?:\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\b192\.168\.\d{1,3}\.\d{1,3}\b|\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b)")
EMAIL = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
SENSITIVE_COMMENT = re.compile(r"(password|passwd|secret|token|api[_-]?key|credential|debug|todo|hack|fixme|internal|admin only|deprecated)", re.I)
SENSITIVE_COMMENT_FA = re.compile(r"(رمز|پسورد|سری|توکن|کلید|داخلی)")


def run(ctx):
    resp = ctx.main()
    if not resp:
        ctx.add("HTML audit", "INFO", "No response available.")
        return
    ctx.add("HTTP response", "PASS" if resp.status < 500 else "WARN",
            f"HTTP {resp.status} in {resp.elapsed:.2f}s")
    if resp.header("location"):
        ctx.add("Redirect", "INFO", f"Not followed: {resp.header('location')[:150]}")
    if resp.status in (401, 403):
        ctx.add("Target access", "WARN",
                f"Target returned HTTP {resp.status} to the assessment client; "
                "page-level checks are limited this run.",
                finding("Target blocks automated assessment clients", "Info", "High",
                        "Access control",
                        "The server answers automated clients with an access-denied response. "
                        "Some page-level weaknesses cannot be observed in this run; rescan "
                        "with an allowed client policy for full coverage.",
                        f"HTTP {resp.status} on main document.",
                        "This is informational for assessment: allow-list the scanner's "
                        "user-agent if full automated coverage is desired.",
                        ["CWE-799"]))

    if not resp.is_html():
        ctx.add("HTML audit", "INFO", "Response is not HTML.")
        return

    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(resp.body, "html.parser")
    except ImportError:
        ctx.add("HTML audit", "INFO", "BeautifulSoup unavailable.")
        return

    audit_forms(ctx, resp, soup)
    audit_links(ctx, resp, soup)
    audit_mixed_content(ctx, resp, soup)
    audit_sri(ctx, resp, soup)
    audit_comments(ctx, resp)
    audit_internal_ips(ctx, resp)
    audit_cache(ctx, resp)


def audit_forms(ctx, resp, soup):
    parsed = urlparse(ctx.url)
    forms = soup.find_all("form")[:40]
    for form in forms:
        action = urljoin(ctx.url, form.get("action") or ctx.url)
        method = (form.get("method") or "get").upper()
        inputs = form.find_all(["input", "textarea", "select"])
        has_password = any((i.get("type") or "").lower() == "password" for i in inputs)
        ctx.meta["forms"].append({"method": method, "action": action,
                                   "input_count": len(inputs),
                                   "password": has_password})
        if parsed.scheme == "https" and urlparse(action).scheme == "http":
            ctx.add("Mixed-content form action", "FAIL", action,
                    finding("Form submits to unencrypted HTTP", "High", "High", "Forms",
                            "Every value typed into this form — username, password, message "
                            "— crosses the network in plaintext. Anyone on the path (Wi-Fi "
                            "sniffer, proxy, compromised router) reads the credentials directly, "
                            "even though the page itself is served over HTTPS.",
                            action, "Point the form action at an https:// URL.",
                            ["CWE-319", "OWASP A02:2021"]))
        if has_password and method == "GET":
            ctx.add("Password sent via GET", "WARN", action,
                    finding("Password field submitted with GET", "Medium", "High", "Forms",
                            "GET places the password inside the URL, which is written into "
                            "server access logs, browser history, shared links and Referer "
                            "headers — the password leaks into at least four places besides "
                            "the request itself.",
                            f"action={action} method=GET",
                            "Use method=POST and an encrypted transport for password forms.",
                            ["CWE-598", "OWASP A01:2021"]))
        if has_password and (form.get("autocomplete") or "").lower() == "on":
            ctx.add("Autocomplete on password field", "INFO", action)
    if not forms:
        ctx.add("HTML forms", "INFO", "No forms found on main page.")
    else:
        ctx.add("HTML forms", "PASS", f"{len(forms)} form(s) inventoried; none submitted.")


def audit_links(ctx, resp, soup):
    links = ctx.meta.setdefault("links", [])
    for a in soup.find_all("a", href=True):
        dest = urljoin(ctx.url, a["href"])
        if urlparse(dest).hostname == ctx.host and dest not in links and len(links) < 60:
            links.append(dest)


def audit_mixed_content(ctx, resp, soup):
    parsed = urlparse(ctx.url)
    if parsed.scheme != "https":
        return
    mixed = []
    for tag, attr in (("script", "src"), ("img", "src"), ("iframe", "src"),
                      ("link", "href"), ("object", "data"), ("video", "src")):
        for el in soup.find_all(tag):
            val = el.get(attr, "")
            if val.startswith("http://"):
                mixed.append(f"{tag}: {val[:120]}")
    if mixed:
        ctx.add("Mixed content", "WARN", f"{len(mixed)} HTTP resource(s) on HTTPS page.",
                finding("HTTPS page references HTTP resources", "Medium", "High",
                        "Mixed content",
                        "An on-path attacker rewrites the unencrypted script/image in transit. "
                        "Browsers block active mixed content, but passive content (images, "
                        "parts of the UI) and upgrade-insecure false-negatives still leak "
                        "visitor data and break the padlock trust model.",
                        "; ".join(mixed[:5]),
                        "Serve every subresource over HTTPS; add upgrade-insecure-requests CSP "
                        "during migration.", ["CWE-311", "OWASP A02:2021"]))
    else:
        ctx.add("Mixed content", "PASS", "No HTTP subresources found.")


def audit_sri(ctx, resp, soup):
    missing_sri = []
    for script in soup.find_all("script", src=True):
        src = script["src"]
        full = urljoin(ctx.url, src)
        if urlparse(full).hostname and urlparse(full).hostname != ctx.host and not script.get("integrity"):
            missing_sri.append(full[:120])
    if missing_sri:
        ctx.add("Subresource Integrity", "WARN", f"{len(missing_sri)} third-party script(s) without SRI.",
                finding("Third-party scripts loaded without integrity hashes", "Low", "High",
                        "Supply chain",
                        "The CDN serving that script can be compromised — or hijacked via "
                        "DNS/BGP — and silently replace it with malicious code that runs with "
                        "your site's full privileges on every visitor's browser. integrity= "
                        "hashes would make the browser refuse the tampered file.",
                        "; ".join(missing_sri[:4]),
                        "Add integrity=\"sha384-...\" and crossorigin attributes to external "
                        "<script>/<link> tags where the CDN supports it.",
                        ["CWE-353", "OWASP A08:2021 - Software and Data Integrity Failures"]))
    else:
        ctx.add("Subresource Integrity", "PASS", "External scripts carry integrity hashes (or none loaded).")


def audit_comments(ctx, resp):
    text = resp.text
    comments = re.findall(r"<!--(.*?)-->", text, re.S)[:200]
    hits = []
    for c in comments:
        if SENSITIVE_COMMENT.search(c) or SENSITIVE_COMMENT_FA.search(c):
            hits.append(c.strip()[:120])
    if hits:
        ctx.add("HTML comments", "WARN", f"{len(hits)} comment(s) with sensitive keywords.",
                finding("Sensitive-looking HTML comments left in production", "Low", "Medium",
                        "Information disclosure",
                        "Comments are visible with view-source. Leaked credentials, API keys, "
                        "debug flags or internal hostnames give an attacker direct shortcuts: "
                        "no discovery phase needed for the parts of the infrastructure they "
                        "reveal.",
                        " | ".join(hits[:3]),
                        "Strip debug/sensitive comments from production builds.",
                        ["CWE-200", "OWASP A01:2021"]))
    emails = sorted(set(EMAIL.findall(text)))[:10]
    if emails:
        ctx.meta["emails"] = emails
    else:
        ctx.add("HTML comments", "PASS", "No sensitive comments detected.")


def audit_internal_ips(ctx, resp):
    hits = [ip.decode() for ip in IPV4_PRIVATE.findall(resp.body)[:5]]
    if hits:
        ctx.add("Internal IP leakage", "WARN", f"{len(hits)} private IP(s) in markup.",
                finding("Private/internal IP addresses in page source", "Low", "High",
                        "Information disclosure",
                        "Internal network topology (real server IPs behind the CDN/proxy) is "
                        "exposed in the public HTML. Attackers use these to bypass the WAF/CDN "
                        "and talk directly to the origin server, or to map the internal "
                        "address space once inside the network perimeter.",
                        "; ".join(hits),
                        "Remove internal IPs from public markup and templates.",
                        ["CWE-200", "OWASP A01:2021"]))


def audit_cache(ctx, resp):
    cache = resp.header("cache-control", "")
    has_forms = bool(ctx.meta.get("forms"))
    if has_forms and ("no-store" not in cache.lower() and "private" not in cache.lower() and "no-cache" not in cache.lower()):
        ctx.add("Cache-Control on form pages", "WARN", f"Cache-Control: {cache or 'absent'}",
                finding("Form-bearing page may be stored by shared caches", "Low", "Medium",
                        "Caching",
                        "Responses served without no-store can be cached by shared/intermediate "
                        "proxies. If server-rendered pages echo user input or personal data, "
                        "a later user on the same proxy can receive the previous user's cached "
                        "page — a documented cache-leak class of data exposure.",
                        f"Cache-Control: {cache or 'absent'}; page contains forms.",
                        "Send Cache-Control: no-store on pages containing user data.",
                        ["CWE-524", "OWASP A05:2021"]))
