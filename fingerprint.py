"""Technology fingerprint: headers, HTML markers, cookie names, script paths."""
import re

from .finding import finding
from ..http_client import safe_fetch

HTML_MARKERS = [
    (r"/wp-content/|/wp-includes/|name=.generator.\s+content=.WordPress", "WordPress CMS"),
    (r"misc/drupal\.js|/sites/all/|Drupal\.settings", "Drupal CMS"),
    (r"/media/system/js/|Joomla!", "Joomla CMS"),
    (r"data-sitekey=", "Cloudflare Turnstile / reCAPTCHA"),
    (r"cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com", "Public CDN (jsdelivr/unpkg/cdnjs)"),
    (r"bootstrap(?:\.min)?\.(?:js|css)|bootstrap-[0-9]", "Bootstrap framework"),
    (r"jquery[.-]?[0-9]", "jQuery"),
    (r"react(-dom)?[.-]?min\.js|__NEXT_DATA__|_next/static", "React / Next.js"),
    (r"vue(?:\.min)?\.js|__NUXT__|/_nuxt/", "Vue / Nuxt"),
    (r"angular(?:\.min)?\.js|ng-app=", "AngularJS"),
    (r"laravel_session|XSRF-TOKEN", "Laravel (session cookies)"),
    (r"CI_SESSION|csrf_token_names", "CodeIgniter (session cookie)"),
    (r"PHPSESSID", "PHP (session cookie)"),
    (r"JSESSIONID", "Java / JSP application server"),
    (r"ASP\.NET_SessionId|__ASP.NET|X-AspNet", "ASP.NET"),
    (r"cf-ray|cloudflare", "Cloudflare CDN"),
    (r"netlify|vercel\.app|amplify", "Jamstack host"),
    (r"GoogleAnalyticsObject|gtag\(", "Google Analytics / GTM"),
]

BANNER_VERSION = re.compile(r"[a-z-]+\s*[/:\s]\s*v?(\d+[\w.\-]*)", re.I)


def _meta_from_html(ctx, soup):
    text = str(soup)
    detected = []
    for pattern, label in HTML_MARKERS:
        if re.search(pattern, text, re.I):
            detected.append(label)
    gen = soup.find("meta", attrs={"name": re.compile("generator", re.I)})
    if gen and gen.get("content"):
        detected.append(f"Generator: {gen['content']}")
    return detected


def run(ctx):
    resp = ctx.main()
    if not resp:
        ctx.add("Technology fingerprint", "INFO", "No response available.")
        return
    detected = []
    # From headers
    for key in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                "x-generator", "x-runtime", "via", "x-drupal-cache"):
        if resp.header(key):
            detected.append(f"{key}: {resp.header(key)}")
    # From cookies
    for cookie in resp.cookie_headers():
        name = cookie.split("=", 1)[0].strip()
        for pattern, label in HTML_MARKERS:
            if re.search(pattern, name, re.I) and label not in detected:
                detected.append(label)
    # From HTML
    if resp.is_html():
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(resp.body, "html.parser")
            detected.extend(_meta_from_html(ctx, soup))
        except ImportError:
            ctx.add("Technology fingerprint", "INFO", "BeautifulSoup unavailable.")
    # From favicon (passive existence check only in safe-active)
    if ctx.active and not detected:
        fav = safe_fetch(f"{ctx.url.rstrip('/')}/favicon.ico")
        if fav and fav.status == 200:
            detected.append("favicon.ico present (200)")
    # Deduplicate
    seen, unique = set(), []
    for d in detected:
        if d.lower() not in seen:
            seen.add(d.lower())
            unique.append(d)
    ctx.meta["technologies"] = list(ctx.meta["technologies"]) + unique

    if unique:
        ctx.add("Technology fingerprint", "INFO",
                "; ".join(unique[:12]))
    else:
        ctx.add("Technology fingerprint", "INFO", "No obvious technology markers detected.")

    # Version exposure on specific well-known components
    for tech in unique:
        m = re.search(r"(jQuery|WordPress|Bootstrap|PHP|Apache|nginx|Drupal)[^\d]*(\d+[\w.\-]*)", tech)
        if m and m.group(2):
            name, version = m.group(1), m.group(2)
            ctx.add(f"Version disclosure: {name}", "WARN", f"{name} {version}",
                    finding(f"Outdated / disclosed version: {name} {version}", "Medium",
                            "Medium", "Information disclosure",
                            f"The exact {name} version is publicly visible. Attackers match it "
                            f"against public CVE databases (e.g. {name} has documented XSS/prototype-pollution "
                            "and RCE advisories for older releases) and fire the matching exploit "
                            "without any discovery phase.",
                            tech,
                            f"Upgrade {name} to the latest release and stop printing versions in "
                            "public assets (jquery-migrate/min map, meta generator).",
                            ["CWE-200", "OWASP A06:2021 - Vulnerable and Outdated Components"]))
