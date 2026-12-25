"""robots.txt / security.txt / sitemap review."""
import re
from urllib.parse import urljoin

from .finding import finding
from ..http_client import safe_fetch


def run(ctx):
    for path, name in (("/robots.txt", "robots.txt"),
                       ("/.well-known/security.txt", "security.txt"),
                       ("/sitemap.xml", "sitemap.xml")):
        resp = safe_fetch(urljoin(ctx.url, path))
        if not resp:
            ctx.add(name, "INFO", "Could not retrieve.")
            continue
        ctx.meta["crawl"]["requests"] += 1
        if path == "/robots.txt" and resp.status == 200 and resp.is_html() is False or path == "/robots.txt":
            _robots(ctx, resp)
        else:
            ctx.add(name, "INFO", f"HTTP {resp.status}")


def _robots(ctx, resp):
    if resp.status != 200:
        ctx.add("robots.txt", "INFO", f"HTTP {resp.status}")
        return
    text = resp.text[:5000]
    disallow = [d.strip() for d in re.findall(r"(?im)^Disallow:\s*(.+)$", text)]
    sensitive = [d for d in disallow if re.search(r"(admin|backup|config|secret|priv|internal|\.git|\.env|db|dump|panel|manager|api)", d, re.I)]
    ctx.meta["robots_disallow"] = disallow[:30]
    if sensitive:
        joined = "; ".join(sensitive[:6])
        ctx.add("robots.txt sensitive entries", "WARN", joined,
                finding("robots.txt discloses sensitive directory names", "Low", "High",
                        "Information disclosure",
                        "robots.txt is the first file every attacker reads. The Disallow lines "
                        "are effectively a free map of your most interesting directories — "
                        "backup folders, admin panels, dumps — the attacker now requests "
                        "exactly those paths instead of guessing.",
                        joined,
                        "Keep sensitive paths out of robots.txt; protect them with "
                        "authentication and return 404 for unauthorized users instead.",
                        ["CWE-538", "OWASP A01:2021"]))
    elif disallow:
        ctx.add("robots.txt", "INFO", f"{len(disallow)} Disallow entries (routine).")
    else:
        ctx.add("robots.txt", "PASS", "Accessible, no sensitive entries detected.")
