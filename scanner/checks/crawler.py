"""Same-host limited crawl: link inventory, broken/internal pages, per-page audits."""
import re
from urllib.parse import urljoin, urlparse

from .finding import finding
from ..http_client import safe_fetch

MAX_PAGES = 8

IPV4_PRIVATE = re.compile(rb"(?:\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\b192\.168\.\d{1,3}\.\d{1,3}\b|\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b)")


def run(ctx):
    resp = ctx.main()
    if not resp or not resp.is_html():
        ctx.add("Site crawl", "INFO", "Main page unavailable or not HTML.")
        return
    if ctx.out_of_time():
        ctx.add("Site crawl", "WARN", "Time budget reached; crawl skipped.")
        return
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(resp.body, "html.parser")
    queue = []
    seen = {ctx.url}
    for a in soup.find_all("a", href=True):
        dest = urljoin(ctx.url, a["href"])
        p = urlparse(dest)
        if p.hostname == ctx.host and p.scheme in ("http", "https") \
           and not p.query and not p.fragment and dest not in seen and len(queue) < MAX_PAGES:
            seen.add(dest)
            queue.append(dest)
    queue = queue[:MAX_PAGES]

    pages_meta = [{"url": ctx.url, "title": _title(soup), "status": resp.status,
                   "headers": resp.headers}]
    errors, mixed_pages, private_hits = [], [], []
    for url in queue:
        pr = safe_fetch(url)
        ctx.meta["crawl"]["requests"] += 1
        if pr is None:
            continue
        pages_meta.append({"url": url, "title": None, "status": pr.status,
                           "headers": pr.headers})
        if pr.status >= 500:
            errors.append(f"{url} → {pr.status}")
        if urlparse(url).scheme == "https" and pr.is_html():
            for src in re.findall(r'(?:src|href)=["\'](http://[^"\']+)', pr.text):
                mixed_pages.append(f"{url} → {src[:80]}")
        if pr.body:
            private_hits.extend(h.decode() for h in IPV4_PRIVATE.findall(pr.body)[:2])
        ctx.meta["crawl"]["pages_fetched"] += 1

    ctx.meta["pages"] = pages_meta
    ctx.add("Site crawl", "PASS",
            f"{ctx.meta['crawl']['pages_fetched']} internal page(s) fetched; "
            f"{len(ctx.meta.get('links', []))} links inventoried. No forms submitted.")

    if errors:
        ctx.add("Internal server errors", "WARN", "; ".join(errors[:3]),
                finding("Internal pages return HTTP 5xx", "Medium", "High",
                        "Availability & disclosure",
                        "Error pages frequently dump stack traces with absolute paths, "
                        "framework versions and sometimes database errors to anyone who "
                        "requests them. Beyond downtime, this hands an attacker precise "
                        "stack information for targeted exploits.",
                        "; ".join(errors[:3]),
                        "Return generic error pages to the public; log details server-side.",
                        ["CWE-209", "OWASP A05:2021"]))
    if mixed_pages:
        ctx.add("Crawl: mixed content on internal pages", "WARN",
                f"{len(mixed_pages)} reference(s).",
                finding("Mixed content on crawled pages", "Medium", "High", "Mixed content",
                        "Same risk as main-page mixed content: an on-path attacker rewrites "
                        "unencrypted subresources on those pages to tamper with content "
                        "or script behavior.",
                        "; ".join(mixed_pages[:4]),
                        "Serve every subresource over HTTPS.",
                        ["CWE-311", "OWASP A02:2021"]))
    if private_hits:
        ctx.add("Crawl: internal IPs", "WARN", "; ".join(set(private_hits)[:4]),
                finding("Internal IPs in crawled pages", "Low", "High",
                        "Information disclosure",
                        "Crawled internal pages leak private addresses that map the "
                        "backend topology and let attackers bypass edge protection to hit "
                        "origin servers directly.",
                        "; ".join(set(private_hits)[:4]),
                        "Remove internal IPs from public markup.",
                        ["CWE-200", "OWASP A01:2021"]))


def _title(soup):
    if soup.title and soup.title.string:
        return soup.title.string.strip()[:80]
    return None
