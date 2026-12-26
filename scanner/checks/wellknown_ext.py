"""Extended .well-known endpoints + security.txt quality + sitemap parse."""
import re
from urllib.parse import urljoin

from .finding import finding
from ..http_client import safe_fetch


def run(ctx):
    _openid(ctx)
    _change_password(ctx)
    _security_txt_quality(ctx)
    _sitemap(ctx)


def _openid(ctx):
    resp = safe_fetch(urljoin(ctx.url, "/.well-known/openid-configuration"))
    ctx.meta["crawl"]["requests"] += 1
    if not resp:
        return
    if resp.status == 200 and '"issuer"' in resp.body[:2000]:
        ctx.meta["oidc_issuer"] = "present"
        ctx.add("OpenID configuration", "INFO",
                "OIDC discovery endpoint is public (identity provider exposure).")
    elif resp.status == 200 and resp.is_html():
        pass  # soft-404 SPA — not a real discovery document


def _change_password(ctx):
    resp = safe_fetch(urljoin(ctx.url, "/.well-known/change-password"))
    ctx.meta["crawl"]["requests"] += 1
    if not resp:
        return
    if resp.status in (200, 301, 302, 307, 308) and not resp.is_html():
        ctx.add("change-password well-known", "INFO",
                "Password-change entrypoint discoverable (W3C convention).")


def _security_txt_quality(ctx):
    resp = safe_fetch(urljoin(ctx.url, "/.well-known/security.txt"))
    ctx.meta["crawl"]["requests"] += 1
    if not resp or resp.status != 200 or resp.is_html():
        return
    text = resp.text[:2000]
    if "Contact:" not in text:
        ctx.add("security.txt quality", "WARN", "File exists but has no Contact field.",
                finding("security.txt missing Contact field", "Low", "High",
                        "Information disclosure",
                        "RFC 9116 requires a Contact so that people who find a real "
                        "vulnerability have an official channel. Without it, researchers "
                        "either report nowhere (issue stays unfixed) or post it publicly — "
                        "the exact outcome the file exists to prevent.",
                        "security.txt body lacks 'Contact:'",
                        "Add Contact: mailto:security@example.com (and Expires) to "
                        "security.txt.", ["CWE-1051", "OWASP A05:2021"]))
    elif "Expires:" not in text:
        ctx.add("security.txt quality", "INFO", "Contact present; Expires field missing "
                "(RFC 9116 recommends it).")
    else:
        ctx.add("security.txt quality", "PASS", "Contact and Expires fields present.")


def _sitemap(ctx):
    resp = safe_fetch(urljoin(ctx.url, "/sitemap.xml"))
    ctx.meta["crawl"]["requests"] += 1
    if not resp or resp.status != 200 or resp.is_html():
        return
    urls = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", resp.text[:100_000])
    if urls:
        ctx.meta["sitemap_urls"] = len(urls)
        ctx.add("Sitemap inventory", "INFO",
                f"{len(urls)} URL(s) declared in sitemap.xml.")
        # admin-ish URLs publicly declared
        juicy = [u for u in urls
                 if re.search(r"(admin|login|user|account|backup|config|test)", u, re.I)][:5]
        if juicy:
            ctx.add("Sitemap sensitive URLs", "WARN", "; ".join(juicy),
                    finding("Sitemap publicly lists privileged URLs", "Low", "High",
                            "Information disclosure",
                            "The sitemap hands out exact addresses of admin or account "
                            "pages — reconnaissance that normally costs an attacker "
                            "brute-forcing dictionaries is given away for free in one "
                            "XML file.",
                            "; ".join(juicy),
                            "Do not list authentication-gated paths in the public sitemap.",
                            ["CWE-538", "OWASP A01:2021"]))
