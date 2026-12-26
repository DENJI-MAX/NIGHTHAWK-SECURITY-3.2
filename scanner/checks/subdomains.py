"""Subdomain & external-DNS inventory (pure DNS queries — no HTTP traffic).

Resolves a list of common subdomain names, reports which ones exist, flags
publicly reachable non-production environments, and detects dangling CNAMEs
that point at takeover-prone services. This mirrors what an attacker does in
reconnaissance with tools like sublist3r/amass — but with zero requests to the
target web server itself.
"""
import re

from .. import minidns
from .finding import finding

COMMON_SUBS = [
    "www", "mail", "webmail", "smtp", "imap", "pop", "ns1", "ns2", "ftp",
    "cpanel", "webdisk", "api", "admin", "portal", "vpn", "remote", "m",
    "staging", "dev", "test", "demo", "beta", "git", "gitlab", "jenkins", "ci",
    "jira", "sso", "auth", "oauth", "cdn", "static", "img", "assets", "app",
    "shop", "store", "blog", "forum", "status", "dashboard",
]

NON_PROD = re.compile(r"^(staging|dev|test|demo|beta|qa|uat|preprod)", re.I)

# Services where an unused CNAME can be claimed by registering the target
# resource (documented "subdomain takeover" classes — detection only here).
TAKEOVER_PRONE = (
    "herokuapp.com", "azurewebsites.net", "github.io", "netlify.app",
    "netlify.com", "vercel.app", "fastly.net", "myshopify.com", "pantheon.io",
    "surge.sh", "webflow.io", "cloudfront.net", "s3.amazonaws.com",
    "wordpress.com", "readme.io", "helpscoutdocs.com", "cargo.site",
)

# CNAME target suffix → service name (for accurate reporting)
TAKEOVER_NAMES = {
    "herokuapp.com": "Heroku", "azurewebsites.net": "Azure App Service",
    "github.io": "GitHub Pages", "netlify.app": "Netlify", "netlify.com": "Netlify",
    "vercel.app": "Vercel", "fastly.net": "Fastly", "myshopify.com": "Shopify",
    "pantheon.io": "Pantheon", "surge.sh": "Surge.sh", "webflow.io": "Webflow",
    "cloudfront.net": "CloudFront distribution", "s3.amazonaws.com": "AWS S3 bucket",
    "wordpress.com": "WordPress.com", "readme.io": "Readme.io",
    "helpscoutdocs.com": "HelpScout", "cargo.site": "Cargo",
}


def run(ctx):
    domain = ctx.host
    found = []
    for sub in COMMON_SUBS:
        if ctx.out_of_time():
            break
        name = f"{sub}.{domain}"
        ips = minidns.a_records(name)
        if ips:
            found.append((name, ips[0]))
        else:
            cnames = minidns.cname_records(name)
            if cnames:
                found.append((name, cnames[0]))
                _check_takeover(ctx, name, cnames[0])

    ctx.meta["subdomains"] = [{"name": n, "ip": ip} for n, ip in found]
    if found:
        ctx.add("Subdomain inventory", "INFO",
                f"{len(found)} public subdomain(s) resolve: " +
                ", ".join(n for n, _ in found[:12]))
    else:
        ctx.add("Subdomain inventory", "INFO", "No common subdomains resolve.")

    non_prod = [n for n, _ in found if NON_PROD.search(n.split(".")[0])]
    if non_prod:
        ctx.add("Non-production subdomains", "WARN", "; ".join(non_prod),
                finding("Non-production environments exposed to the public internet",
                        "Medium", "High", "Attack surface",
                        "staging/dev/test systems are usually built with relaxed "
                        "debugging, older code, weak authentication and verbose errors. "
                        "Attackers deliberately hunt for them because they often expose "
                        "what production guards: databases, admin panels, test accounts "
                        "with predictable passwords.",
                        "; ".join(non_prod),
                        "Restrict non-production environments to internal networks or "
                        "VPN; never expose debug modes or test credentials publicly.",
                        ["CWE-489", "OWASP A05:2021"]))


def _check_takeover(ctx, name, target):
    suffix = next((s for s in TAKEOVER_PRONE if target.lower().endswith(s)), None)
    if not suffix:
        return
    # Dangling only when the CNAME target itself no longer resolves.
    if minidns.a_records(target):
        ctx.add(f"External CNAME: {name}", "INFO", f"→ {target} (healthy)")
        return
    service = TAKEOVER_NAMES.get(suffix, suffix)
    ctx.add(f"Dangling CNAME: {name}", "FAIL", f"→ {target} (target does not resolve)",
            finding(f"Possible dangling subdomain takeover: {name}", "High", "Medium",
                    "DNS security",
                    f"The CNAME points to a {service} resource that no longer exists. "
                    f"In documented takeover cases, an attacker who can provision a new "
                    f"{service} resource at that exact address instantly gains control of "
                    f"{name}: cookies for the parent domain get read, users see attacker-"
                    f"controlled content on a subdomain of your trusted name, and "
                    f"phishing 'login' pages inherit your TLS certificate.",
                    f"CNAME {name} → {target}; target has no A record",
                    "Delete the stale DNS record, or re-provision the target resource "
                    "before a claimer takes the address.",
                    ["CWE-350", "OWASP A05:2021"]))
