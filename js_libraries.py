"""JavaScript library & version inventory with known-risk hints (detection-only).

Versions are matched against a small table of well-documented public advisories
(real CVE identifiers / vendor EOL announcements). No exploit is attempted and
no advisory is fabricated: when a version matches, the owner is simply pointed
at the public advisory so the component can be upgraded.
"""
import re
from urllib.parse import urljoin, urlparse

from .finding import finding

# (regex applied to script src URLs, library label, capture group index of version)
LIB_PATTERNS = [
    (r"jquery[.-]?(\d+(?:\.\d+){1,3}(?:-\w+)?)", "jQuery"),
    (r"angular(?:\.min)?\.js", "AngularJS"),
    (r"angular/(\d+\.\d+)", "Angular"),
    (r"vue(?:\.min|\.global\.prod)?\.(?:js|mjs)", "Vue"),
    (r"bootstrap(?:\.min|\.bundle\.min)?\.(?:js|mjs)", "Bootstrap"),
    (r"react(?:-dom)?(?:\.production)?\.min\.js", "React"),
    (r"underscore(?:\.min)?\.js", "Underscore.js"),
    (r"moment(?:\.min)?\.js", "Moment.js"),
    (r"lodash(?:\.min)?\.js", "Lodash"),
    (r"leaflet(?:\.min)?\.js", "Leaflet"),
    (r"backbone(?:\.min)?\.js", "Backbone"),
    (r"popper(?:\.min)?\.js", "Popper"),
]

# Version risk table: (library, fixed-in version tuple, note, extra refs)
VERSION_RISKS = [
    ("jQuery", (3, 5, 0),
     "This version predates jQuery 3.5.0, which fixed the htmlPrefilter() XSS "
     "(CVE-2020-11022 / CVE-2020-11023). Any code path passing semi-trusted HTML "
     "to jQuery DOM builders is a documented cross-site scripting vector."),
    ("Bootstrap", (3, 4, 1),
     "This version predates Bootstrap 3.4.1, which fixed the tooltip/title "
     "data-attribute XSS (CVE-2019-8331)."),
]

# Lifecycle facts (vendor announcements, no CVE numbers claimed)
EOL_NOTES = [
    ("AngularJS",
     "AngularJS 1.x reached end-of-life (LTS ended Dec 31, 2021) and receives no "
     "security fixes anymore."),
    ("Vue",
     "Vue 2 reached end-of-life on Dec 31, 2023 and no longer receives security patches."),
    ("Moment.js",
     "Moment.js is in maintenance mode since 2020; it receives no feature or "
     "security-driven releases."),
]

THIRD_PARTY_HOSTS = re.compile(r"^https?://([^/\s\"']+)", re.I)


def _version_tuple(v):
    out = []
    for part in re.split(r"[.\-+]", v):
        out.append(int(part) if part.isdigit() else 0)
    return tuple(out)


def _scripts(resp, soup):
    """External script srcs in DOM order."""
    out = []
    for s in soup.find_all("script", src=True):
        out.append(urljoin(resp.url, s["src"]))
    return out


def run(ctx):
    resp = ctx.main()
    if not resp or not resp.is_html():
        ctx.add("JavaScript libraries", "INFO", "No HTML response to inventory.")
        return
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(resp.body, "html.parser")
    except ImportError:
        ctx.add("JavaScript libraries", "INFO", "BeautifulSoup unavailable.")
        return

    srcs = _scripts(resp, soup)
    text = resp.text

    # Third-party script inventory (supply-chain surface)
    third_party = []
    for src in srcs:
        host = urlparse(src).hostname or ""
        if host and host != ctx.host and host not in third_party:
            third_party.append(host)
    if third_party:
        ctx.meta["third_party_scripts"] = third_party[:15]
        ctx.add("Third-party script hosts", "INFO", "; ".join(third_party[:10]))

    # Library inventory + versions
    found, versions = {}, []
    for src in srcs:
        for pattern, label in LIB_PATTERNS:
            if label in found:
                continue
            m = re.search(pattern, src, re.I)
            if m:
                ver = m.group(1) if m.groups() else None
                if pattern.startswith("jquery") and not ver:
                    continue
                found[label] = ver
                versions.append((label, ver, src))
                break
    # meta generator & inline markers
    gen = soup.find("meta", attrs={"name": re.compile("generator", re.I)})
    if gen and gen.get("content"):
        versions.append((f"meta-generator: {gen['content']}", None, "meta"))

    if not versions and not third_party:
        ctx.add("JavaScript libraries", "INFO", "No recognizable libraries.")
        return
    ctx.meta["js_libraries"] = [f"{l}{' ' + v if v else ''}" for l, v, _ in versions] or ["(none detected)"]
    ctx.add("JavaScript libraries", "INFO",
            "; ".join(f"{l}{' ' + v if v else ''}" for l, v, _ in versions)[:300] or "only third-party hosts")

    # Version risk hints — only documented, verifiable advisories
    for label, ver, src in versions:
        if not ver:
            continue
        vt = _version_tuple(ver)
        for lib, fixed, note in VERSION_RISKS:
            if label == lib and vt < fixed:
                ctx.add(f"Outdated library: {label}", "FAIL", f"{label} {ver} (< {fixed}).",
                        finding(f"Outdated client-side library: {label} {ver}", "Medium",
                                "Medium", "Vulnerable component",
                                note + " Attackers who know the version (it is printed in the "
                                "URL for every visitor) can use the public advisory details "
                                "against the site's own DOM without any discovery phase.",
                                f"{label} {ver} loaded from {src[:150]}",
                                f"Upgrade {label} to the latest release and consider adding "
                                "integrity (SRI) attributes so the version is pinned.",
                                ["CWE-1104", "OWASP A06:2021 - Vulnerable and Outdated Components"]))
                break

    # Lifecycle hints
    for label, note in EOL_NOTES:
        if label in found:
            ctx.add(f"End-of-life library: {label}", "WARN", f"{label} in use.",
                    finding(f"End-of-life JavaScript library in use: {label}", "Low",
                            "Medium", "Vulnerable component",
                            note + " Unpatched vulnerabilities found in the library later will "
                            "never be fixed on this site — a permanent liability in the "
                            "page's supply chain.",
                            f"{label} observed in page scripts.",
                            f"Migrate to the actively maintained successor of {label}.",
                            ["CWE-1104", "OWASP A06:2021"]))
