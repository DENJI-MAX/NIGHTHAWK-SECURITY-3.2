"""HTTP methods disclosure via a single OPTIONS request (safe-active only).

OPTIONS is a harmless discovery request — it asks the server which methods it
implements on the main resource and changes nothing.
"""
from ..http_client import safe_fetch
from .finding import finding

DANGEROUS = ("TRACE", "PUT", "DELETE", "PATCH", "MOVE", "CONNECT", "PROPFIND")


def run(ctx):
    resp = ctx.main()
    if not resp:
        ctx.add("HTTP methods", "INFO", "No main response available.")
        return
    probe = safe_fetch(ctx.url, method="OPTIONS")
    ctx.meta["crawl"]["requests"] += 1
    if not probe:
        ctx.add("HTTP methods", "INFO", "OPTIONS request failed.")
        return
    allow = probe.header("allow", "") or probe.header("access-control-allow-methods", "")
    if not allow:
        ctx.add("HTTP methods", "INFO", "No Allow header on OPTIONS.")
        return
    methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
    ctx.meta["http_methods"] = methods
    risky = [m for m in methods if m in DANGEROUS]
    if "TRACE" in risky:
        ctx.add("HTTP methods", "FAIL", f"Allow: {allow[:120]} — TRACE enabled.",
                finding("Cross-Site Tracing (TRACE) enabled on the server", "High",
                        "High", "HTTP methods",
                        "TRACE echoes the complete request — including cookies and "
                        "authorization headers — back to the client. Combined with a "
                        "cross-domain request trick, an attacker's JavaScript reads the "
                        "reflected headers, i.e. steals the victim's session cookie via "
                        "the server's own echo (Cross-Site Tracing).",
                        f"OPTIONS → Allow: {allow[:150]}",
                        "Disable the TRACE method at server/CDN level.",
                        ["CWE-650", "OWASP A05:2021"]))
    if any(m in ("PUT", "MOVE") for m in risky):
        ctx.add("HTTP methods", "WARN", f"Allow: {allow[:120]} — write methods exposed.",
                finding("Write HTTP methods exposed on the public endpoint", "Medium",
                        "Medium", "HTTP methods",
                        "PUT/MOVE let clients create and overwrite resources. Unless every "
                        "write route is strictly authenticated and authorized, an attacker "
                        "uploads a webshell or replaces public content directly — file "
                        "upload turned remote code execution is the classic outcome.",
                        f"OPTIONS → Allow: {allow[:150]}",
                        "Disable write methods on public paths and require strict "
                        "authentication on all write endpoints.",
                        ["CWE-650", "OWASP A05:2021"]))
    if risky:
        return
    ctx.add("HTTP methods", "PASS" if methods else "INFO",
            f"Allow: {', '.join(methods)}" if methods else allow[:100])
