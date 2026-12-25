"""Value-level analysis of security headers (beyond presence/absence)."""
import re

from .finding import finding


def run(ctx):
    resp = ctx.main()
    if not resp:
        ctx.add("Header values", "INFO", "No main response available.")
        return
    h = resp.headers

    # --- Referrer-Policy value ---
    rp = h.get("referrer-policy", "")
    if rp:
        policy = rp.split(",")[0].strip().lower()
        if policy in ("unsafe-url", "no-referrer-when-downgrade"):
            ctx.add("Referrer-Policy value", "WARN", f"{policy}",
                    finding(f"Weak Referrer-Policy value: {policy}", "Low", "High",
                            "HTTP headers",
                            "Full URLs — including query strings with session IDs, password "
                            "reset tokens or admin paths — are attached to every outbound "
                            "request for third parties to read. An attacker who controls any "
                            "linked destination harvests the complete URL of every click.",
                            f"Referrer-Policy: {rp}",
                            "Send Referrer-Policy: strict-origin-when-cross-origin "
                            "(or no-referrer on sensitive pages).",
                            ["CWE-200", "OWASP A01:2021"]))
        elif policy in ("same-origin", "strict-origin", "strict-origin-when-cross-origin",
                        "no-referrer", "origin", "origin-when-cross-origin"):
            ctx.add("Referrer-Policy value", "PASS", policy)

    # --- Permissions-Policy value ---
    pp = h.get("permissions-policy", "")
    if pp:
        loose = [feat for feat in ("camera", "microphone", "geolocation",
                                   "payment", "usb", "midi", "serial")
                 if re.search(rf"{feat}\s*=\s*\*", pp, re.I)]
        if loose:
            ctx.add("Permissions-Policy value", "WARN", f"*= for: {', '.join(loose)}",
                    finding("Permissions-Policy grants sensitive features to all origins",
                            "Medium", "High", "HTTP headers",
                            "camera/microphone/geolocation (or payment) are allowed from any "
                            "origin. A compromised embedded iframe or injected script can "
                            "request these permissions styled as your site and quietly "
                            "capture media or position — surveillance in your name.",
                            f"Permissions-Policy: {pp[:200]}",
                            f"Set {', '.join(feat + '=()' for feat in loose)} and allow-list "
                            "only the origins that genuinely need each feature.",
                            ["CWE-732", "OWASP A05:2021"]))
        else:
            ctx.add("Permissions-Policy value", "PASS", pp[:120])

    # --- X-Frame-Options deprecated value ---
    xfo = h.get("x-frame-options", "")
    if xfo.upper().startswith("ALLOW-FROM"):
        ctx.add("X-Frame-Options value", "WARN", "ALLOW-FROM is ignored by modern browsers.",
                finding("Deprecated X-Frame-Options: ALLOW-FROM value", "Low", "High",
                        "HTTP headers",
                        "Modern browsers ignore ALLOW-FROM, so the page is effectively not "
                        "protected against being embedded in an attacker's iframe — the "
                        "clickjacking protection the header was meant to provide does not exist.",
                        f"X-Frame-Options: {xfo}",
                        "Replace with CSP frame-ancestors (supported everywhere) or "
                        "SAMEORIGIN.", ["CWE-1021", "OWASP A05:2021"]))
    elif xfo:
        ctx.add("X-Frame-Options value", "PASS", xfo[:60])

    # --- CSP hardening directives ---
    csp = h.get("content-security-policy", "")
    if csp and ctx.url.startswith("https"):
        missing = []
        if "upgrade-insecure-requests" not in csp:
            missing.append("upgrade-insecure-requests")
        if "form-action" not in csp and "default-src" not in csp:
            missing.append("form-action")
        if "object-src" not in csp and "default-src" not in csp:
            missing.append("object-src")
        if missing:
            ctx.add("CSP hardening directives", "INFO",
                    f"Not declared: {', '.join(missing)}",
                    finding("CSP omits hardening directives", "Info", "High", "CSP",
                            "upgrade-insecure-requests upgrades legacy http:// links on "
                            "migration; form-action limits where forms may submit "
                            "(stops exfiltration after XSS); object-src blocks plugins. "
                            "Without them the policy works but leaves secondary paths open "
                            "that a stronger CSP would close.",
                            f"CSP: {csp[:250]}",
                            f"Add {', '.join(missing)} (form-action 'self', object-src "
                            "'none') to the enforced policy.",
                            ["CWE-693", "OWASP A05:2021"]))
        else:
            ctx.add("CSP hardening directives", "PASS", "Hardening directives present.")

    # --- Cache-Control on responses ---
    cc = h.get("cache-control", "")
    sensitive_hint = any(k in resp.header("content-type", "").lower() for k in ("json", "html"))
    if sensitive_hint and cc and "public" in cc.lower() and "no-store" not in cc.lower():
        ctx.add("Cache-Control value", "WARN", f"Cache-Control: {cc[:100]}",
                finding("Response marked cacheable as public", "Low", "Medium", "Caching",
                        "A 'public' cache directive on data-bearing responses allows shared "
                        "intermediate proxies to store them. If the page or API ever echoes "
                        "personal data, the next user of that proxy can be served the "
                        "previous user's response.",
                        f"Cache-Control: {cc}",
                        "Use Cache-Control: no-store (or private) on any personal-data "
                        "response.", ["CWE-524", "OWASP A05:2021"]))
