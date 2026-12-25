"""Per-cookie security attribute audit."""
import re

from .finding import finding

SESSION_HINTS = re.compile(r"(sess|sid|auth|token|login|jwt|csrf|xsrf|remember|jsession|cf_)", re.I)


def _entropy_bits(value):
    """Shannon entropy estimate of a cookie value (bits/char * length)."""
    import math
    if not value:
        return 0.0
    freq = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    ent = -sum((c / len(value)) * math.log2(c / len(value)) for c in freq.values())
    return ent * len(value)


def _parse_cookies(resp):
    """Split raw Set-Cookie headers into (name, attrs_upper) pairs."""
    out = []
    for raw in resp.cookie_headers():
        parts = [p.strip() for p in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        value = parts[0].split("=", 1)[1].strip() if "=" in parts[0] else ""
        attrs = " ".join(parts[1:]).upper()
        out.append((name, attrs, raw, value))
    return out


def run(ctx):
    resp = ctx.main()
    if not resp:
        ctx.add("Cookie security", "INFO", "No main response available.")
        return
    cookies = _parse_cookies(resp)
    if not cookies:
        ctx.add("Cookie security", "INFO", "No Set-Cookie on main response.")
        return
    ctx.meta["cookies"] = [c[0] for c in cookies]
    problems = []
    weak_ids = []
    for name, attrs, raw, value in cookies:
        session_like = bool(SESSION_HINTS.search(name))
        missing = [a for a in ("SECURE", "HTTPONLY", "SAMESITE") if a not in attrs]
        if "SAMESITE=NONE" in attrs and "SECURE" not in attrs:
            problems.append((name, "SameSite=None without Secure"))
        elif missing and session_like:
            problems.append((name, "missing " + ", ".join(missing)))
        elif "SECURE" not in attrs and "HTTPONLY" not in attrs and "SAMESITE" not in attrs:
            problems.append((name, "missing " + ", ".join(missing)))
    if problems:
        detail = "; ".join(f"{n}: {p}" for n, p in problems)
        ctx.add("Cookie security attributes", "WARN", detail,
                finding("Cookies missing security attributes", "Medium" if
                        any(SESSION_HINTS.search(n) for n, _ in problems) else "Low",
                        "High", "Cookies",
                        "A cookie without HttpOnly can be read by any injected JavaScript "
                        "(one XSS = stolen session, and no payload is even needed on pages "
                        "that also lack CSP). Without Secure, the cookie travels in "
                        "plaintext over any HTTP request a MITM can read. Without SameSite, "
                        "any third-party site can trigger authenticated requests — CSRF. "
                        "Combined, these three flags turn minor flaws into account takeover.",
                        detail,
                        "Set Secure; HttpOnly; SameSite=Lax (or Strict) on every cookie; "
                        "prefer __Host-/__Secure- prefixes for new cookies.",
                        ["CWE-1004", "CWE-352", "OWASP A05:2021"]))

    # --- v3.2.0: session identifier entropy ---
    for name, attrs, raw, value in cookies:
        if not (SESSION_HINTS.search(name) and value):
            continue
        bits = _entropy_bits(value)
        if bits < 40:
            weak_ids.append((name, round(bits)))
    if weak_ids:
        detail = "; ".join(f"{n}: ≈{b} bits of entropy" for n, b in weak_ids)
        ctx.add("Session ID entropy", "FAIL", detail,
                finding("Low-entropy session identifier", "Medium", "Medium", "Sessions",
                        "A session ID with little entropy can be predicted or brute-forced. "
                        "An attacker needs only a handful of observed values to infer the "
                        "pattern (sequential IDs, timestamps, short hashes) and then simply "
                        "compute other visitors' valid session IDs — account takeover "
                        "without any exploit at all.",
                        detail,
                        "Generate session IDs with a CSPRNG: at least 128 bits of "
                        "randomness (e.g. 32 hex chars or a 22-char base64 value).",
                        ["CWE-330", "CWE-331", "OWASP A02:2021"]))
    elif any(SESSION_HINTS.search(c[0]) for c in cookies):
        ctx.add("Session ID entropy", "PASS",
                "Session-like cookie values show sufficient entropy.")
    else:
        ctx.add("Cookie security attributes", "PASS",
                f"{len(cookies)} cookie(s) carry Secure/HttpOnly/SameSite flags.")
