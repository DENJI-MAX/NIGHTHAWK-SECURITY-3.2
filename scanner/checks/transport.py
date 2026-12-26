"""TLS / transport security checks."""
import re
import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse

from .finding import finding


def _handshake(ctx):
    parsed = urlparse(ctx.url)
    port = parsed.port or 443
    sock = socket.create_connection((ctx.host, port), timeout=8)
    try:
        tls = ssl.create_default_context().wrap_socket(sock, server_hostname=ctx.host)
        return tls
    except Exception:
        sock.close()
        raise


def _values(seq):
    """Safely extract values from x509 tuple structures (handles nested RDN tuples)."""
    out = []
    for item in seq or ():
        if isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str):
            out.append(str(item[1]))          # flat ('DNS', 'example.com')
        elif isinstance(item, tuple):         # nested ((('commonName', 'X'),),)
            for sub in item:
                if isinstance(sub, tuple) and len(sub) == 2 and isinstance(sub[0], str):
                    out.append(str(sub[1]))
        elif isinstance(item, str):
            out.append(item)
    return out


def run(ctx):
    parsed = urlparse(ctx.url)
    meta_tls = ctx.meta.setdefault("tls", {})
    if parsed.scheme != "https":
        ctx.add("HTTPS enforcement", "FAIL", "Target uses unencrypted HTTP.",
                finding("Website serves traffic over unencrypted HTTP", "High", "High",
                        "Transport security",
                        "An attacker positioned on the same network (public Wi-Fi, ISP-level, "
                        "or a compromised router) can read every request and response in "
                        "plaintext — including session cookies and credentials submitted "
                        "through any form — and can also rewrite responses to inject scripts "
                        "or redirect users to a phishing clone of the site (MITM).",
                        f"Target URL scheme: {parsed.scheme}",
                        "Obtain a TLS certificate (e.g. Let's Encrypt), enforce HTTPS on all "
                        "resources, and add an HTTP→301→HTTPS redirect with HSTS.",
                        ["CWE-319", "OWASP A02:2021 - Cryptographic Failures"]))
        return

    try:
        tls = _handshake(ctx)
        cert = tls.getpeercert()
        meta_tls["version"] = tls.version()
        meta_tls["cipher"] = tls.cipher()[0] if tls.cipher() else None
        meta_tls["issuer"] = ", ".join(_values(cert.get("issuer", ())))
        meta_tls["expires"] = cert.get("notAfter")
        meta_tls["subject_alt_names"] = _values(cert.get("subjectAltName", ()))
        tls.close()

        # Certificate expiry horizon
        not_after = cert.get("notAfter")
        if not_after:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (expiry - datetime.now(timezone.utc)).days
            meta_tls["days_to_expiry"] = days
            if days < 0:
                ctx.add("Certificate expiry", "FAIL", f"Expired {abs(days)} days ago.",
                        finding("TLS certificate has expired", "Critical", "High", "TLS",
                                 "With an expired certificate, browsers show a full-page warning "
                                 "that visitors are trained to click through ('click-through habit'). "
                                 "Attackers exploit exactly this moment: a MITM proxy presents any "
                                 "certificate, the user accepts the warning, and the attacker now "
                                 "decrypts and rewrites the entire session.",
                                 f"notAfter: {not_after}", "Renew the certificate immediately and automate renewal (e.g. certbot).",
                                 ["CWE-324", "OWASP A02:2021"]))
            elif days < 7:
                ctx.add("Certificate expiry", "WARN", f"Expires in {days} days.",
                        finding("TLS certificate expires within a week", "High", "High", "TLS",
                                 "Certificate expiry causes an outage or forces users to bypass "
                                 "browser warnings; during that window a man-in-the-middle can "
                                 "present its own certificate to users who learned to click "
                                 "through the warning.",
                                 f"notAfter: {not_after}", "Renew now and enable automated renewal.",
                                 ["CWE-324", "OWASP A02:2021"]))
            elif days < 30:
                ctx.add("Certificate expiry", "WARN", f"Expires in {days} days.")
            else:
                ctx.add("Certificate validation", "PASS", f"Valid until {not_after} · {meta_tls['cipher']}")

        # Protocol version
        version = meta_tls.get("version") or ""
        if version in ("TLSv1", "TLSv1.1"):
            ctx.add("TLS protocol", "FAIL", f"{version} is deprecated.",
                    finding(f"Deprecated TLS protocol {version} accepted", "High", "High", "TLS",
                             "TLS 1.0/1.1 have no modern cipher support and are vulnerable to "
                             "downgrade/BEAST-class attacks. An active MITM can force the "
                             "connection onto the weak protocol and decrypt recorded traffic "
                             "over time.",
                             f"Negotiated: {version}",
                             "Disable TLS 1.0/1.1 server-side and support TLS 1.2 and 1.3 only.",
                             ["CWE-327", "OWASP A02:2021"]))
        elif version == "TLSv1.2":
            ctx.add("TLS protocol", "PASS", "TLS 1.2 (acceptable; prefer 1.3).")
        elif version == "TLSv1.3":
            ctx.add("TLS protocol", "PASS", "TLS 1.3 (current best practice).")
        # Weak cipher suites
        cipher = meta_tls.get("cipher") or ""
        weak_markers = ("NULL", "EXPORT", "RC4", "3DES", "MD5", "DES")
        if any(m in cipher.upper() for m in weak_markers):
            ctx.add("TLS cipher", "WARN", f"Negotiated {cipher}.",
                    finding("Weak TLS cipher negotiated", "High", "Medium", "TLS",
                             "Legacy ciphers (RC4/3DES/NULL) allow a network attacker to "
                             "decrypt captured traffic or impersonate the server.",
                             cipher, "Remove legacy cipher suites from the TLS configuration.",
                             ["CWE-327", "OWASP A02:2021"]))
    except ssl.SSLCertVerificationError as e:
        ctx.add("TLS certificate validation", "FAIL", str(e)[:200],
                finding("TLS certificate does not validate for this hostname", "Critical", "High", "TLS",
                         "The certificate is self-signed, expired, or issued for a different "
                         "name. Browsers will warn users, and attackers can substitute their "
                         "own certificate to intercept traffic once users are conditioned to "
                         "accept warnings.",
                         str(e)[:300],
                         "Install a valid certificate for this hostname from a trusted CA and "
                         "serve the full chain.", ["CWE-295", "OWASP A02:2021"]))
    except (ssl.SSLError, socket.error, OSError) as e:
        ctx.add("TLS handshake", "FAIL", str(e)[:200],
                finding("TLS handshake failed", "High", "High", "TLS",
                         "The TLS endpoint could not complete a standard handshake, which may "
                         "indicate a broken TLS configuration or a misconfigured CDN.",
                         str(e)[:200], "Review the server TLS configuration and chain.",
                         ["OWASP A02:2021"]))
    except Exception as e:
        ctx.add("TLS certificate validation", "FAIL", str(e)[:200])


def finalize(ctx):
    """HSTS evaluated after the (possible) crawl so multi-page coverage counts."""
    pages = ctx.meta.get("pages") or [{"headers": ctx.main().headers if ctx.main() else {}}]
    has_hsts = any(p.get("headers", {}).get("strict-transport-security") for p in pages)
    if urlparse(ctx.url).scheme != "https":
        return
    if has_hsts:
        hsts = next(p["headers"]["strict-transport-security"] for p in pages
                    if p.get("headers", {}).get("strict-transport-security"))
        ctx.add("Strict-Transport-Security", "PASS", hsts[:120])
        m = re.search(r"max-age=(\d+)", hsts)
        if m:
            max_age = int(m.group(1))
            if max_age == 0:
                ctx.add("HSTS max-age", "WARN", "max-age=0 disables HSTS entirely.")
            elif max_age < 15552000:  # 6 months
                ctx.add("HSTS max-age", "WARN", f"max-age={max_age} (< 6 months).",
                        finding("HSTS max-age is too short", "Low", "High", "HTTP headers",
                                "The HSTS memory of the browser expires quickly. After "
                                "expiry the user is again exposed to a first-request "
                                "SSL-strip on every new browser/profile. A long max-age "
                                "(at least six months, ideally two years) is what actually "
                                "pins the HTTPS-only policy.",
                                f"max-age={max_age} seconds",
                                "Raise to max-age=31536000 (one year) or more once HTTPS is "
                                "verified site-wide.", ["CWE-319", "OWASP A02:2021"]))
            else:
                ctx.add("HSTS max-age", "PASS", f"{max_age} seconds.")
        else:
            ctx.add("HSTS max-age", "WARN", "No max-age directive in HSTS header.")
        if "includeSubDomains" not in hsts:
            ctx.add("HSTS coverage", "WARN", "includeSubDomains missing.")
        if "preload" not in hsts:
            ctx.add("HSTS preload", "INFO", "preload directive not declared.")
    else:
        ctx.add("Strict-Transport-Security", "WARN", "Header not observed on any page.",
                finding("HSTS not enabled", "Medium", "High", "HTTP headers",
                         "Without HSTS, a user who types the domain name (or clicks an "
                         "http:// link) makes at least one plaintext request before the "
                         "redirect to HTTPS completes. An on-path attacker hijacks that first "
                         "request and can keep the victim on http:// for the whole session "
                         "(SSL-stripping).",
                         "No Strict-Transport-Security header observed.",
                         "Send Strict-Transport-Security: max-age=31536000; includeSubDomains "
                         "once HTTPS is fully rolled out.", ["CWE-319", "OWASP A02:2021"]))
