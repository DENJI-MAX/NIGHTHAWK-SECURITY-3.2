"""Credential / secret pattern scan in page source (detection-only).

Patterns are matched against the already-downloaded main response — zero extra
requests. Evidence is always REDACTED (first characters only) so the report
never becomes a new place where the secret leaks.
"""
import re

from .finding import finding

SECRET_PATTERNS = [
    # (regex, label, severity, refs)
    (r"AKIA[0-9A-Z]{16}", "AWS access key id", "Critical",
     ["CWE-798", "OWASP A02:2021 - Cryptographic Failures"]),
    (r"sk_live_[0-9a-zA-Z]{16,}", "Stripe secret API key", "Critical",
     ["CWE-798", "OWASP A02:2021"]),
    (r"gh[pousr]_[A-Za-z0-9]{36,}", "GitHub personal access token", "Critical",
     ["CWE-798", "OWASP A02:2021"]),
    (r"xox[baprs]-[0-9a-zA-Z-]{10,}", "Slack token", "Critical",
     ["CWE-798", "OWASP A02:2021"]),
    (r"AIza[0-9A-Za-z\-_]{35}", "Google API key", "High",
     ["CWE-798", "OWASP A02:2021"]),
    (r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----", "Private key material", "Critical",
     ["CWE-321", "OWASP A02:2021"]),
    (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}", "Hard-coded JWT", "High",
     ["CWE-798", "OWASP A02:2021"]),
    (r"(?i)(?:api[_-]?key|apikey|secret|password|passwd|auth[_-]?token)\s*[:=]\s*[\"'][^\"'\s]{20,}[\"']",
     "Hard-coded credential assignment in script", "Medium",
     ["CWE-798", "OWASP A02:2021"]),
    (r"DefaultEndpointsProtocol=https?;AccountName=[^\"'\s]+;AccountKey=[A-Za-z0-9+/=]{40,}",
     "Azure Storage connection string", "Critical",
     ["CWE-798", "OWASP A02:2021"]),
]

# Internal hostnames that should never appear in public markup
INTERNAL_HOSTS = re.compile(r"(?i)\b[a-z0-9-]+\.(?:local|internal|corp|lan|intranet|priv)\b")


def _redact(match_text):
    """Show a safe prefix — enough to locate the line, never the whole secret."""
    t = match_text.strip()
    return f"{t[:8]}… ({len(t)} chars)"


def run(ctx):
    resp = ctx.main()
    if not resp:
        ctx.add("Secret scan", "INFO", "No response available.")
        return
    text = resp.text
    hits = []
    for pattern, label, severity, refs in SECRET_PATTERNS:
        for m in re.finditer(pattern, text):
            # sanity filter: skip css colors / base64 images
            if "AIza" in pattern and len(m.group(0)) > 45:
                continue
            hits.append((label, severity, refs, _redact(m.group(0)), m.start()))

    # deduplicate by label
    reported, seen_labels = [], set()
    for label, severity, refs, red, _pos in hits:
        if label in seen_labels:
            continue
        seen_labels.add(label)
        reported.append((label, severity, refs, red))

    if reported:
        detail = "; ".join(f"{l} (≈{r})" for l, _, _, r in reported)
        worst = ("Critical" if any(s == "Critical" for _, s, _, _ in reported) else "High")
        ctx.add("Hard-coded secrets", "FAIL", detail,
                finding("Live-looking credentials embedded in page source", worst, "High",
                        "Secret exposure",
                        "Any visitor (and any crawler) can view-source and copy these "
                        "credentials. For a cloud key: the account itself is compromised — "
                        "the attacker enumerates buckets, databases or mailboxes from your "
                        "own identity. For a front-end assignment it means the real secret "
                        "is shipped to every browser, which is equivalent to publishing it.",
                        detail + " — values redacted in this report on purpose.",
                        "Remove every credential from front-end code; the secret belongs in "
                        "server-side environment variables. Rotate every matched key "
                        "immediately — assume it is already harvested.",
                        ["CWE-798", "OWASP A02:2021"]))
    else:
        ctx.add("Secret scan", "PASS", "No credential patterns in main page source.")

    internal = sorted(set(m.group(0).lower() for m in INTERNAL_HOSTS.finditer(text)))[:5]
    if internal:
        ctx.add("Internal hostnames", "WARN", "; ".join(internal),
                finding("Internal hostnames exposed in public markup", "Low", "High",
                        "Information disclosure",
                        "Hostnames ending in .local/.internal/.corp reveal names of machines "
                        "inside the corporate network. An attacker who later gains a foothold "
                        "(or performs internal phishing) already knows which servers exist "
                        "without any internal discovery.",
                        "; ".join(internal),
                        "Strip internal hostnames from public templates and bundles.",
                        ["CWE-200", "OWASP A01:2021"]))
