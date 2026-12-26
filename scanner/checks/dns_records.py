"""DNS email-security records: SPF, DMARC, CAA, MX."""
from .. import minidns
from .finding import finding


def run(ctx):
    domain = ctx.host
    txts = minidns.txt_records(domain)
    spf = next((t for t in txts if t.lower().startswith("v=spf1")), "")
    dmarc = [t for t in minidns.txt_records(f"_dmarc.{domain}")]
    dmarc_policy = next((t for t in dmarc if t.lower().startswith("v=dmarc1")), "")
    caa = minidns.caa_records(domain)
    mx = minidns.mx_records(domain)

    ctx.meta["dns"] = {
        "spf": spf or None,
        "dmarc": dmarc_policy or None,
        "caa": [f"{t} {v}" for _, t, v in caa] or None,
        "mx": mx[:5] or None,
    }

    # SPF
    if not spf:
        ctx.add("SPF record", "WARN", "No SPF record found.",
                finding("No SPF record published", "Medium", "High", "Email security",
                        "Anyone can send email claiming to be your domain (display name, "
                        "look-alike replies). Employees and customers receive convincing "
                        "'password reset' or 'invoice' mails from your own address — the "
                        "starting point of most business-email-compromise breaches.",
                        f"No v=spf1 TXT record for {domain}",
                        "Publish v=spf1 include:<your-mail-provider> -all and align it with DKIM.",
                        ["CWE-290", "OWASP A07:2021 - Identification and Authentication Failures"]))
    elif "+all" in spf or "?all" == spf.strip()[-4:]:
        ctx.add("SPF record", "FAIL", f"Permissive: {spf[:120]}",
                finding("SPF allows any sender (+all)", "High", "High", "Email security",
                        "The +all mechanism authorizes literally every mail server on the "
                        "internet to send as your domain — spoofing is fully 'legitimate' "
                        "under your own policy.",
                        spf[:200], "Set a strict SPF (… -all) listing only your mail providers.",
                        ["CWE-290", "OWASP A07:2021"]))
    else:
        ctx.add("SPF record", "PASS", spf[:120])

    # DMARC
    if not dmarc_policy:
        ctx.add("DMARC record", "WARN", "No DMARC record found.",
                finding("No DMARC policy published", "Medium", "High", "Email security",
                        "Even with SPF, headers can be spoofed without a DMARC verdict. "
                        "Attackers spoof the visible From: domain and neither mailbox "
                        "providers nor users get a signal that the message is forged.",
                        f"No v=DMARC1 record at _dmarc.{domain}",
                        "Publish a DMARC record (p=quarantine or p=reject) with rua reports.",
                        ["CWE-290", "OWASP A07:2021"]))
    else:
        import re as _re
        m = _re.search(r"p=(\w+)", dmarc_policy)
        policy = m.group(1) if m else "?"
        if policy == "none":
            ctx.add("DMARC policy", "WARN", "p=none (monitor only).",
                    finding("DMARC policy is monitor-only (p=none)", "Low", "High", "Email security",
                            "p=none generates reports but delivers spoofed mail to inboxes "
                            "normally; it is a monitoring step, not a defense.",
                            dmarc_policy[:200],
                            "Move to p=quarantine then p=reject once reports are stable.",
                            ["CWE-290", "OWASP A07:2021"]))
        else:
            ctx.add("DMARC policy", "PASS", f"p={policy}")

    # CAA
    if not caa:
        ctx.add("CAA records", "INFO", "None published.",
                finding("No CAA records constrain certificate issuance", "Info", "High",
                        "PKI hygiene",
                        "Any public CA is currently allowed to issue a certificate for the "
                        "domain. A malicious issuance request (or a CA validation slip) "
                        "succeeds more easily without CAA constraints limiting who may mint "
                        "your TLS certificates.",
                        f"No CAA records for {domain}",
                        "Publish CAA records listing only the CAs you actually use.",
                        ["CWE-295", "OWASP A02:2021"]))
    else:
        ctx.add("CAA records", "PASS", "; ".join(f"{t} {v}" for _, t, v in caa))

    if mx:
        ctx.add("MX records", "INFO", ", ".join(mx[:4]))
