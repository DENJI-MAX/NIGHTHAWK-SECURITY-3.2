# Safety guidelines

NIGHTHAWK-X is built for **authorized** security assessment and defensive research.

## Before you scan

- Confirm you own the target, or hold explicit written permission.
- If you are unsure whether an automated assessment is allowed, ask the owner first.
- Prefer the passive profile when you only need configuration visibility.

## Built-in restrictions

- Authorization confirmation is required (dashboard checkbox / CLI flag).
- Only public HTTP(S) destinations on ports 80/443 are accepted.
- Private, loopback, link-local, reserved and multicast destinations are rejected — including via DNS resolution.
- Redirects are never followed.
- Forms are inventoried, never submitted.
- No credential or session-cookie collection.
- No brute force, no exploit payload execution, no SQLi/XSS attack strings, no destructive or state-changing requests.
- Response bodies are capped; a scan time budget limits total load.
- Secret-pattern evidence is redacted in reports (first characters only) — the report never becomes a second place where a credential leaks.
- Subdomain reconnaissance is performed with pure DNS queries only; no HTTP traffic is sent to subdomains.
- A single fixed user-agent identifies the tool as an authorized low-impact assessor.

## Interpretation

- Absence of findings is not proof of security.
- Findings describe how an attacker *could* abuse an observed configuration; they are indicators to investigate and fix, not confirmed breaches.
- Correlate findings with your actual stack before remediating.

## Responsible disclosure

If your assessment of an authorized target uncovers a serious exposure (e.g. an open `.env` file), notify the owner immediately and handle any exposed material according to your agreement and applicable law.
