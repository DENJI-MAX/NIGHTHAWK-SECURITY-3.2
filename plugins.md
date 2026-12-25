# Plugins (planned)

A declarative plugin framework is on the roadmap. Design goals:

- Checks declared as data (YAML/JSON), not code.
- Each declaration: probe (method, path, headers), signature, severity, attack scenario, remediation, references.
- Community distribution without running untrusted Python.

The 3.2.0 `disclosure.py` probe table is the seed of this model — a static list of read-only probes with content signatures.
