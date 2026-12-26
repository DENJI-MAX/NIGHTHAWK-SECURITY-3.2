"""Sensitive path & file detection (read-only GET probes, content-signature verified).

No exploitation: a path is only *reported* when it exists and its content matches
the expected signature (e.g. a .git/HEAD containing "ref:"), which keeps false
positives from custom 404 pages low. Nothing is downloaded or executed.
"""
from .finding import finding
from ..http_client import safe_fetch

# path, name, severity, signature (bytes) or None = status-200 only, cwe/owasp refs
PROBES = [
    ("/.git/HEAD", "Git repository metadata", "Critical", b"ref:",
     "CWE-541", "OWASP A05:2021"),
    ("/.git/config", "Git configuration file", "Critical", b"[core]",
     "CWE-541", "OWASP A05:2021"),
    ("/.env", "Environment variables file", "Critical", b"=",
     "CWE-541", "OWASP A05:2021"),
    ("/.env.backup", "Environment variables backup", "Critical", b"=",
     "CWE-541", "OWASP A05:2021"),
    ("/.aws/credentials", "AWS credentials file", "Critical", b"aws_access_key_id",
     "CWE-541", "OWASP A05:2021"),
    ("/config.php.bak", "PHP config backup", "High", b"<?php",
     "CWE-541", "OWASP A05:2021"),
    ("/backup.zip", "Backup archive", "High", None,
     "CWE-541", "OWASP A05:2021"),
    ("/backup.tar.gz", "Backup archive", "High", None,
     "CWE-541", "OWASP A05:2021"),
    ("/dump.sql", "Database dump", "Critical", b"--",
     "CWE-541", "OWASP A05:2021"),
    ("/db.sql", "Database dump", "Critical", b"--",
     "CWE-541", "OWASP A05:2021"),
    ("/.htaccess", "Apache configuration", "Medium", None,
     "CWE-541", "OWASP A05:2021"),
    ("/.htpasswd", "Apache password file", "High", b":",
     "CWE-541", "OWASP A05:2021"),
    ("/.DS_Store", "macOS directory metadata", "Low", None,
     "CWE-200", "OWASP A05:2021"),
    ("/phpinfo.php", "phpinfo() output", "High", b"phpinfo()",
     "CWE-200", "OWASP A05:2021"),
    ("/info.php", "PHP info page", "High", b"phpinfo()",
     "CWE-200", "OWASP A05:2021"),
    ("/server-status", "Apache server-status", "Medium", None,
     "CWE-200", "OWASP A05:2021"),
    ("/server-info", "Apache server-info", "Medium", None,
     "CWE-200", "OWASP A05:2021"),
    ("/actuator", "Spring Boot actuator root", "High", b"_links",
     "CWE-200", "OWASP A05:2021"),
    ("/actuator/health", "Spring Boot health endpoint", "Medium", b"status",
     "CWE-200", "OWASP A05:2021"),
    ("/composer.json", "PHP dependency manifest", "Low", b'"require"',
     "CWE-200", "OWASP A06:2021"),
    ("/composer.lock", "PHP exact dependency lock", "Medium", b'"packages"',
     "CWE-200", "OWASP A06:2021"),
    ("/package.json", "Node dependency manifest", "Low", b'"dependencies"',
     "CWE-200", "OWASP A06:2021"),
    ("/web.config", "IIS configuration", "Medium", b"<configuration",
     "CWE-541", "OWASP A05:2021"),
    ("/WEB-INF/web.xml", "Java deployment descriptor", "High", b"<web-app",
     "CWE-541", "OWASP A05:2021"),
    ("/.svn/entries", "SVN repository metadata", "High", None,
     "CWE-541", "OWASP A05:2021"),
    ("/.svn/wc.db", "SVN working copy database", "High", None,
     "CWE-541", "OWASP A05:2021"),
    ("/swagger.json", "Swagger/OpenAPI specification", "Medium", b'"swagger"',
     "CWE-200", "OWASP A05:2021"),
    ("/openapi.json", "OpenAPI specification", "Medium", b'"openapi"',
     "CWE-200", "OWASP A05:2021"),
    ("/graphql", "GraphQL endpoint", "Info", None,
     "CWE-200", "OWASP A05:2021"),
    ("/phpmyadmin", "phpMyAdmin panel", "Medium", None,
     "CWE-798", "OWASP A07:2021"),
    ("/admin", "Admin panel", "Info", None,
     "CWE-798", "OWASP A07:2021"),
    ("/wp-login.php", "WordPress login", "Info", b"loginform",
     "CWE-798", "OWASP A07:2021"),
    ("/debug", "Debug endpoint", "Medium", None,
     "CWE-489", "OWASP A05:2021"),
    # --- v3.2.0 expansion -------------------------------------------------
    ("/.git/index", "Git index database", "Critical", b"DIRC",
     "CWE-541", "OWASP A05:2021"),
    ("/.gitignore", "Git ignore rules", "Low", None,
     "CWE-200", "OWASP A05:2021"),
    ("/.ssh/id_rsa", "SSH private key", "Critical", b"PRIVATE KEY",
     "CWE-541", "OWASP A05:2021"),
    ("/id_rsa", "SSH private key", "Critical", b"PRIVATE KEY",
     "CWE-541", "OWASP A05:2021"),
    ("/.bash_history", "Shell history file", "Medium", None,
     "CWE-541", "OWASP A05:2021"),
    ("/.env.local", "Local environment file", "Critical", b"=",
     "CWE-541", "OWASP A05:2021"),
    ("/.env.old", "Old environment file", "Critical", b"=",
     "CWE-541", "OWASP A05:2021"),
    ("/.env.prod", "Production environment file", "Critical", b"=",
     "CWE-541", "OWASP A05:2021"),
    ("/.env.production", "Production environment file", "Critical", b"=",
     "CWE-541", "OWASP A05:2021"),
    ("/.dockerenv", "Docker environment marker", "Low", None,
     "CWE-200", "OWASP A05:2021"),
    ("/docker-compose.yml", "Docker Compose file", "Medium", b"services",
     "CWE-541", "OWASP A05:2021"),
    ("/Dockerfile", "Container build recipe", "Low", b"FROM",
     "CWE-200", "OWASP A05:2021"),
    ("/database.yml", "Database config (Rails-style)", "High", b"adapter",
     "CWE-541", "OWASP A05:2021"),
    ("/config/database.yml", "Database config (Rails-style)", "High", b"adapter",
     "CWE-541", "OWASP A05:2021"),
    ("/app.config", "Application config file", "High", None,
     "CWE-541", "OWASP A05:2021"),
    ("/wp-config.php.bak", "WordPress config backup", "Critical", b"<?php",
     "CWE-541", "OWASP A05:2021"),
    ("/adminer.php", "Adminer database GUI", "Medium", None,
     "CWE-798", "OWASP A07:2021"),
    ("/administrator", "Joomla admin panel", "Info", None,
     "CWE-798", "OWASP A07:2021"),
    ("/manager/html", "Tomcat manager", "High", None,
     "CWE-798", "OWASP A07:2021"),
    ("/host-manager/html", "Tomcat host manager", "High", None,
     "CWE-798", "OWASP A07:2021"),
    ("/solr", "Apache Solr admin", "Medium", None,
     "CWE-798", "OWASP A06:2021"),
    ("/kibana", "Kibana dashboard", "Low", None,
     "CWE-798", "OWASP A06:2021"),
    ("/readme.html", "Version-revealing readme", "Low", None,
     "CWE-200", "OWASP A06:2021"),
    ("/README.md", "Project readme", "Low", None,
     "CWE-200", "OWASP A05:2021"),
    ("/CHANGELOG.md", "Changelog file", "Low", None,
     "CWE-200", "OWASP A06:2021"),
    ("/xmlrpc.php", "WordPress XML-RPC endpoint", "Info", b"XML-RPC",
     "CWE-798", "OWASP A07:2021"),
    ("/wp-json/wp/v2/users", "WordPress REST user list", "Medium", b"id",
     "CWE-200", "OWASP A07:2021"),
    ("/wp-content/debug.log", "WordPress debug log", "Medium", None,
     "CWE-541", "OWASP A05:2021"),
    ("/error_log", "Server error log", "Low", None,
     "CWE-541", "OWASP A05:2021"),
    ("/error.log", "Server error log", "Low", None,
     "CWE-541", "OWASP A05:2021"),
    ("/access.log", "Server access log", "Low", None,
     "CWE-541", "OWASP A05:2021"),
    ("/backup/", "Backup directory listing", "Medium", b"Index of",
     "CWE-548", "OWASP A05:2021"),
    ("/uploads/", "Uploads directory listing", "Low", b"Index of",
     "CWE-548", "OWASP A05:2021"),
    ("/static/", "Static assets directory listing", "Low", b"Index of",
     "CWE-548", "OWASP A05:2021"),
    ("/Thumbs.db", "Windows thumbnail cache", "Low", None,
     "CWE-200", "OWASP A05:2021"),
    ("/backup.sql", "Database dump", "Critical", b"--",
     "CWE-541", "OWASP A05:2021"),
    ("/actuator/heapdump", "Spring Boot heap dump", "High", None,
     "CWE-200", "OWASP A05:2021"),
    ("/actuator/env", "Spring Boot environment endpoint", "High", b"property",
     "CWE-200", "OWASP A05:2021"),
]

ATTACK_NOTES = {
    "Git repository metadata": (
        "The exposed .git directory contains the full commit history and often the "
        "un-retracted source code. Tools like git-dumper reconstruct the entire repository "
        "from it: hardcoded API keys, database credentials and the exact framework version "
        "all drop into the attacker's hands — the source code review the attacker never "
        "had to be granted."),
    "Git configuration file": (
        "the .git/config can reveal internal repository URLs and deploy keys; together "
        "with other .git files it allows full repository reconstruction."),
    "Environment variables file": (
        "A readable .env hands over database connection strings, SMTP/API keys and APP_KEY "
        "values in plain text. With a Laravel-style APP_KEY the attacker can forge signed "
        "cookies and deserialize them into remote code execution; API keys are simply "
        "reused directly."),
    "AWS credentials file": (
        "aws_access_key_id + secret in plaintext = the account itself is compromised; the "
        "attacker enumerates S3 buckets and IAM from your own cloud account."),
    "Database dump": (
        "the dump is downloaded as-is: users, password hashes and internal notes; "
        "cracking offline is routine."),
    "Backup archive": (
        "backups commonly contain older source with already-patched bugs reintroduced plus "
        "config files with live credentials."),
    "phpinfo() output": (
        "exposes full paths (file disclosure), loaded modules, environment variables "
        "(sometimes DB passwords) and disable_functions — the reconnaissance a real "
        "attacker pays for, free on a plate."),
    "Spring Boot actuator root": (
        "unauthenticated /actuator endpoints (env, heapdump, mappings) leak credentials "
        "from memory and configuration; heapdump analysis yields live secrets, and /env "
        "was the entry point of multiple real-world RCE chains."),
    "Admin panel": (
        "an internet-facing admin login without IP restriction gives attackers an "
        "unlimited, unlogged brute-force surface against your staff accounts."),
    "Swagger/OpenAPI specification": (
        "the API map including hidden debug endpoints removes the discovery phase of an "
        "API attack entirely."),
    "WordPress login": (
        "exposed wp-login.php is the classic target of credential stuffing and XML-RPC "
        "brute-force attacks."),
    "Git index database": (
        "the .git/index lists every tracked file and its hash. Combined with objects it "
        "enables full repository reconstruction — effectively a source-code disclosure "
        "of the whole application."),
    "SSH private key": (
        "a readable private key is direct, passwordless (or passphrase-crackable) root "
        "access to the infrastructure if that key is authorized anywhere."),
    "Shell history file": (
        ".bash_history contains the commands an operator actually typed — internal paths, "
        "database names, sometimes credentials inline in commands."),
    "Tomcat manager": (
        "the Tomcat manager UI, when reachable, is the standard path to deploy a WAR "
        "webshell; weak manager credentials are one of the most common real-world "
        "server takeovers."),
    "WordPress REST user list": (
        "/wp-json/wp/v2/users enumerates valid usernames; combined with wp-login.php it "
        "removes half of the credential-guessing work (usernames) from the attack."),
    "Spring Boot heapdump": (
        "a raw JVM heap dump contains live session objects, secrets and decrypted "
        "strings — memory forensics applied remotely, no exploit required."),
    "Spring Boot environment endpoint": (
        "/actuator/env exposes configuration properties — database URLs, passwords and "
        "API keys masked (or not), and has been the first step of multiple documented "
        "RCE chains."),
    "Database config (Rails-style)": (
        "database.yml contains the database username, password and host in plaintext — "
        "direct connection access if the DB port is reachable."),
    "Adminer database GUI": (
        "Adminer exposed to the internet is a full database client for attackers: with "
        "any discovered credentials they read every table, or use file-read tricks "
        "against the server files."),
}

FIX_GENERIC = {
    "Critical": "Remove the file from the webroot immediately, rotate every secret it "
                "contained, and deny web access to dotfiles/dot-directories at server level.",
    "High": "Remove the file or endpoint from public access, and rotate credentials that "
            "were reachable through it.",
    "Medium": "Restrict the resource to authenticated/internal users or remove it from "
              "the webroot.",
    "Low": "Remove the file from the webroot or restrict it.",
    "Info": "Verify this surface is intended to be public; add rate-limiting and IP "
            "allow-lists where possible.",
}


def run(ctx):
    exposed = []
    for path, name, severity, signature, cwe, owasp in PROBES:
        if ctx.out_of_time():
            ctx.add("Sensitive path exposure", "WARN",
                    f"Time budget reached after {len(exposed)} confirmed exposure(s); "
                    "remaining probes skipped.")
            return
        from urllib.parse import urljoin
        resp = safe_fetch(urljoin(ctx.url, path))
        if resp is None:
            continue
        ctx.meta["crawl"]["requests"] += 1
        if resp.status != 200:
            continue
        if resp.header("content-type", "").lower().startswith("text/html") and signature:
            # custom 404 page served as 200 — only flag when signature matches
            if signature not in resp.body[:2000]:
                continue
        if signature and signature not in resp.body[:4000]:
            continue
        exposed.append((path, name, severity, cwe, owasp))
        evidence = f"GET {path} → HTTP 200"
        snippet = resp.body[:90].decode("utf-8", "replace").replace("\n", " ")
        if snippet.strip():
            evidence += f" | {snippet}"
        scenario = ATTACK_NOTES.get(
            name, f"The {name} at {path} is publicly readable; attackers download and mine "
                  f"it for credentials, source code and infrastructure details without "
                  f"needing any exploit.")
        ctx.add(f"Exposed: {name}", "FAIL", path,
                finding(f"Publicly accessible {name} ({path})", severity, "High",
                        "Content exposure", scenario, evidence,
                        FIX_GENERIC[severity], [cwe, owasp]))
    if not exposed:
        ctx.add("Sensitive path exposure", "PASS",
                f"No sensitive paths exposed across {len(PROBES)} probes.")
