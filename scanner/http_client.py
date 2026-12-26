"""Shared HTTP client for all checks: strict, low-impact, never follows redirects."""
import requests

import config

UA = config.UA
TIMEOUT = config.REQUEST_TIMEOUT
MAX_BYTES = config.MAX_RESPONSE_BYTES


class Response:
    """Read-only snapshot of an HTTP response (status, headers, capped body)."""

    def __init__(self, url, status, headers, body, elapsed):
        self.url = url
        self.status = status
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.header_list = list(headers.items())
        self.body = body or b""
        self.elapsed = elapsed

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")

    def header(self, name, default=""):
        return self.headers.get(name.lower(), default)

    def cookie_headers(self):
        return [v for (k, v) in self.header_list if k.lower() == "set-cookie"]

    def is_html(self):
        ctype = self.header("content-type", "")
        return "html" in ctype.lower() or b"<html" in self.body[:2000].lower()


def fetch(url, method="GET", extra_headers=None):
    """Perform exactly one request, cap the body, close the stream."""
    headers = {"User-Agent": UA, "Accept": "text/html,application/json,text/plain,*/*"}
    if extra_headers:
        headers.update(extra_headers)
    with requests.request(method, url, headers=headers, timeout=TIMEOUT,
                          allow_redirects=False, verify=True, stream=True) as raw:
        status = raw.status_code
        resp_headers = raw.headers
        try:
            body = raw.raw.read(MAX_BYTES, decode_content=True)
        except Exception:
            body = b""
        elapsed = raw.elapsed.total_seconds() if raw.elapsed else 0.0
    return Response(url, status, resp_headers, body, elapsed)


def safe_fetch(url, method="GET", extra_headers=None):
    """fetch() that never raises; returns None on network errors."""
    try:
        return fetch(url, method=method, extra_headers=extra_headers)
    except requests.exceptions.RequestException:
        return None
