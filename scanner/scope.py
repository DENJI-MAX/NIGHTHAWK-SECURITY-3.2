import ipaddress
import socket
from urllib.parse import urlparse

ALLOWED_PORTS = {80, 443}


def _is_public_ip(ip_text):
    """True only for globally routable addresses."""
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return ip.is_global and not (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def validate_target(raw):
    """Validate an explicit public HTTP(S) destination. Returns (url, host, ips)."""
    if not raw or not isinstance(raw, str):
        raise ValueError("یک هدف وارد کنید.")
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("فقط آدرس‌های http و https پذیرفته می‌شوند.")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("نام هاست نامعتبر است.")
    if parsed.username or parsed.password:
        raise ValueError("هدف نباید شامل نام کاربری/رمز باشد.")
    if parsed.query or parsed.fragment:
        raise ValueError("هدف نباید شامل query string یا fragment باشد.")
    if parsed.port is not None and parsed.port not in ALLOWED_PORTS:
        raise ValueError("فقط پورت‌های ۸۰ و ۴۴۳ مجاز هستند.")
    # IP-literal targets are rejected outright (DNS names only).
    try:
        ipaddress.ip_address(host)
        raise ValueError("لطفاً به‌جای IP مستقیم، از نام دامنه استفاده کنید.")
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ValueError("دامنه قابل resolve نیست.")
    ips = sorted({i[4][0] for i in infos})
    if not ips or not any(_is_public_ip(ip) for ip in ips):
        raise ValueError("فقط مقصدهای عمومی (public) قابل ارزیابی هستند؛ آدرس خصوصی/رزرو شده رد شد.")
    if not all(_is_public_ip(ip) for ip in ips):
        raise ValueError("دامنه به آدرس خصوصی/رزرو شده resolve می‌شود؛ رد شد.")
    return raw, host, ips
