import time
import uuid
from datetime import datetime, timezone

import config
from .checks import run_checks
from .scope import validate_target

PROFILES = ("passive", "safe-active")

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
SCORE_WEIGHTS = {"Critical": 30, "High": 18, "Medium": 8, "Low": 3, "Info": 0}

LIMITATIONS_EN = (
    "NIGHTHAWK-X performs low-impact, detection-only assessment. It sends no exploit "
    "payloads, submits no forms, performs no brute force and no destructive or "
    "state-changing requests. The absence of findings does not prove that the target "
    "is secure. Findings describe how a real attacker could abuse an observed weakness "
    "so that owners can fix it. This tool is not a replacement for a manual pentest."
)
LIMITATIONS_FA = (
    "نایت‌هاوک-ایکس ارزیابی کم‌اثر و صرفاً تشخیصی انجام می‌دهد. هیچ اکسپلویت، ارسال فرم، "
    "brute force یا درخواست مخرب/تغییردهنده‌ی وضعیت اجرا نمی‌شود. نبودِ یافته به معنی امن بودن "
    "قطعی نیست. هر یافته توضیح می‌دهد مهاجم واقعی چگونه می‌تواند از آن ضعف سوءاستفاده کند تا "
    "مالک سایت آن را رفع کند. این ابزار جایگزین تست نفوذ دستی نیست."
)


def _grade(score):
    if score >= 80: return "F"
    if score >= 60: return "D"
    if score >= 40: return "C"
    if score >= 20: return "B"
    return "A"


def _risk(counts):
    if counts["Critical"] or counts["High"] >= 3: return "Critical"
    if counts["High"]: return "High"
    if counts["Medium"] >= 2: return "Medium"
    if counts["Medium"] or counts["Low"] >= 3: return "Low"
    if counts["Low"]: return "Low"
    return "Informational"


def assess(raw_target, profile="passive"):
    if profile not in PROFILES:
        raise ValueError("پروفایل اسکن نامعتبر است.")
    target, host, ips = validate_target(raw_target)
    started = time.time()
    checks, findings, meta = run_checks(target, host, profile)

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f.get("title", "")))
    # de-duplicate technology observations (case-insensitive)
    seen, uniq_tech = set(), []
    for t in meta.get("technologies", []):
        key = t.lower()
        if key not in seen:
            seen.add(key)
            uniq_tech.append(t)
    meta["technologies"] = uniq_tech
    for i, f in enumerate(findings, 1):
        f["id"] = f"F-{i:02d}"
    counts = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("Critical", "High", "Medium", "Low", "Info")}
    score = min(100, sum(counts[s] * w for s, w in SCORE_WEIGHTS.items()))
    categories = sorted({f["category"] for f in findings}) if findings else []
    owasp_hits = sorted({ref for f in findings for ref in f.get("references", []) if ref.startswith("OWASP")})

    return {
        "scan_id": str(uuid.uuid4())[:12],
        "version": config.VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "target": target, "host": host, "resolved_ips": ips, "profile": profile,
        "risk_score": score, "risk_grade": _grade(score), "overall_risk": _risk(counts),
        "counts": counts, "categories": categories, "owasp_references": owasp_hits,
        "checks": checks, "findings": findings, "metadata": meta,
        "duration_seconds": round(time.time() - started, 2),
        "limitations_en": LIMITATIONS_EN, "limitations_fa": LIMITATIONS_FA,
    }
