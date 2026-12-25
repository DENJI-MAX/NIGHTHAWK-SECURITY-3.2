"""SQLite history + JSON file persistence for assessment reports."""
import json
import sqlite3

from config import DB_PATH, REPORT_DIR


def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS scans (
        scan_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        target TEXT NOT NULL,
        host TEXT NOT NULL,
        profile TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        overall_risk TEXT NOT NULL,
        counts TEXT NOT NULL
    )""")
    return conn


def save_report(report):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / f"{report['scan_id']}.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    with _connect() as conn:
        conn.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?,?)",
                     (report["scan_id"], report["created_at"], report["target"], report["host"],
                      report["profile"], report["risk_score"], report["overall_risk"],
                      json.dumps(report["counts"], ensure_ascii=False)))


def get_report(scan_id):
    path = REPORT_DIR / f"{scan_id}.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def list_reports(limit=100):
    with _connect() as conn:
        rows = conn.execute(
            "SELECT scan_id, created_at, target, host, profile, risk_score, overall_risk, counts "
            "FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [{"scan_id": r[0], "created_at": r[1], "target": r[2], "host": r[3],
             "profile": r[4], "risk_score": r[5], "overall_risk": r[6],
             "counts": json.loads(r[7])} for r in rows]


def delete_report(scan_id):
    path = REPORT_DIR / f"{scan_id}.json"
    with _connect() as conn:
        cur = conn.execute("DELETE FROM scans WHERE scan_id=?", (scan_id,))
        deleted = cur.rowcount > 0
    if path.exists():
        path.unlink()
        deleted = True
    return deleted
