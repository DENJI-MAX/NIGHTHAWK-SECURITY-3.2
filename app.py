import json
from io import BytesIO

from flask import Flask, jsonify, render_template, request, send_file

from scanner.engine import assess
from scanner.report import render_html_report, render_markdown_report
from scanner.storage import delete_report, get_report, list_reports, save_report
from config import HOST, PORT, VERSION

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024


@app.get("/")
def home():
    return render_template("index.html")


@app.get("/health")
def health():
    return jsonify(status="ok", version=VERSION)


@app.post("/api/scan")
def scan():
    data = request.get_json(silent=True) or {}
    if data.get("authorized") is not True:
        return jsonify(error="Confirm that you own this target or have written authorization."), 403
    try:
        report = assess(data.get("target", ""), data.get("profile", "passive"))
        save_report(report)
        return jsonify(report)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except Exception:
        app.logger.exception("assessment failed")
        return jsonify(error="Assessment failed. Check the target and local network connection."), 500


@app.get("/api/history")
def history():
    return jsonify(list_reports())


def _send(raw, mimetype, filename):
    return send_file(BytesIO(raw), mimetype=mimetype, as_attachment=True, download_name=filename)


@app.get("/api/report/<scan_id>.json")
def download_json(scan_id):
    report = get_report(scan_id)
    if not report:
        return jsonify(error="Report not found."), 404
    raw = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")
    return _send(raw, "application/json", f"nighthawk-{scan_id}.json")


@app.get("/api/report/<scan_id>.html")
def download_html(scan_id):
    report = get_report(scan_id)
    if not report:
        return jsonify(error="Report not found."), 404
    return _send(render_html_report(report).encode("utf-8"),
                "text/html; charset=utf-8", f"nighthawk-{scan_id}.html")


@app.get("/api/report/<scan_id>.md")
def download_md(scan_id):
    report = get_report(scan_id)
    if not report:
        return jsonify(error="Report not found."), 404
    return _send(render_markdown_report(report).encode("utf-8"),
                "text/markdown; charset=utf-8", f"nighthawk-{scan_id}.md")


@app.delete("/api/report/<scan_id>")
def remove(scan_id):
    if delete_report(scan_id):
        return jsonify(status="deleted")
    return jsonify(error="Report not found."), 404


if __name__ == "__main__":
    print(f"NIGHTHAWK-X {VERSION} | http://{HOST}:{PORT}")
    app.run(host=HOST, port=PORT, debug=False)
