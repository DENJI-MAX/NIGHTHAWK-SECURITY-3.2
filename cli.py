import argparse
import json
import sys

from scanner.engine import assess
from scanner.report import render_html_report, render_markdown_report
from scanner.storage import save_report

RESET, RED, YEL, GRN, CYN, BOLD = "\033[0m", "\033[31m", "\033[33m", "\033[32m", "\033[36m", "\033[1m"
SEV_COLOR = {"Critical": RED, "High": RED, "Medium": YEL, "Low": GRN, "Info": CYN}


def main():
    parser = argparse.ArgumentParser(
        description="NIGHTHAWK-X 3.2.0 — detection-only web security assessment")
    parser.add_argument("target", help="Public website you own or are authorized to assess")
    parser.add_argument("--profile", choices=["passive", "safe-active"], default="passive")
    parser.add_argument("--json", dest="json_out", help="Write JSON report to file")
    parser.add_argument("--html", dest="html_out", help="Write standalone HTML report to file")
    parser.add_argument("--md", dest="md_out", help="Write Markdown report to file")
    parser.add_argument("--confirm-authorized", action="store_true",
                        help="Confirm ownership or written permission")
    args = parser.parse_args()
    if not args.confirm_authorized:
        parser.error("Authorization confirmation (--confirm-authorized) is required.")

    try:
        report = assess(args.target, args.profile)
        save_report(report)
    except Exception as exc:
        print(f"Assessment error: {exc}", file=sys.stderr)
        raise SystemExit(2)

    print(f"\n{BOLD}NIGHTHAWK-X 3.2.0{RESET} | {report['target']} | profile: {report['profile']}")
    print(f"Risk: {BOLD}{report['overall_risk']}{RESET} | score {report['risk_score']}/100 "
          f"| grade {report['risk_grade']} | {report['duration_seconds']}s")
    counts = " · ".join(f"{k}: {v}" for k, v in report["counts"].items() if v)
    print(f"Findings: {len(report['findings'])}" + (f" ({counts})" if counts else ""))
    for f in report["findings"]:
        color = SEV_COLOR.get(f["severity"], "")
        print(f"  {color}[{f['severity']:<8}]{RESET} {f['id']} {f['title']}")
    print(f"\nChecks executed: {len(report['checks'])}"
          f" | requests issued: {report['metadata']['crawl']['requests']}")
    print("Each finding includes the attacker scenario, evidence and the fix "
          "(see HTML report).")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
        print(f"Saved JSON: {args.json_out}")
    if args.html_out:
        with open(args.html_out, "w", encoding="utf-8") as fh:
            fh.write(render_html_report(report))
        print(f"Saved HTML: {args.html_out}")
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(render_markdown_report(report))
        print(f"Saved Markdown: {args.md_out}")


if __name__ == "__main__":
    main()
