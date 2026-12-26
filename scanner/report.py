"""Standalone HTML and Markdown report renderers (self-contained, printable)."""
import html

SEV_COLORS = {"Critical": "#ff4d4d", "High": "#ff8a3d", "Medium": "#ffd166",
              "Low": "#74c69d", "Info": "#8d99ae"}
RISK_COLORS = {"Critical": "#ff4d4d", "High": "#ff8a3d", "Medium": "#ffd166",
               "Low": "#74c69d", "Informational": "#8d99ae"}


def _esc(v):
    return html.escape(str(v if v is not None else ""))


def _svg_gauge(score, color):
    radius, circumference = 52, 2 * 3.14159 * 52
    dash = int(circumference * score / 100)
    return f"""<svg viewBox="0 0 120 120" class="gauge"><circle cx="60" cy="60" r="{radius}" fill="none" stroke="#24262b" stroke-width="10"/><circle cx="60" cy="60" r="{radius}" fill="none" stroke="{color}" stroke-width="10" stroke-linecap="round" stroke-dasharray="{dash} {circumference}" transform="rotate(-90 60 60)"/><text x="60" y="58" text-anchor="middle" class="gauge-num">{score}</text><text x="60" y="78" text-anchor="middle" class="gauge-sub">/ 100</text></svg>"""


def _report_animations():
    """Entrance FX for the standalone report (screen only; print unaffected)."""
    return """\n/* entrance FX: screen only */
@media screen{.wrap{animation:repIn .6s cubic-bezier(.22,.9,.3,1) both}
.rep .mark{animation:markPulse 2.8s ease-in-out infinite}
.sum,.finding,.meta-item,table.log tr{animation:fadeInUp .55s cubic-bezier(.22,.9,.3,1) both}
.finding{animation-delay:calc(var(--i,0)*.09s)}
table.log tr{animation-delay:calc(var(--i,0)*.035s)}
.chip{animation:chipIn .5s cubic-bezier(.22,.9,.3,1) both;animation-delay:calc(var(--i,0)*.08s)}
.gauge circle:nth-child(2){animation:gaugeFill 1.2s cubic-bezier(.22,.9,.3,1) both}
h2{animation:fadeInUp .5s cubic-bezier(.22,.9,.3,1) both}
@keyframes repIn{from{opacity:0;transform:translateY(10px)}}
@keyframes fadeInUp{from{opacity:0;transform:translateY(14px)}}
@keyframes chipIn{from{opacity:0;transform:scale(.7)}}
@keyframes markPulse{50%{box-shadow:0 0 22px rgba(255,138,61,.55)}}
@keyframes gaugeFill{from{stroke-dasharray:0 326.7}}}
@media screen and (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
"""

def _sev_chips(counts):
    out = []
    for i, sev in enumerate(("Critical", "High", "Medium", "Low", "Info")):
        out.append(f'<span class="chip" style="--c:{SEV_COLORS[sev]};--i:{i}"><i></i>{sev}: {counts[sev]}</span>')
    return "".join(out)


def render_html_report(r):
    risk_color = RISK_COLORS.get(r["overall_risk"], "#8d99ae")
    findings_rows, checks_rows, meta_bits = [], [], []
    for idx, f in enumerate(r["findings"]):
        refs = " · ".join(_esc(x) for x in f.get("references", [])) or "—"
        findings_rows.append(f"""
<article class="finding" style="--sev:{SEV_COLORS[f['severity']]};--i:{idx}">
<header><span class="sev">{_esc(f['severity'])}</span><h3>{_esc(f['title'])}</h3>
<span class="fid">{_esc(f['id'])}</span></header>
<table class="kv"><tbody>
<tr><th>Category</th><td>{_esc(f['category'])}</td><th>Confidence</th><td>{_esc(f['confidence'])}</td><th>References</th><td>{refs}</td></tr>
</tbody></table>
<div class="block attack"><h4>⚔ Attack scenario — how an attacker uses this</h4><p>{_esc(f['attack_scenario'])}</p></div>
<div class="block evidence"><h4>Evidence observed</h4><pre>{_esc(f['evidence'])}</pre></div>
<div class="block fix"><h4>✓ Remediation</h4><p>{_esc(f['recommendation'])}</p></div>
</article>""")
    for c_idx, c in enumerate(r["checks"]):
        status = c["status"]
        cls = {"PASS": "pass", "FAIL": "fail", "WARN": "warn"}.get(status, "info")
        checks_rows.append(f'<tr style="--i:{c_idx}"><td>{_esc(c["name"])}</td><td class="{cls}">{status}</td><td>{_esc(c["detail"])}</td></tr>')
    m = r.get("metadata", {})
    if m.get("technologies"):
        meta_bits.append(("<b>Technologies</b>", ", ".join(_esc(t) for t in m["technologies"][:20])))
    if m.get("tls"):
        t = m["tls"]
        meta_bits.append(("<b>TLS</b>", f"{_esc(t.get('version'))} · {_esc(t.get('cipher'))} · expires {_esc(t.get('expires'))}"))
    if m.get("dns"):
        d = m["dns"]
        meta_bits.append(("<b>DNS</b>", f"SPF: {_esc(d.get('spf') or 'none')} · DMARC: {_esc(d.get('dmarc') or 'none')} · CAA: {_esc(', '.join(d.get('caa') or []) or 'none')}"))
    if m.get("crawl"):
        meta_bits.append(("<b>Crawl</b>", f"{m['crawl'].get('pages_fetched', 0)} page(s), {m['crawl'].get('requests', 0)} request(s) issued"))
    if m.get("links"):
        meta_bits.append(("<b>Links inventoried</b>", str(len(m["links"]))))
    if m.get("forms"):
        meta_bits.append(("<b>Forms inventoried</b>", str(len(m["forms"]))))
    if m.get("js_libraries"):
        meta_bits.append(("<b>JS libraries</b>", ", ".join(_esc(t) for t in m["js_libraries"][:15])))
    if m.get("third_party_scripts"):
        meta_bits.append(("<b>Third-party script hosts</b>", ", ".join(_esc(t) for t in m["third_party_scripts"][:12])))
    if m.get("subdomains"):
        meta_bits.append(("<b>Public subdomains</b>", ", ".join(f"{_esc(s['name'])} ({_esc(s['ip'])})" for s in m["subdomains"][:12])))
    if m.get("sitemap_urls"):
        meta_bits.append(("<b>Sitemap URLs</b>", str(m["sitemap_urls"])))
    if m.get("http_methods"):
        meta_bits.append(("<b>HTTP methods (main)</b>", ", ".join(m["http_methods"])))
    meta_html = "".join(f'<div class="meta-item" style="--i:{i}"><span>{k}</span><span>{v}</span></div>' for i, (k, v) in enumerate(meta_bits))
    owasp = " · ".join(_esc(x) for x in r.get("owasp_references", [])) or "—"

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NIGHTHAWK-X report · {_esc(r['host'])}</title><style>
:root{{--bg:#131519;--panel:#1b1e24;--line:#272b33;--fg:#e8e6e3;--mut:#8d99ae;--acc:#ff8a3d}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 'Segoe UI',system-ui,sans-serif}}
.wrap{{max-width:980px;margin:0 auto;padding:36px 20px 60px}}
header.rep{{display:flex;flex-wrap:wrap;gap:18px;align-items:center;border-bottom:1px solid var(--line);padding-bottom:22px;margin-bottom:26px}}
.logo{{display:flex;align-items:center;gap:12px}}.logo .mark{{width:44px;height:44px;border-radius:10px;background:linear-gradient(135deg,#ff8a3d,#c2500f);display:flex;align-items:center;justify-content:center;font-size:22px;color:#131519;font-weight:800}}
.logo h1{{margin:0;font-size:20px;letter-spacing:.5px}}.logo small{{color:var(--mut);display:block}}
.repmeta{{margin-left:auto;text-align:right;color:var(--mut);font-size:13px}}
.sum{{display:flex;flex-wrap:wrap;gap:22px;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:22px;margin-bottom:26px;align-items:center}}
.gauge{{width:150px;flex:none}}.gauge-num{{fill:#e8e6e3;font-size:30px;font-weight:700}}.gauge-sub{{fill:#8d99ae;font-size:11px}}
.riskline{{flex:1;min-width:220px}}
.riskword{{font-size:26px;font-weight:800;color:{risk_color}}}
.chips{{margin-top:10px;display:flex;flex-wrap:wrap;gap:8px}}
.chip{{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);padding:4px 10px;border-radius:20px;font-size:12.5px;color:var(--mut)}}
.chip i{{width:9px;height:9px;border-radius:50%;background:var(--c)}}
h2{{font-size:17px;letter-spacing:.4px;border-left:3px solid var(--acc);padding-left:10px;margin:30px 0 14px}}
.finding{{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--sev);border-radius:12px;padding:16px 18px;margin-bottom:14px}}
.finding header{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}
.sev{{background:var(--sev);color:#131519;font-weight:800;font-size:12px;padding:3px 10px;border-radius:14px}}
.finding h3{{margin:0;font-size:16px;flex:1}}.fid{{color:var(--mut);font-size:12px}}
table.kv{{width:100%;font-size:13px;border-collapse:collapse;margin-top:8px}}
table.kv th{{text-align:left;color:var(--mut);font-weight:600;padding:4px 10px 4px 0;white-space:nowrap}}
table.kv td{{padding:4px 8px;color:var(--fg)}}
.block{{margin-top:12px;border-radius:8px;padding:12px 14px}}
.block h4{{margin:0 0 6px;font-size:12.5px;letter-spacing:.6px;color:var(--mut);text-transform:uppercase}}
.attack{{background:#241a16;border:1px solid #3d2a1c}}.fix{{background:#152019;border:1px solid #22352a}}
.evidence{{background:#171a20;border:1px solid var(--line)}}.evidence pre{{margin:0;white-space:pre-wrap;word-break:break-all;font:12.5px/1.5 Consolas,monospace;color:#c9d1d9}}
table.log{{width:100%;border-collapse:collapse;font-size:13px}}
table.log td{{border-bottom:1px solid var(--line);padding:7px 8px;vertical-align:top}}
td.pass{{color:#74c69d;font-weight:700}}td.fail{{color:#ff4d4d;font-weight:700}}td.warn{{color:#ffd166;font-weight:700}}td.info{{color:#8d99ae}}
.meta-item{{display:flex;gap:10px;padding:7px 0;border-bottom:1px dashed var(--line);font-size:13.5px}}
.meta-item span:first-child{{min-width:150px;color:var(--mut)}}
footer{{margin-top:34px;border-top:1px solid var(--line);padding-top:16px;color:var(--mut);font-size:13px}}
footer .fa{{direction:rtl;text-align:right;display:block;margin-top:8px;font-family:Tahoma,'Segoe UI',sans-serif;unicode-bidi:isolate}}
@media print{{body{{background:#fff;color:#111}} .wrap{{max-width:none}} .finding,.sum{{break-inside:avoid}}}}
{_report_animations()}
</style></head><body><div class="wrap">
<header class="rep"><div class="logo"><div class="mark">N</div><div><h1>NIGHTHAWK-X {_esc(r.get('profile') and '')}Security Assessment Report</h1><small>Detection-only · authorized assessment</small></div></div>
<div class="repmeta"><div><b>Target:</b> {_esc(r['target'])}</div><div><b>Scan ID:</b> {_esc(r['scan_id'])} · <b>Profile:</b> {_esc(r['profile'])}</div><div>{_esc(r['created_at'])} · {_esc(r['duration_seconds'])}s</div></div></header>
<section class="sum">{_svg_gauge(r['risk_score'], risk_color)}
<div class="riskline"><div class="riskword">{_esc(r['overall_risk'])} risk · grade {_esc(r['risk_grade'])}</div>
<div class="chips">{_sev_chips(r['counts'])}</div>
<div style="margin-top:10px;color:var(--mut);font-size:13px"><b>OWASP mappings observed:</b> {owasp}</div></div></section>
<h2>Findings &amp; attack-path analysis ({len(r['findings'])})</h2>
{''.join(findings_rows) or '<p class="mut" style="color:var(--mut)">No findings recorded for this profile.</p>'}
<h2>Check log ({len(r['checks'])})</h2>
<table class="log">{''.join(checks_rows)}</table>
<h2>Target metadata</h2>
{meta_html or '<p style="color:var(--mut)">No metadata collected.</p>'}
<footer><div>{_esc(r['limitations_en'])}</div><div class="fa" dir="rtl" lang="fa">{_esc(r['limitations_fa'])}</div>
<div style="margin-top:10px">NIGHTHAWK-X {_esc(r.get('version','3.2.0'))} · MIT licensed · authorized use only</div></footer>
</div></body></html>"""


def render_markdown_report(r):
    lines = [f"# NIGHTHAWK-X Security Assessment — {r['target']}",
             f"Scan ID: `{r['scan_id']}` · Profile: `{r['profile']}` · {r['created_at']} · {r['duration_seconds']}s",
             f"**Risk: {r['overall_risk']} · Score {r['risk_score']}/100 · Grade {r['risk_grade']}**",
             f"Counts: {', '.join(f'{k}: {v}' for k, v in r['counts'].items())}", ""]
    if r["findings"]:
        lines.append("## Findings")
        for f in r["findings"]:
            lines += [f"### {f['id']} [{f['severity']}] {f['title']}",
                      f"- Category: {f['category']} · Confidence: {f['confidence']}",
                      f"- References: {', '.join(f.get('references', []))}",
                      f"- **Attack scenario:** {f['attack_scenario']}",
                      f"- **Evidence:** `{f['evidence']}`",
                      f"- **Remediation:** {f['recommendation']}", ""]
    lines.append("## Checks")
    lines += [f"- [{c['status']}] {c['name']} — {c['detail']}" for c in r["checks"]]
    m = r.get("metadata", {})
    if m.get("technologies"):
        lines += ["", "## Technologies", ", ".join(m["technologies"])]
    if m.get("js_libraries"):
        lines += ["", "## JS libraries", ", ".join(m["js_libraries"])]
    if m.get("subdomains"):
        lines += ["", "## Public subdomains", ", ".join(s["name"] for s in m["subdomains"])]
    lines += ["", "---", r["limitations_en"], "", r["limitations_fa"]]
    return "\n".join(lines)
