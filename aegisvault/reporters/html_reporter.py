"""Standalone, single-file offline HTML5 reporter (zero external CDN dependencies)."""

from __future__ import annotations

import html

from ..models import AuditReport, Severity, isoformat_utc

_INLINE_LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="44" height="44" aria-hidden="true">
  <defs>
    <linearGradient id="sg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0f172a"/><stop offset="100%" stop-color="#1e293b"/>
    </linearGradient>
    <linearGradient id="ag" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38bdf8"/><stop offset="100%" stop-color="#2563eb"/>
    </linearGradient>
  </defs>
  <rect x="8" y="8" width="240" height="240" rx="48" fill="#0f172a" stroke="#1e293b" stroke-width="5"/>
  <path d="M128 38 L203 65.5 V123 C203 170.5 168 203 128 218 C88 203 53 170.5 53 123 V65.5 Z"
        fill="url(#sg)" stroke="url(#ag)" stroke-width="8" stroke-linejoin="round"/>
  <circle cx="128" cy="123" r="40" fill="#1e293b" stroke="#38bdf8" stroke-width="5.5"/>
  <line x1="128" y1="93" x2="128" y2="108" stroke="#94a3b8" stroke-width="5.5" stroke-linecap="round"/>
  <line x1="128" y1="138" x2="128" y2="153" stroke="#94a3b8" stroke-width="5.5" stroke-linecap="round"/>
  <line x1="98" y1="123" x2="113" y2="123" stroke="#94a3b8" stroke-width="5.5" stroke-linecap="round"/>
  <line x1="143" y1="123" x2="158" y2="123" stroke="#94a3b8" stroke-width="5.5" stroke-linecap="round"/>
  <circle cx="128" cy="123" r="15" fill="#0f172a" stroke="#2563eb" stroke-width="5.5"/>
  <circle cx="128" cy="123" r="5.8" fill="#38bdf8"/>
</svg>"""


def _esc(val: object) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def _grade_class(grade: str) -> str:
    if grade in ("A", "B"):
        return "grade-good"
    if grade == "C":
        return "grade-warn"
    return "grade-bad"


def render_html(report: AuditReport) -> str:
    """Render an AuditReport as a self-contained, interactive offline HTML5 document."""
    sev = report.severity_counts
    generated = _esc(isoformat_utc(report.generated_at))
    ledger_badge = (
        '<span class="pill pill-ok">Restore Ledger: Verified</span>'
        if report.ledger_valid is not False
        else '<span class="pill pill-crit">Restore Ledger: Integrity Failed</span>'
    )
    drift_badge = ""
    if report.drift is not None:
        d = report.drift
        sign = "+" if d.score_delta >= 0 else ""
        pill_cls = "pill-crit" if d.regressed else "pill-ok"
        drift_badge = (
            f' <span class="pill {pill_cls}">Drift: {sign}{d.score_delta} pts '
            f'(+{len(d.new_findings)} / -{len(d.resolved_findings)})</span>'
        )

    compound_section = ""
    if report.correlation is not None:
        corr = report.correlation
        cr_cards: list[str] = []
        for cr in corr.compound_risks:
            lvl = cr.risk_level.value
            hl_html = "".join(f"<li>{_esc(h)}</li>" for h in cr.exposure_highlights)
            cr_cards.append(
                f"<article class='finding-card sev-{_esc(lvl)}'>"
                "<div class='finding-head'>"
                f"<span class='badge badge-{_esc(lvl)}'>{_esc(lvl.upper())}</span>"
                f"<code class='rule-id'>{_esc(cr.risk_id)}</code>"
                f"<h3>{_esc(cr.title)}</h3>"
                f"<span class='target-tag'>{_esc(cr.target_id)} ({_esc(cr.hostname)})</span>"
                "</div>"
                f"<p class='finding-meta'>Exposure: <code>{_esc(cr.exposure_severity.value.upper())}</code> "
                f"({cr.exposure_count} finding(s)) &middot; Resilience: <code>{cr.resilience_score}/100 ({_esc(cr.resilience_grade)})</code></p>"
                f"<p class='finding-msg'>{_esc(cr.summary)}</p>"
                f"<ul class='sub'>{hl_html}</ul>"
                f"<p class='finding-rem'><strong>Remediation:</strong> {_esc(cr.remediation)}</p>"
                "</article>"
            )
        unmatched_html = ""
        if corr.unmatched_exposure_hosts:
            unmatched_html = (
                "<p class='finding-msg'><strong>Exposed AegisInfra hosts without backup coverage:</strong> "
                + ", ".join(f"<code>{_esc(h)}</code>" for h in corr.unmatched_exposure_hosts)
                + "</p>"
            )
        inner_cr = (
            "\n".join(cr_cards)
            if cr_cards
            else "<div class='empty-state'>No compound exposure &times; resilience risks detected.</div>"
        )
        compound_section = (
            "<section>"
            f"<h2>Compound Risks (AegisInfra &times; AegisVault) &mdash; {len(corr.compound_risks)}</h2>"
            f"<p class='sub'>Matched targets: {corr.matched_targets} &middot; Sources: "
            + ", ".join(f"<code>{_esc(s)}</code>" for s in corr.aegisinfra_sources)
            + "</p>"
            + unmatched_html
            + inner_cr
            + "</section>"
        )

    target_rows: list[str] = []
    for t in report.targets:
        s = t.summary
        age_h = s.get("latest_snapshot_age_hours")
        age_str = (
            "none"
            if age_h is None
            else (f"{float(age_h) / 24.0:.1f}d" if float(age_h) >= 48 else f"{float(age_h):.1f}h")
        )
        ret_str = (
            "destructive mirror"
            if s.get("destructive_mirror")
            else ("configured" if s.get("retention_configured") else "missing")
        )
        enc = str(s.get("encryption_status", "unknown"))
        rst = str(s.get("last_restore_drill_status", "never_tested"))
        rto = s.get("last_restore_rto_seconds")
        rst_label = f"{rst} ({float(rto):.1f}s)" if rto is not None else rst

        target_rows.append(
            "<tr>"
            f"<td><strong>{_esc(t.target_id)}</strong><div class='sub'>{_esc(t.target_name)}</div></td>"
            f"<td><span class='tag'>{_esc(t.backend)}</span></td>"
            f"<td>{_esc(t.hostname or t.asset_id)}<div class='sub'>{_esc(t.environment)}</div></td>"
            f"<td><span class='score-pill {_grade_class(t.grade)}'>{t.resilience_score} ({_esc(t.grade)})</span></td>"
            f"<td>{_esc(age_str)}</td>"
            f"<td><span class='tag {'tag-ok' if enc == 'encrypted' else 'tag-bad'}'>{_esc(enc)}</span></td>"
            f"<td><span class='tag {'tag-ok' if ret_str == 'configured' else 'tag-bad'}'>{_esc(ret_str)}</span></td>"
            f"<td><span class='tag {'tag-ok' if rst == 'passed' else 'tag-bad'}'>{_esc(rst_label)}</span></td>"
            "</tr>"
        )

    finding_cards: list[str] = []
    for f in report.findings:
        sev_val = f.severity.value
        cat_val = f.category.value
        finding_cards.append(
            f"<article class='finding-card sev-{_esc(sev_val)}' "
            f"data-severity='{_esc(sev_val)}' data-category='{_esc(cat_val)}'>"
            "<div class='finding-head'>"
            f"<span class='badge badge-{_esc(sev_val)}'>{_esc(sev_val.upper())}</span>"
            f"<code class='rule-id'>{_esc(f.rule_id)}</code>"
            f"<h3>{_esc(f.title)}</h3>"
            f"<span class='target-tag'>{_esc(f.target_id)} ({_esc(f.backend)})</span>"
            "</div>"
            f"<p class='finding-meta'>Asset: <code>{_esc(f.asset_id)}</code> &middot; "
            f"Host: <code>{_esc(f.hostname)}</code> &middot; "
            f"Env: <code>{_esc(f.environment)}</code> &middot; "
            f"Category: <code>{_esc(cat_val)}</code></p>"
            f"<p class='finding-msg'><strong>Detail:</strong> {_esc(f.message)}</p>"
            f"<p class='finding-rem'><strong>Remediation:</strong> {_esc(f.remediation)}</p>"
            "</article>"
        )

    findings_html = (
        "\n".join(finding_cards)
        if finding_cards
        else "<div class='empty-state'>No resilience findings detected. All audited backup targets passed.</div>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AegisVault Resilience Report — Score {report.resilience_score}/100 ({_esc(report.grade)})</title>
<style>
  :root {{
    --bg: #0b1220;
    --surface: #0f172a;
    --card: #1e293b;
    --border: #334155;
    --text: #f8fafc;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-2: #2563eb;
    --crit: #ef4444;
    --high: #f97316;
    --med: #eab308;
    --low: #38bdf8;
    --ok: #22c55e;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1180px; margin: 0 auto; padding: 28px 20px 60px; }}
  header {{
    display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap;
    background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 20px 24px;
    margin-bottom: 22px;
  }}
  .brand {{ display: flex; align-items: center; gap: 14px; }}
  .brand h1 {{ margin: 0; font-size: 24px; font-weight: 800; letter-spacing: -0.4px; }}
  .brand h1 span {{ color: var(--accent); }}
  .brand .subtitle {{ color: var(--muted); font-size: 12px; letter-spacing: 1.4px; text-transform: uppercase; font-weight: 600; }}
  .meta-right {{ text-align: right; font-size: 13px; color: var(--muted); }}
  .grid-kpi {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px;
  }}
  .kpi {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px;
  }}
  .kpi .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: var(--muted); font-weight: 600; }}
  .kpi .val {{ font-size: 26px; font-weight: 800; margin-top: 4px; }}
  .kpi-crit .val {{ color: var(--crit); }}
  .kpi-high .val {{ color: var(--high); }}
  .kpi-med .val {{ color: var(--med); }}
  .kpi-low .val {{ color: var(--low); }}
  .grade-good {{ color: var(--ok); }}
  .grade-warn {{ color: var(--med); }}
  .grade-bad {{ color: var(--crit); }}
  section {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 18px 20px; margin-bottom: 22px;
  }}
  section h2 {{ margin: 0 0 14px; font-size: 16px; letter-spacing: 0.2px; color: var(--text); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.8px; }}
  .sub {{ font-size: 11px; color: var(--muted); }}
  .tag {{
    display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 600;
    background: var(--card); color: var(--text); border: 1px solid var(--border);
  }}
  .tag-ok {{ border-color: rgba(34,197,94,.45); color: #86efac; }}
  .tag-bad {{ border-color: rgba(239,68,68,.45); color: #fca5a5; }}
  .score-pill {{ font-weight: 800; }}
  .pill {{ display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; margin-top: 6px; }}
  .pill-ok {{ background: rgba(34,197,94,.16); color: #86efac; border: 1px solid rgba(34,197,94,.4); }}
  .pill-crit {{ background: rgba(239,68,68,.16); color: #fca5a5; border: 1px solid rgba(239,68,68,.4); }}
  .filters {{ display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }}
  .filter-btn {{
    background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px;
    padding: 6px 12px; font-size: 12px; font-weight: 600; cursor: pointer;
  }}
  .filter-btn.active {{ background: var(--accent-2); border-color: var(--accent); }}
  .filter-input, .filter-select {{
    background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px;
    padding: 6px 10px; font-size: 13px;
  }}
  .filter-input {{ flex: 1; min-width: 200px; }}
  .finding-card {{
    background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--accent);
    border-radius: 10px; padding: 14px 16px; margin-bottom: 12px;
  }}
  .finding-card.sev-critical {{ border-left-color: var(--crit); }}
  .finding-card.sev-high {{ border-left-color: var(--high); }}
  .finding-card.sev-medium {{ border-left-color: var(--med); }}
  .finding-card.sev-low {{ border-left-color: var(--low); }}
  .finding-head {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 6px; }}
  .finding-head h3 {{ margin: 0; font-size: 15px; flex: 1; }}
  .badge {{ padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 800; }}
  .badge-critical {{ background: rgba(239,68,68,.22); color: #fca5a5; }}
  .badge-high {{ background: rgba(249,115,22,.22); color: #fdba74; }}
  .badge-medium {{ background: rgba(234,179,8,.22); color: #fde047; }}
  .badge-low {{ background: rgba(56,189,248,.2); color: #7dd3fc; }}
  .badge-info {{ background: rgba(148,163,184,.2); color: #cbd5e1; }}
  .rule-id {{ background: var(--surface); padding: 2px 7px; border-radius: 6px; font-size: 12px; color: var(--accent); }}
  .target-tag {{ font-size: 12px; color: var(--muted); }}
  .finding-meta {{ margin: 0 0 8px; font-size: 12px; color: var(--muted); }}
  .finding-msg, .finding-rem {{ margin: 4px 0; font-size: 13px; }}
  .finding-rem {{ color: #cbd5e1; }}
  .empty-state {{ padding: 20px; text-align: center; color: #86efac; font-weight: 600; }}
  footer {{ text-align: center; font-size: 12px; color: var(--muted); margin-top: 24px; }}
  @media (max-width: 720px) {{ .meta-right {{ text-align: left; }} table {{ display: block; overflow-x: auto; }} }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      {_INLINE_LOGO_SVG}
      <div>
        <h1>Aegis<span>Vault</span></h1>
        <div class="subtitle">Backup Resilience Audit Report</div>
      </div>
    </div>
    <div class="meta-right">
      <div>Generated: <code>{generated}</code></div>
      <div>Tool: AegisVault v{_esc(report.tool_version)} &middot; Domain: <code>{_esc(report.domain)}</code></div>
      {ledger_badge}{drift_badge}
    </div>
  </header>

  <div class="grid-kpi">
    <div class="kpi">
      <div class="label">Resilience Score</div>
      <div class="val {_grade_class(report.grade)}">{report.resilience_score}/100 ({_esc(report.grade)})</div>
    </div>
    <div class="kpi">
      <div class="label">Targets Audited</div>
      <div class="val">{report.targets_audited}</div>
    </div>
    <div class="kpi kpi-crit">
      <div class="label">Critical</div>
      <div class="val">{sev.get(Severity.CRITICAL.value, 0)}</div>
    </div>
    <div class="kpi kpi-high">
      <div class="label">High</div>
      <div class="val">{sev.get(Severity.HIGH.value, 0)}</div>
    </div>
    <div class="kpi kpi-med">
      <div class="label">Medium</div>
      <div class="val">{sev.get(Severity.MEDIUM.value, 0)}</div>
    </div>
    <div class="kpi kpi-low">
      <div class="label">Low</div>
      <div class="val">{sev.get(Severity.LOW.value, 0)}</div>
    </div>
  </div>

  <section>
    <h2>Target Resilience Overview</h2>
    <table>
      <thead>
        <tr>
          <th>Target</th><th>Backend</th><th>Host / Asset</th><th>Score</th>
          <th>Latest Age</th><th>Encryption</th><th>Retention</th><th>Restore Drill</th>
        </tr>
      </thead>
      <tbody>
        {"".join(target_rows)}
      </tbody>
    </table>
  </section>

  {compound_section}

  <section>
    <h2>Findings (<span id="visible-count">{len(report.findings)}</span> / {len(report.findings)})</h2>
    <div class="filters">
      <button class="filter-btn active" data-sev="all">All</button>
      <button class="filter-btn" data-sev="critical">Critical</button>
      <button class="filter-btn" data-sev="high">High</button>
      <button class="filter-btn" data-sev="medium">Medium</button>
      <button class="filter-btn" data-sev="low">Low</button>
      <select id="cat-filter" class="filter-select" aria-label="Filter by category">
        <option value="all">All categories</option>
        <option value="freshness">Freshness</option>
        <option value="encryption">Encryption</option>
        <option value="colocation">Co-location</option>
        <option value="retention">Retention</option>
        <option value="restore">Restore</option>
        <option value="collection">Collection</option>
      </select>
      <input id="kw-filter" class="filter-input" type="search" placeholder="Filter by rule, target, host, or keyword..." />
    </div>
    <div id="findings-list">
      {findings_html}
    </div>
  </section>

  <footer>Generated offline by AegisVault v{_esc(report.tool_version)} &mdash; Zero-dependency Backup Resilience Auditor</footer>
</div>
<script>
(function () {{
  var activeSev = "all";
  var buttons = document.querySelectorAll(".filter-btn");
  var catSel = document.getElementById("cat-filter");
  var kwInput = document.getElementById("kw-filter");
  var cards = document.querySelectorAll(".finding-card");
  var countEl = document.getElementById("visible-count");

  function applyFilters() {{
    var cat = catSel.value;
    var kw = kwInput.value.trim().toLowerCase();
    var shown = 0;
    cards.forEach(function (card) {{
      var okSev = activeSev === "all" || card.dataset.severity === activeSev;
      var okCat = cat === "all" || card.dataset.category === cat;
      var okKw = !kw || card.textContent.toLowerCase().indexOf(kw) !== -1;
      var visible = okSev && okCat && okKw;
      card.style.display = visible ? "" : "none";
      if (visible) shown += 1;
    }});
    if (countEl) countEl.textContent = String(shown);
  }}

  buttons.forEach(function (btn) {{
    btn.addEventListener("click", function () {{
      buttons.forEach(function (b) {{ b.classList.remove("active"); }});
      btn.classList.add("active");
      activeSev = btn.dataset.sev;
      applyFilters();
    }});
  }});
  catSel.addEventListener("change", applyFilters);
  kwInput.addEventListener("input", applyFilters);
}})();
</script>
</body>
</html>
"""
