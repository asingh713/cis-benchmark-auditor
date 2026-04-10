"""Self-contained HTML report generator."""
from __future__ import annotations

import os
from datetime import datetime

from cis_auditor.checks.base import CheckResult, Severity, Status, SEVERITY_WEIGHTS


_SEVERITY_BADGE = {
    Severity.CRITICAL: ("sev-critical", "CRITICAL"),
    Severity.HIGH:     ("sev-high",     "HIGH"),
    Severity.MEDIUM:   ("sev-medium",   "MEDIUM"),
    Severity.LOW:      ("sev-low",      "LOW"),
}

_STATUS_BADGE = {
    Status.PASS:  ("status-pass",  "PASS"),
    Status.FAIL:  ("status-fail",  "FAIL"),
    Status.ERROR: ("status-error", "ERROR"),
    Status.SKIP:  ("status-skip",  "SKIP"),
}


def render(results: list[CheckResult], system_info: dict, score: float, grade: str, report_dir: str) -> str:
    """Write an HTML report and return the file path."""
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(report_dir, f"cis_report_{ts}.html")
    with open(path, "w") as fh:
        fh.write(_build_html(results, system_info, score, grade))
    return path


def _build_html(results: list[CheckResult], system_info: dict, score: float, grade: str) -> str:
    summary = _calc_summary(results)
    grade_class = {"A": "grade-a", "B": "grade-b", "C": "grade-c", "D": "grade-d", "F": "grade-f"}.get(grade, "")
    rows = "\n".join(_row(r) for r in results)
    sev_cards = _severity_cards(summary)
    circumference = 2 * 3.14159 * 54  # radius=54
    dash_offset = circumference * (1 - score / 100)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CIS Benchmark Report — {system_info['hostname']}</title>
<style>
  :root {{
    --bg:       #0f1117;
    --surface:  #1a1d27;
    --surface2: #22263a;
    --border:   #2e3350;
    --text:     #e2e8f0;
    --muted:    #8892b0;
    --green:    #4ade80;
    --red:      #f87171;
    --yellow:   #fbbf24;
    --blue:     #60a5fa;
    --purple:   #a78bfa;
    --orange:   #fb923c;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; font-size: 14px; line-height: 1.6; }}
  a {{ color: var(--blue); }}

  /* ── Layout ── */
  .container {{ max-width: 1100px; margin: 0 auto; padding: 0 24px 48px; }}
  header {{ background: var(--surface); border-bottom: 1px solid var(--border); padding: 16px 24px; display: flex; align-items: center; justify-content: space-between; }}
  header h1 {{ font-size: 18px; font-weight: 600; letter-spacing: -0.3px; }}
  header .meta {{ font-size: 12px; color: var(--muted); text-align: right; line-height: 1.8; }}

  /* ── Hero (score) ── */
  .hero {{ display: flex; gap: 32px; align-items: center; margin: 32px 0; flex-wrap: wrap; }}
  .score-ring {{ position: relative; width: 140px; height: 140px; flex-shrink: 0; }}
  .score-ring svg {{ transform: rotate(-90deg); }}
  .score-ring .ring-bg  {{ fill: none; stroke: var(--surface2); stroke-width: 10; }}
  .score-ring .ring-fg  {{ fill: none; stroke-width: 10; stroke-linecap: round; transition: stroke-dashoffset 1s ease; }}
  .score-ring .ring-text {{ position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; }}
  .score-ring .score-num  {{ font-size: 28px; font-weight: 700; line-height: 1; }}
  .score-ring .score-pct  {{ font-size: 11px; color: var(--muted); }}
  .hero-stats {{ display: flex; gap: 24px; flex-wrap: wrap; }}
  .stat {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px 24px; min-width: 110px; text-align: center; }}
  .stat .val {{ font-size: 28px; font-weight: 700; }}
  .stat .lbl {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; margin-top: 2px; }}
  .pass-val {{ color: var(--green); }}
  .fail-val {{ color: var(--red); }}
  .err-val  {{ color: var(--yellow); }}
  .grade-badge {{ font-size: 48px; font-weight: 800; width: 80px; height: 80px; border-radius: 12px;
    display: flex; align-items: center; justify-content: center; border: 2px solid; }}
  .grade-a {{ color: var(--green); border-color: var(--green); }}
  .grade-b {{ color: var(--blue); border-color: var(--blue); }}
  .grade-c {{ color: var(--yellow); border-color: var(--yellow); }}
  .grade-d {{ color: var(--orange); border-color: var(--orange); }}
  .grade-f {{ color: var(--red); border-color: var(--red); }}

  /* ── Severity cards ── */
  .sev-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin: 24px 0; }}
  .sev-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px; border-left: 4px solid; }}
  .sev-card.sev-critical {{ border-left-color: var(--red); }}
  .sev-card.sev-high     {{ border-left-color: var(--orange); }}
  .sev-card.sev-medium   {{ border-left-color: var(--yellow); }}
  .sev-card.sev-low      {{ border-left-color: var(--blue); }}
  .sev-card h3 {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); margin-bottom: 8px; }}
  .sev-card .nums {{ display: flex; gap: 16px; }}
  .sev-card .num  {{ font-size: 24px; font-weight: 700; }}

  /* ── Table ── */
  h2 {{ font-size: 16px; font-weight: 600; margin: 32px 0 12px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }}
  .filter-bar {{ display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }}
  .filter-btn {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 6px; padding: 4px 12px;
    font-size: 12px; color: var(--text); cursor: pointer; transition: background 0.15s; }}
  .filter-btn:hover, .filter-btn.active {{ background: var(--border); }}
  table {{ width: 100%; border-collapse: collapse; }}
  th {{ background: var(--surface2); padding: 10px 12px; text-align: left; font-size: 11px; text-transform: uppercase;
    letter-spacing: 0.5px; color: var(--muted); border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 1; }}
  td {{ padding: 11px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  tr:hover td {{ background: var(--surface); }}
  tr.row-fail td {{ background: rgba(248, 113, 113, 0.04); }}

  /* ── Badges ── */
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; letter-spacing: 0.3px; }}
  .sev-critical {{ background: rgba(248,113,113,.15); color: var(--red); }}
  .sev-high     {{ background: rgba(251,146,60,.15);  color: var(--orange); }}
  .sev-medium   {{ background: rgba(251,191,36,.15);  color: var(--yellow); }}
  .sev-low      {{ background: rgba(96,165,250,.15);  color: var(--blue); }}
  .status-pass  {{ background: rgba(74,222,128,.15);  color: var(--green); }}
  .status-fail  {{ background: rgba(248,113,113,.15); color: var(--red); }}
  .status-error {{ background: rgba(251,191,36,.15);  color: var(--yellow); }}
  .status-skip  {{ background: rgba(139,146,176,.15); color: var(--muted); }}

  /* ── Accordion ── */
  .check-id {{ font-family: monospace; font-size: 12px; color: var(--muted); }}
  .expand-btn {{ background: none; border: none; cursor: pointer; color: var(--muted); font-size: 12px; margin-left: 6px; }}
  .remediation-row {{ display: none; }}
  .remediation-row td {{ padding: 8px 12px 14px 32px; color: var(--muted); font-size: 13px; background: var(--surface); }}
  .remediation-row.open {{ display: table-row; }}
  .rem-label {{ font-weight: 600; color: var(--text); margin-bottom: 2px; }}

  /* ── Footer ── */
  footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 48px; border-top: 1px solid var(--border); padding-top: 20px; }}
</style>
</head>
<body>

<header>
  <h1>CIS Benchmark Auditor</h1>
  <div class="meta">
    <div>{system_info['os_version']}</div>
    <div>Hostname: <strong>{system_info['hostname']}</strong> &nbsp;|&nbsp; User: {system_info['user']}</div>
    <div>Scanned: {system_info['scan_time']}</div>
  </div>
</header>

<div class="container">

  <!-- Hero -->
  <div class="hero">
    <div class="score-ring">
      <svg width="140" height="140" viewBox="0 0 120 120">
        <circle class="ring-bg" cx="60" cy="60" r="54"/>
        <circle class="ring-fg" cx="60" cy="60" r="54"
          stroke="{_score_color(score)}"
          stroke-dasharray="{circumference:.1f}"
          stroke-dashoffset="{dash_offset:.1f}"/>
      </svg>
      <div class="ring-text">
        <span class="score-num" style="color:{_score_color(score)}">{score:.0f}</span>
        <span class="score-pct">/ 100</span>
      </div>
    </div>
    <div class="grade-badge {grade_class}">{grade}</div>
    <div class="hero-stats">
      <div class="stat"><div class="val pass-val">{summary['passed']}</div><div class="lbl">Passed</div></div>
      <div class="stat"><div class="val fail-val">{summary['failed']}</div><div class="lbl">Failed</div></div>
      <div class="stat"><div class="val err-val">{summary['errored']}</div><div class="lbl">Errors</div></div>
      <div class="stat"><div class="val">{summary['total']}</div><div class="lbl">Total</div></div>
    </div>
  </div>

  <!-- Severity cards -->
  <div class="sev-grid">
    {sev_cards}
  </div>

  <!-- Check table -->
  <h2>Check Results</h2>
  <div class="filter-bar">
    <button class="filter-btn active" onclick="filterTable('ALL')">All</button>
    <button class="filter-btn" onclick="filterTable('FAIL')" style="color:var(--red)">Failed</button>
    <button class="filter-btn" onclick="filterTable('PASS')" style="color:var(--green)">Passed</button>
    <button class="filter-btn" onclick="filterTable('ERROR')" style="color:var(--yellow)">Errors</button>
    <button class="filter-btn" onclick="filterTable('SKIP')">Skipped</button>
  </div>
  <table id="results-table">
    <thead>
      <tr>
        <th>ID</th>
        <th>Check</th>
        <th>Severity</th>
        <th>Status</th>
        <th>Details</th>
      </tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>

</div>

<footer>
  Generated by <strong>cis-benchmark-auditor</strong> v1.0.0 &nbsp;·&nbsp; {system_info['scan_time']}
</footer>

<script>
function filterTable(status) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
  document.querySelectorAll('tbody tr[data-status]').forEach(row => {{
    const remRow = row.nextElementSibling;
    if (status === 'ALL' || row.dataset.status === status) {{
      row.style.display = '';
    }} else {{
      row.style.display = 'none';
      if (remRow && remRow.classList.contains('remediation-row')) {{
        remRow.classList.remove('open');
      }}
    }}
  }});
}}

function toggleRemediation(id) {{
  const row = document.getElementById('rem-' + id);
  if (row) row.classList.toggle('open');
}}
</script>
</body>
</html>"""


def _score_color(score: float) -> str:
    if score >= 75:
        return "#4ade80"
    if score >= 50:
        return "#fbbf24"
    return "#f87171"


def _row(r: CheckResult) -> str:
    sev_cls, sev_lbl = _SEVERITY_BADGE.get(r.severity, ("", r.severity.value))
    st_cls, st_lbl = _STATUS_BADGE.get(r.status, ("", r.status.value))
    fail_cls = "row-fail" if r.status == Status.FAIL else ""
    row_id = r.check_id.replace("-", "_").lower()

    # Only show expand button for FAIL/ERROR rows
    expand = ""
    rem_row = ""
    if r.status in (Status.FAIL, Status.ERROR):
        expand = f'<button class="expand-btn" onclick="toggleRemediation(\'{row_id}\')" title="Show remediation">▼</button>'
        rem_row = (
            f'<tr id="rem-{row_id}" class="remediation-row">'
            f'<td colspan="5">'
            f'<div class="rem-label">Remediation</div>'
            f'{_escape(r.remediation)}'
            f'</td></tr>'
        )

    return (
        f'<tr class="{fail_cls}" data-status="{r.status.value}">'
        f'<td><span class="check-id">{_escape(r.check_id)}</span></td>'
        f'<td>{_escape(r.title)}{expand}</td>'
        f'<td><span class="badge {sev_cls}">{sev_lbl}</span></td>'
        f'<td><span class="badge {st_cls}">{st_lbl}</span></td>'
        f'<td style="max-width:360px;word-break:break-word;">{_escape(r.details)}</td>'
        f'</tr>'
        f'{rem_row}'
    )


def _severity_cards(summary: dict) -> str:
    cards = []
    order = [
        (Severity.CRITICAL, "sev-critical", "CRITICAL"),
        (Severity.HIGH,     "sev-high",     "HIGH"),
        (Severity.MEDIUM,   "sev-medium",   "MEDIUM"),
        (Severity.LOW,      "sev-low",      "LOW"),
    ]
    for sev, cls, label in order:
        data = summary["by_severity"].get(sev.value, {"pass": 0, "fail": 0})
        cards.append(
            f'<div class="sev-card {cls}">'
            f'<h3>{label}</h3>'
            f'<div class="nums">'
            f'<div class="num pass-val" title="Passed">{data["pass"]}</div>'
            f'<span style="color:var(--muted);align-self:center">/</span>'
            f'<div class="num fail-val" title="Failed">{data["fail"]}</div>'
            f'</div>'
            f'<div style="font-size:11px;color:var(--muted);margin-top:4px">pass / fail</div>'
            f'</div>'
        )
    return "\n    ".join(cards)


def _calc_summary(results: list[CheckResult]) -> dict:
    """Compute pass/fail counts by status and severity."""
    by_sev: dict[str, dict[str, int]] = {s.value: {"pass": 0, "fail": 0} for s in Severity}
    counts: dict[str, int] = {}
    for r in results:
        counts[r.status.value] = counts.get(r.status.value, 0) + 1
        if r.status.value in ("PASS", "FAIL"):
            by_sev[r.severity.value][r.status.value.lower()] += 1
    return {
        "total":       len(results),
        "passed":      counts.get("PASS",  0),
        "failed":      counts.get("FAIL",  0),
        "errored":     counts.get("ERROR", 0),
        "skipped":     counts.get("SKIP",  0),
        "by_severity": by_sev,
    }


def _escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
    )
