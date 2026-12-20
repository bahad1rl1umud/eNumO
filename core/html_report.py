"""Generate a self-contained HTML report (inline CSS, no external assets).

All dynamic content (target, banners, notes, tool output, command strings) is
escaped with ``html.escape`` because it may come from untrusted remote services.
"""
from __future__ import annotations

import html
import os
from collections import defaultdict

from core.models import Note, TargetFindings
from core.reporter import SEV_ORDER, _suggested_steps

_SEV_CLASS = {"interesting": "interesting", "notable": "notable"}

_CSS = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0; padding: 24px 16px 48px; font-family: "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif; background: #f5f6f8; color: #1d2129; line-height: 1.45; }
main, header, footer { max-width: 1100px; margin-left: auto; margin-right: auto; }
header { margin-bottom: 20px; }
h1 { margin: 0 0 4px; font-size: 1.6rem; }
h2 { font-size: 1.15rem; margin: 28px 0 10px; padding-bottom: 6px; border-bottom: 1px solid #d9dde3; }
h3 { font-size: .98rem; margin: 16px 0 8px; font-family: Consolas, "SFMono-Regular", Menlo, monospace; }
.target { font-family: Consolas, "SFMono-Regular", Menlo, monospace; font-size: 1.05rem; margin: 0; }
.muted { color: #6b7280; font-size: .88rem; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; margin: 16px 0 4px; }
.card { background: #fff; border: 1px solid #d9dde3; border-radius: 8px; padding: 10px 12px; }
.card .num { font-size: 1.5rem; font-weight: 700; }
.card .lbl { font-size: .78rem; color: #6b7280; text-transform: uppercase; letter-spacing: .04em; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #d9dde3; border-radius: 8px; overflow: hidden; font-size: .92rem; }
th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid #e6e9ee; vertical-align: top; }
th { background: #eef1f5; font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; color: #4b5563; }
tr:last-child td { border-bottom: 0; }
code, pre { font-family: Consolas, "SFMono-Regular", Menlo, monospace; }
code { font-size: .88em; word-break: break-word; }
pre { background: #0f172a; color: #e2e8f0; padding: 10px 12px; border-radius: 6px; overflow: auto; max-height: 420px; white-space: pre-wrap; word-break: break-word; font-size: .84rem; margin: 6px 0 10px; }
.empty { color: #6b7280; font-style: italic; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: .75rem; font-weight: 600; }
.sev-interesting { background: #fde2e1; color: #a61b1b; }
.sev-notable { background: #fef0d5; color: #8a5a00; }
.sev-info { background: #e3ecf9; color: #1e4c8a; }
.exit-ok { color: #166534; }
.exit-fail { color: #a61b1b; font-weight: 600; }
ul.findings { list-style: none; padding: 0; margin: 0; }
ul.findings li { background: #fff; border: 1px solid #d9dde3; border-radius: 8px; padding: 9px 12px; margin-bottom: 8px; }
ul.findings .detail { margin-top: 4px; white-space: pre-wrap; word-break: break-word; }
details { background: #fff; border: 1px solid #d9dde3; border-radius: 8px; padding: 8px 12px; margin-bottom: 8px; }
summary { cursor: pointer; font-weight: 600; }
ul.steps { padding-left: 20px; }
ul.steps li { margin: 4px 0; }
footer { margin-top: 36px; color: #6b7280; font-size: .8rem; }
@media (prefers-color-scheme: dark) {
  body { background: #11151c; color: #e5e7eb; }
  .card, table, ul.findings li, details { background: #1a2029; border-color: #2c3440; }
  th { background: #222a35; color: #c3cad5; }
  th, td { border-color: #2c3440; }
  h2 { border-color: #2c3440; }
  .muted, .empty, .card .lbl, footer { color: #9aa3af; }
  pre { background: #0b0f15; }
  .sev-interesting { background: #4a1d1d; color: #ffb4b4; }
  .sev-notable { background: #453414; color: #ffd58a; }
  .sev-info { background: #1d2f4a; color: #a9c7ff; }
  .exit-ok { color: #6ee7a0; }
  .exit-fail { color: #ff9b9b; }
}
@media print {
  body { background: #fff; color: #000; }
  pre { max-height: none; }
}
"""


def _e(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _badge(severity: str) -> str:
    sev = (severity or "info").lower()
    cls = _SEV_CLASS.get(sev, "info")
    return f'<span class="badge sev-{cls}">{_e(sev)}</span>'


def _stats(findings: TargetFindings) -> str:
    interesting = sum(
        1 for n in findings.notes if n.severity in ("interesting", "notable")
    )
    cards = [
        (len(findings.open_ports), "Open ports"),
        (interesting, "Interesting findings"),
        (len(findings.notes), "Total notes"),
        (len(findings.searchsploit), "Searchsploit matches"),
        (len(findings.commands), "Commands executed"),
    ]
    items = "".join(
        f'<div class="card"><div class="num">{num}</div>'
        f'<div class="lbl">{_e(label)}</div></div>'
        for num, label in cards
    )
    return f'<section class="cards">{items}</section>'


def _ports_section(findings: TargetFindings) -> str:
    parts = ['<section><h2 id="ports">Open ports</h2>']
    if not findings.open_ports:
        parts.append('<p class="empty">No open ports recorded.</p>')
    else:
        rows = []
        for p in sorted(findings.open_ports, key=lambda x: (x.port, x.protocol)):
            rows.append(
                f"<tr><td><code>{_e(p.port)}</code></td><td>{_e(p.protocol)}</td>"
                f"<td>{_e(p.state)}</td><td>{_e(p.service)}</td>"
                f"<td>{_e(p.service_version() or '—')}</td></tr>"
            )
        parts.append(
            '<div class="table-wrap"><table><thead><tr>'
            "<th>Port</th><th>Proto</th><th>State</th><th>Service</th>"
            "<th>Version</th></tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table></div>"
        )
    parts.append("</section>")
    return "\n".join(parts)


def _findings_section(findings: TargetFindings) -> str:
    parts = ['<section><h2 id="findings">Findings by service</h2>']
    if not findings.notes:
        parts.append('<p class="empty">No module produced notes.</p>')
        parts.append("</section>")
        return "\n".join(parts)

    grouped: dict[str, list[Note]] = defaultdict(list)
    for n in findings.notes:
        grouped[n.service or "unknown"].append(n)
    for svc in sorted(grouped):
        notes = sorted(grouped[svc], key=lambda x: SEV_ORDER.get(x.severity, 9))
        parts.append(f"<h3>{_e(svc)}</h3>")
        parts.append('<ul class="findings">')
        for n in notes:
            parts.append(
                f'<li>{_badge(n.severity)} <strong>{_e(n.kind)}</strong> '
                f'<span class="muted">({_e(n.module)})</span>'
                f'<div class="detail">{_e(n.detail)}</div></li>'
            )
        parts.append("</ul>")
    parts.append("</section>")
    return "\n".join(parts)


def _interesting_section(findings: TargetFindings) -> str:
    items = [n for n in findings.notes if n.severity in ("interesting", "notable")]
    parts = ['<section><h2 id="interesting">Interesting items</h2>']
    if not items:
        parts.append('<p class="empty">None detected.</p>')
    else:
        parts.append('<ul class="findings">')
        for n in sorted(items, key=lambda x: SEV_ORDER.get(x.severity, 9)):
            parts.append(
                f"<li>{_badge(n.severity)} <strong>{_e(n.service)}</strong> — "
                f"{_e(n.kind)}: {_e(n.detail)}</li>"
            )
        parts.append("</ul>")
    parts.append("</section>")
    return "\n".join(parts)


def _exploits_section(findings: TargetFindings) -> str:
    parts = ['<section><h2 id="exploits">Searchsploit matches</h2>']
    if not findings.searchsploit:
        parts.append('<p class="empty">No matches recorded.</p>')
    else:
        for sv, matches in findings.searchsploit.items():
            parts.append(
                f"<details open><summary>{_e(sv)}</summary>"
                f"<pre>{_e(matches)}</pre></details>"
            )
    parts.append("</section>")
    return "\n".join(parts)


def _steps_section(findings: TargetFindings) -> str:
    parts = [
        '<section><h2 id="next">Suggested next steps</h2>',
        '<ul class="steps">',
    ]
    for step in _suggested_steps(findings):
        parts.append(f"<li>{_e(step)}</li>")
    parts.append("</ul></section>")
    return "\n".join(parts)


def _commands_section(findings: TargetFindings) -> str:
    parts = ['<section><h2 id="commands">Commands executed</h2>']
    if not findings.commands:
        parts.append('<p class="empty">No commands recorded.</p>')
    else:
        rows = []
        for i, c in enumerate(findings.commands, 1):
            cls = "exit-ok" if c.exit_code == 0 else "exit-fail"
            code = "timeout" if c.exit_code is None else str(c.exit_code)
            rows.append(
                f"<tr><td>{i}</td><td>{_e(c.timestamp)}</td>"
                f"<td>{_e(c.module)}</td>"
                f'<td class="{cls}">{_e(code)}</td>'
                f"<td>{c.duration_s:.2f}s</td>"
                f"<td><code>{_e(c.command)}</code></td></tr>"
            )
        parts.append(
            '<div class="table-wrap"><table><thead><tr>'
            "<th>#</th><th>Time</th><th>Module</th><th>Exit</th>"
            "<th>Duration</th><th>Command</th></tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table></div>"
        )
    parts.append("</section>")
    return "\n".join(parts)


def build_html(findings: TargetFindings) -> str:
    """Build the complete HTML document for one target's findings."""
    body = "\n".join(
        [
            "<header>",
            "<h1>Enumeration report</h1>",
            f'<p class="target">{_e(findings.target)}</p>',
            f'<p class="muted">Scanned: {_e(findings.scanned_at)}</p>',
            "</header>",
            "<main>",
            _stats(findings),
            _ports_section(findings),
            _findings_section(findings),
            _interesting_section(findings),
            _exploits_section(findings),
            _steps_section(findings),
            _commands_section(findings),
            "</main>",
            "<footer>Generated by enumr8 — for authorized testing only.</footer>",
        ]
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="az">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>enumr8 — {_e(findings.target)}</title>\n"
        f"<style>{_CSS}</style>\n"
        "</head>\n<body>\n"
        f"{body}\n"
        "</body>\n</html>\n"
    )


def write_report_html(findings: TargetFindings, out_dir: str) -> str:
    """Write ``report.html`` into ``out_dir`` and return its path."""
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "report.html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(build_html(findings))
    return path
