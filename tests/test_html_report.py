"""Tests for the self-contained HTML report (core.html_report)."""
from __future__ import annotations

import os
import tempfile

import main as enumr8_main
from core.html_report import build_html, write_report_html
from core.models import CommandRecord, Note, PortInfo, TargetFindings


def _sample() -> TargetFindings:
    return TargetFindings(
        target="10.10.10.1",
        scanned_at="2026-12-20T00:00:00+00:00",
        open_ports=[
            PortInfo(80, "tcp", "open", "http", "nginx", "1.18.0"),
            PortInfo(445, "tcp", "open", "microsoft-ds"),
        ],
        notes=[
            Note("ftp", "21/tcp", "anonymous-ftp", "anon ok", "interesting"),
            Note("http", "80/tcp", "headers", "nginx/1.18.0", "info"),
        ],
        searchsploit={"nginx 1.18.0": "Exploit Title | Path\nnginx 1.18.0 | x"},
        commands=[
            CommandRecord("nmap -p- 10.10.10.1", "phase1-tcp-full",
                          "2026-12-20T00:00:01+00:00", 0, 12.5),
            CommandRecord("ffuf -u http://10.10.10.1/FUZZ", "http-ffuf",
                          "2026-12-20T00:00:20+00:00", None, 60.0),
        ],
    )


def test_html_contains_sections_and_data():
    html = build_html(_sample())
    assert html.startswith("<!DOCTYPE html>")
    assert "<title>enumr8 — 10.10.10.1</title>" in html
    assert "<td><code>80</code></td><td>tcp</td>" in html
    assert "nginx 1.18.0" in html
    assert "<code>445</code>" in html
    assert "anonymous-ftp" in html
    assert "nginx 1.18.0 | x" in html
    assert "timeout" in html          # exit_code None
    assert 'class="exit-ok"' in html  # exit_code 0
    assert "Manually verify all detected service versions" in html
    assert "Review files exposed via anonymous FTP." in html


def test_html_escapes_untrusted_content():
    f = TargetFindings(
        target="<script>alert(1)</script>",
        scanned_at="2026-12-20T00:00:00+00:00",
        open_ports=[PortInfo(80, "tcp", "open", "<b>http</b>")],
        notes=[Note("x", "80/tcp", "banner", '<img src=x onerror="alert(1)">', "notable")],
        searchsploit={"<svg/onload=1>": "</pre><script>x</script>"},
        commands=[CommandRecord("cmd '<&>'", "m", "t", 0, 1.0)],
    )
    html = build_html(f)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<b>http</b>" not in html
    assert "<img src=x" not in html
    assert "&lt;img src=x onerror=" in html
    assert "<svg/onload=1>" not in html
    assert "</pre><script>x</script>" not in html
    assert "cmd &#x27;&lt;&amp;&gt;&#x27;" in html


def test_html_tags_are_balanced():
    from html.parser import HTMLParser

    class Balance(HTMLParser):
        VOID = {"meta", "br", "img", "input", "hr", "link"}

        def __init__(self):
            super().__init__()
            self.stack = []
            self.errors = []

        def handle_starttag(self, tag, attrs):
            if tag not in self.VOID:
                self.stack.append(tag)

        def handle_endtag(self, tag):
            if tag in self.VOID:
                return
            if self.stack and self.stack[-1] == tag:
                self.stack.pop()
            else:
                self.errors.append(tag)

    for findings in (_sample(), TargetFindings("10.0.0.1", "t")):
        p = Balance()
        p.feed(build_html(findings))
        p.close()
        assert p.errors == [] and p.stack == []


def test_html_handles_empty_findings():
    f = TargetFindings(target="10.0.0.1", scanned_at="2026-12-20T00:00:00+00:00")
    html = build_html(f)
    assert "No open ports recorded." in html
    assert "No module produced notes." in html
    assert "No matches recorded." in html
    assert "No commands recorded." in html
    assert "None detected." in html
    assert "<style>" in html
    assert "http://" not in html and "https://" not in html  # fully self-contained


def test_write_report_html_creates_file():
    with tempfile.TemporaryDirectory() as d:
        path = write_report_html(_sample(), d)
        assert path == os.path.join(d, "report.html")
        with open(path, encoding="utf-8") as fh:
            content = fh.read()
    assert "Enumeration report" in content


def test_persist_writes_all_artifacts():
    class FakeRunner:
        records = [
            CommandRecord("nmap -p- 10.0.0.1", "phase1-tcp-full", "t", 0, 1.0)
        ]

    with tempfile.TemporaryDirectory() as d:
        summary, html_path = enumr8_main._persist(_sample(), FakeRunner(), d)
        names = sorted(os.listdir(d))
        assert names == ["findings.json", "report.html", "summary.md"]
        assert summary == os.path.join(d, "summary.md")
        assert html_path == os.path.join(d, "report.html")
        with open(html_path, encoding="utf-8") as fh:
            html = fh.read()
        with open(summary, encoding="utf-8") as fh:
            md = fh.read()
    assert "report.html" in md
    assert "nmap -p- 10.0.0.1" in html
