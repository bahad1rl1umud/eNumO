import tempfile

from core.models import Note, PortInfo, TargetFindings
from core.reporter import write_summary_md


def _findings():
    return TargetFindings(
        target="10.10.10.1",
        scanned_at="2024-01-01T00:00:00+00:00",
        open_ports=[PortInfo(80, "tcp", "open", "http", "nginx", "1.18.0")],
        notes=[Note("ftp", "21/tcp", "anonymous-ftp", "anon ok", "interesting")],
    )


def test_summary_contains_ports_and_steps():
    with tempfile.TemporaryDirectory() as d:
        path = write_summary_md(_findings(), d)
        with open(path, encoding="utf-8") as fh:
            content = fh.read()
    assert "| 80 |" in content
    assert "nginx 1.18.0" in content
    assert "anonymous-ftp" in content
    assert "- [ ]" in content


def test_summary_handles_no_findings():
    empty = TargetFindings(target="10.0.0.1", scanned_at="2024-01-01T00:00:00+00:00")
    with tempfile.TemporaryDirectory() as d:
        path = write_summary_md(empty, d)
        with open(path, encoding="utf-8") as fh:
            content = fh.read()
    assert "None detected." in content
    assert "No matches recorded." in content
