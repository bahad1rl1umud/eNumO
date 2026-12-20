"""Phase 3: searchsploit lookup for detected service+version strings."""
from __future__ import annotations

import re

from core.models import TargetFindings
from core.output import save_output
from core.runner import CommandRunner

_NO_RESULTS = re.compile(r"No Results", re.IGNORECASE)


def run_phase3(findings: TargetFindings, runner: CommandRunner, scans_dir: str) -> None:
    """For every unique service+version string, list matching exploits."""
    seen: set[str] = set()
    for p in findings.open_ports:
        sv = p.service_version().strip()
        key = sv.lower()
        if not sv or key in seen:
            continue
        seen.add(key)

        terms = [t for t in re.split(r"[\s/]+", sv) if t][:4]
        if not terms:
            continue
        r = runner.run("searchsploit", ["searchsploit"] + terms)
        name = "searchsploit_" + "_".join(terms[:3]) + ".txt"
        save_output(scans_dir, name, r.stdout + r.stderr)

        out = r.stdout.strip()
        if r.exit_code == 0 and out and not _NO_RESULTS.search(out):
            findings.searchsploit[sv] = out
