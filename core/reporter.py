"""Generate summary.md from a TargetFindings object."""
from __future__ import annotations

import os

from core.models import TargetFindings

SEV_ORDER = {"interesting": 0, "notable": 1, "info": 2}


def write_summary_md(findings: TargetFindings, out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "summary.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"# Enumeration report — {findings.target}\n\n")
        fh.write(f"Scanned: {findings.scanned_at}\n\n## Open ports\n\n")
        fh.write("| Port | Proto | State | Service | Version |\n")
        fh.write("|---|---|---|---|---|\n")
        for p in sorted(findings.open_ports, key=lambda x: (x.port, x.protocol)):
            fh.write(
                f"| {p.port} | {p.protocol} | {p.state} | "
                f"{p.service} | {p.service_version() or '—'} |\n"
            )

        fh.write("\n## Per-service findings\n")
        by_port: dict[str, list] = {}
        for n in findings.notes:
            by_port.setdefault(n.service, []).append(n)
        if by_port:
            for svc, notes in sorted(by_port.items()):
                fh.write(f"\n### {svc}\n")
                for n in sorted(notes, key=lambda x: SEV_ORDER.get(x.severity, 9)):
                    fh.write(
                        f"- **[{n.severity}] {n.kind}** ({n.module}): {n.detail}\n"
                    )
        else:
            fh.write("\n- No module produced notes for this target.\n")

        fh.write("\n## Interesting items\n")
        interesting = [
            n for n in findings.notes if n.severity in ("interesting", "notable")
        ]
        if interesting:
            for n in interesting:
                fh.write(f"- {n.service} — {n.kind}: {n.detail}\n")
        else:
            fh.write("- None detected.\n")

        fh.write("\n## Searchsploit matches\n")
        if findings.searchsploit:
            for sv, matches in findings.searchsploit.items():
                fh.write(f"\n**{sv}**\n```\n{matches}\n```\n")
        else:
            fh.write("- No matches recorded.\n")

        fh.write("\n## Suggested next manual steps\n")
        for step in _suggested_steps(findings):
            fh.write(f"- [ ] {step}\n")

        fh.write(
            "\n## All commands executed\n"
            "See `commands.log` for the verbatim, paste-ready list.\n"
        )
        fh.write("\nOpen `report.html` for the visual version of this report.\n")
    return path


def _suggested_steps(findings: TargetFindings) -> list[str]:
    steps = [
        "Manually verify all detected service versions against advisories.",
        "Enumerate users/shares where SMB/SMTP enumeration succeeded.",
    ]
    if any(n.kind == "anonymous-ftp" for n in findings.notes):
        steps.append("Review files exposed via anonymous FTP.")
    if any(n.kind == "null-smb-session" for n in findings.notes):
        steps.append("Enumerate SMB shares accessible with a null session.")
    if any(n.kind == "found-dir" for n in findings.notes):
        steps.append("Review discovered web directories/endpoints for access control issues.")
    if any(n.kind == "zone-transfer" for n in findings.notes):
        steps.append("Export and review the transferred DNS zone.")
    if any(n.kind in ("redis-no-auth", "ldap-anonymous-bind") for n in findings.notes):
        steps.append("Verify unauthenticated access findings manually and scope impact.")
    return steps
