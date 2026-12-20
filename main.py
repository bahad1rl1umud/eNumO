#!/usr/bin/env python3
"""enumr8 — authorized pentest enumeration automation (enumeration only)."""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import logging
import os
import sys

from core.dispatcher import ModuleContext, discover_modules, select_modules
from core.html_report import write_report_html
from core.models import TargetFindings
from core.nmap import run_phase1
from core.reporter import write_summary_md
from core.runner import CommandRunner
from core.searchsploit import run_phase3
from core.tools import missing_tools
from core.ui import ProgressUI

log = logging.getLogger("enumr8")


def _setup_console() -> None:
    """Force UTF-8 output so non-ASCII text never crashes on Windows (cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Web/network enumeration tool (enumeration only, no exploitation)"
    )
    ap.add_argument("-t", "--target", help="Target IP, hostname or CIDR")
    ap.add_argument("-f", "--target-file", help="File with targets, one per line")
    ap.add_argument("-o", "--output-dir", default=None,
                    help="Output directory (default: results/<target>)")
    ap.add_argument("--threads", type=int, default=3)
    ap.add_argument("--wordlist", default=None)
    ap.add_argument("--skip", nargs="*", default=[], metavar="MODULE")
    ap.add_argument("--only", nargs="*", default=[], metavar="MODULE")
    ap.add_argument("--min-rate", type=int, default=1000)
    ap.add_argument("--timing", default="T3")
    ap.add_argument("--no-udp", action="store_true", help="Skip the UDP top-20 scan")
    ap.add_argument("--no-progress", action="store_true",
                    help="Disable the live progress panel (plain text output)")
    ap.add_argument("--yes", action="store_true", help="Skip the scope confirmation prompt")
    ap.add_argument("-v", "--verbose", action="store_true")
    return ap


def load_targets(args) -> list[str]:
    targets: list[str] = []
    if args.target:
        targets.append(args.target.strip())
    if args.target_file:
        # utf-8-sig: strips the BOM written by Windows PowerShell / Notepad
        with open(args.target_file, encoding="utf-8-sig") as fh:
            targets += [
                line.strip() for line in fh
                if line.strip() and not line.lstrip().startswith("#")
            ]
    seen: set[str] = set()
    unique: list[str] = []
    for t in targets:
        if t and t not in seen:
            seen.add(t)
            unique.append(t)
    return unique


def filter_modules(modules, only: list[str], skip: list[str]):
    known = {m.name for m in modules}
    for name in list(only) + list(skip):
        if name not in known:
            log.warning("unknown module name: %s (available: %s)",
                        name, ", ".join(sorted(known)))
    if only:
        modules = [m for m in modules if m.name in only]
    if skip:
        modules = [m for m in modules if m.name not in skip]
    return modules


def main(argv: list[str] | None = None) -> int:
    _setup_console()
    ap = build_parser()
    args = ap.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    try:
        targets = load_targets(args)
    except OSError as exc:
        ap.error(f"cannot read target file: {exc}")
    if not targets:
        ap.error("provide at least one target: -t or -f")

    if not args.yes:
        print("[!] Scope check: only test targets you are AUTHORIZED to test.")
        ans = input("I have authorization to test this target? [y/N] ").strip().lower()
        if ans not in ("y", "yes"):
            print("Aborted.")
            return 0

    missing = missing_tools()
    if missing:
        print(f"[!] Missing tools: {', '.join(missing)} — continuing anyway.")

    modules = filter_modules(discover_modules(), args.only, args.skip)
    if not modules:
        print("[!] No modules selected — only Phase 1 and Phase 3 will run.")
    else:
        print(f"[*] Active modules: {', '.join(m.name for m in modules)}")

    exit_code = 0
    multi = len(targets) > 1
    with ProgressUI(enabled=not args.no_progress) as ui:
        try:
            for target in targets:
                exit_code |= _scan_target(target, args, modules, ui, multi=multi)
        except KeyboardInterrupt:
            ui.log("\nCtrl+C — exiting (current target's results are already saved).")
            exit_code = 1
    return exit_code


def _scan_target(
    target: str, args, modules, ui: ProgressUI, multi: bool = False
) -> int:
    out_dir = _output_dir_for(target, args.output_dir, multi)
    scans_dir = os.path.join(out_dir, "scans")
    os.makedirs(scans_dir, exist_ok=True)

    runner = CommandRunner(
        os.path.join(out_dir, "commands.log"),
        on_start=lambda mod, cmd: ui.set_status(f"{target} · {mod}: {cmd}"),
    )
    findings = TargetFindings(
        target=target,
        scanned_at=datetime.datetime.now(datetime.timezone.utc).isoformat(
            timespec="seconds"
        ),
    )

    interrupted = False
    try:
        ui.log(f"[*] Phase 1: {target}")
        ui.set_status(f"{target} · Phase 1: nmap full TCP scan")
        findings.open_ports = run_phase1(
            target, runner, scans_dir, args.min_rate, args.timing,
            args.threads, udp=not args.no_udp,
        )
        ui.log(f"[*] {len(findings.open_ports)} open ports")

        if findings.open_ports and modules:
            ctx = ModuleContext(
                runner=runner,
                scans_dir=scans_dir,
                wordlist=args.wordlist,
                timing=args.timing,
                hostname=target if _is_hostname(target) else None,
                verbose=args.verbose,
            )
            pairs = select_modules(modules, findings.open_ports)
            ui.log(f"[*] Phase 2: {len(pairs)} module/run pairs, {args.threads} threads")
            ui.begin_pairs(len(pairs))
            interrupted = _run_phase2(pairs, target, ctx, findings, args.threads, ui)
            ui.finish_pairs()

        if not interrupted:
            ui.log("[*] Phase 3: searchsploit")
            ui.set_status(f"{target} · Phase 3: searchsploit")
            run_phase3(findings, runner, scans_dir)
    except KeyboardInterrupt:
        interrupted = True
        ui.log("\n[!] Ctrl+C — saving partial results...")
    finally:
        ui.set_status(f"{target} · writing reports")
        summary_path, html_path = _persist(findings, runner, out_dir)
        ui.log(f"[+] Saved: {summary_path}")
        ui.log(f"[+] HTML report: {html_path}")

    return 1 if interrupted else 0


def _run_phase2(pairs, target: str, ctx, findings: TargetFindings,
                threads: int, ui: ProgressUI) -> bool:
    """Run module/port pairs concurrently. Returns True if interrupted."""
    interrupted = False
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, threads))
    futures = {pool.submit(_safe_run, m, target, p, ctx): (m, p) for m, p in pairs}
    try:
        for fut in concurrent.futures.as_completed(futures):
            module, port = futures[fut]
            try:
                notes = fut.result()
            except Exception as exc:  # one failing module must not stop the rest
                ui.advance()
                ui.log(f"  [x] {module.name} @ {port.endpoint()}: {exc}")
                continue
            findings.notes.extend(notes)
            ui.advance()
            ui.log(f"  [ok] {module.name} @ {port.endpoint()}: {len(notes)} note")
    except KeyboardInterrupt:
        interrupted = True
        ui.log("\n[!] Phase 2 interrupted, saving collected results.")
    finally:
        pool.shutdown(wait=not interrupted, cancel_futures=interrupted)
    return interrupted


def _persist(
    findings: TargetFindings, runner: CommandRunner, out_dir: str
) -> tuple[str, str]:
    """Write findings.json, summary.md and report.html. Returns both report paths."""
    findings.commands = runner.records
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "findings.json"), "w", encoding="utf-8") as fh:
        fh.write(findings.to_json())
    summary_path = write_summary_md(findings, out_dir)
    html_path = write_report_html(findings, out_dir)
    return summary_path, html_path


def _safe_run(module, target: str, port, ctx):
    try:
        return module.run(target, port, ctx)
    except Exception:
        log.exception("module %s failed on %s", getattr(module, "name", module), target)
        return []


def _is_ip(t: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(t)
        return True
    except ValueError:
        return False


def _is_hostname(t: str) -> bool:
    """True for a single hostname (not an IP address or a CIDR range)."""
    return not _is_ip(t) and "/" not in t


_RESERVED_WIN_NAMES = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}


def _target_slug(target: str) -> str:
    """Filesystem-safe per-target folder name (works on Windows and POSIX)."""
    safe = "".join(
        ch if (ch.isascii() and ch.isalnum()) or ch in "._-" else "_"
        for ch in target
    ).strip(".")
    if not safe:
        return "target"
    if safe.split(".")[0].lower() in _RESERVED_WIN_NAMES:
        safe = "_" + safe
    return safe


def _output_dir_for(target: str, output_dir: str | None, multi: bool) -> str:
    """Per-target output folder: results/<target> or <output_dir>[/<target>]."""
    if output_dir:
        return os.path.join(output_dir, _target_slug(target)) if multi else output_dir
    return os.path.join("results", _target_slug(target))


if __name__ == "__main__":
    sys.exit(main())
