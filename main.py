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
from core.tools import check_tools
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
        description="Veb/şəbəkə enumerasiya aləti (yalnız enum, exploit yoxdur)"
    )
    ap.add_argument("-t", "--target", help="IP, hostname və ya CIDR")
    ap.add_argument("-f", "--target-file", help="Hədəflər faylı (hər sətirdə bir)")
    ap.add_argument("-o", "--output-dir", default=None,
                    help="Nəticə qovluğu (default: results/<target>)")
    ap.add_argument("--threads", type=int, default=3)
    ap.add_argument("--wordlist", default=None)
    ap.add_argument("--skip", nargs="*", default=[], metavar="MODULE")
    ap.add_argument("--only", nargs="*", default=[], metavar="MODULE")
    ap.add_argument("--min-rate", type=int, default=1000)
    ap.add_argument("--timing", default="T3")
    ap.add_argument("--no-udp", action="store_true", help="UDP top-20 skanını keç")
    ap.add_argument("--no-progress", action="store_true",
                    help="Canlı progress panelini söndür (sadə mətn)")
    ap.add_argument("--yes", action="store_true", help="scope promptunu keç")
    ap.add_argument("-v", "--verbose", action="store_true")
    return ap


def load_targets(args) -> list[str]:
    targets: list[str] = []
    if args.target:
        targets.append(args.target.strip())
    if args.target_file:
        with open(args.target_file, encoding="utf-8") as fh:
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
            log.warning("naməlum modul adı: %s (mövcud: %s)",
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

    targets = load_targets(args)
    if not targets:
        ap.error("bir hədəf verin: -t və ya -f")

    if not args.yes:
        print("[!] Scope təsdiqi: yalnız İCAZƏ VERİLMİŞ hədəfləri test edin.")
        ans = input("I have authorization to test this target? [y/N] ").strip().lower()
        if ans not in ("y", "yes"):
            print("Ləğv edildi.")
            return 0

    missing = [t for t, ok in check_tools().items() if not ok]
    if missing:
        print(f"[!] Tapılmayan tool-lar: {', '.join(missing)} — davam edilir.")

    modules = filter_modules(discover_modules(), args.only, args.skip)
    if not modules:
        print("[!] Heç bir modul seçilmədi — yalnız Phase 1 və 3 işləyəcək.")
    else:
        print(f"[*] Aktiv modullar: {', '.join(m.name for m in modules)}")

    exit_code = 0
    with ProgressUI(enabled=not args.no_progress) as ui:
        try:
            for target in targets:
                exit_code |= _scan_target(target, args, modules, ui)
        except KeyboardInterrupt:
            ui.log("\nCtrl+C — çıxılır (cari hədəfin nəticələri artıq saxlanılıb).")
            exit_code = 1
    return exit_code


def _scan_target(target: str, args, modules, ui: ProgressUI) -> int:
    safe = target.replace("/", "_").replace(":", "_").replace("\\", "_")
    out_dir = args.output_dir or os.path.join("results", safe)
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
        ui.set_status(f"{target} · Phase 1: nmap tam TCP skanı")
        findings.open_ports = run_phase1(
            target, runner, scans_dir, args.min_rate, args.timing,
            args.threads, udp=not args.no_udp,
        )
        ui.log(f"[*] {len(findings.open_ports)} açıq port")

        if findings.open_ports and modules:
            ctx = ModuleContext(
                runner=runner,
                scans_dir=scans_dir,
                wordlist=args.wordlist,
                timing=args.timing,
                hostname=None if _is_ip(target) else target,
                verbose=args.verbose,
            )
            pairs = select_modules(modules, findings.open_ports)
            ui.log(f"[*] Phase 2: {len(pairs)} modul/icra cütü, {args.threads} thread")
            ui.begin_pairs(len(pairs))
            interrupted = _run_phase2(pairs, target, ctx, findings, args.threads, ui)
            ui.finish_pairs()

        if not interrupted:
            ui.log("[*] Phase 3: searchsploit")
            ui.set_status(f"{target} · Phase 3: searchsploit")
            run_phase3(findings, runner, scans_dir)
    except KeyboardInterrupt:
        interrupted = True
        ui.log("\n[!] Ctrl+C — qismən nəticələr saxlanılır...")
    finally:
        ui.set_status(f"{target} · hesabat yazılır")
        summary_path, html_path = _persist(findings, runner, out_dir)
        ui.log(f"[+] Saxlanıldı: {summary_path}")
        ui.log(f"[+] HTML hesabat: {html_path}")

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
        ui.log("\n[!] Phase 2 dayandırıldı, toplanan nəticələr saxlanılır.")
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


if __name__ == "__main__":
    sys.exit(main())
