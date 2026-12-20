"""Safe subprocess execution of external enumeration tools.

All commands use argument lists (no shell=True) so target strings, banner text
and file names cannot inject shell metacharacters. Every execution is logged
verbatim for reproducible reports.
"""
from __future__ import annotations

import datetime
import logging
import os
import shlex
import subprocess
import threading
import time
from dataclasses import dataclass

from core.models import CommandRecord

log = logging.getLogger("enumr8.runner")


@dataclass
class RunResult:
    command: list[str]
    exit_code: int | None
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out

    @property
    def output(self) -> str:
        """stdout plus stderr, for saving raw tool output."""
        if not self.stderr:
            return self.stdout
        return f"{self.stdout}\n--- stderr ---\n{self.stderr}"


class CommandRunner:
    """Runs external tools, enforces timeouts, keeps an auditable log."""

    def __init__(
        self,
        log_path: str,
        default_timeout: int = 900,
        on_start=None,
        on_finish=None,
    ) -> None:
        self._lock = threading.Lock()
        self._records: list[CommandRecord] = []
        self._log_path = log_path
        self._default_timeout = default_timeout
        # Optional UI hooks: on_start(module, cmd_str), on_finish(module, cmd_str, result)
        self._on_start = on_start
        self._on_finish = on_finish
        parent = os.path.dirname(os.path.abspath(log_path))
        os.makedirs(parent, exist_ok=True)

    def _hook(self, fn, *args) -> None:
        if fn is None:
            return
        try:
            fn(*args)
        except Exception:  # a broken UI must never abort a scan
            log.debug("runner hook failed", exc_info=True)

    @property
    def records(self) -> list[CommandRecord]:
        with self._lock:
            return list(self._records)

    def run(
        self,
        module: str,
        args: list[str],
        timeout: int | None = None,
        stdin_data: str | None = None,
    ) -> RunResult:
        """Execute ``args`` (list form). Never raises on failure or timeout."""
        if not args:
            raise ValueError("command args must not be empty")
        cmd_str = shlex.join(args)
        self._hook(self._on_start, module, cmd_str)
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout or self._default_timeout,
                input=stdin_data,
                errors="replace",
                stdin=None if stdin_data is not None else subprocess.DEVNULL,
            )
            exit_code: int | None = proc.returncode
            timed_out = False
            stdout, stderr = proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            exit_code, timed_out = None, True
            stdout = exc.stdout if isinstance(exc.stdout, str) else ""
            stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        except FileNotFoundError:
            exit_code, timed_out = 127, False
            stdout, stderr = "", f"tool not found: {args[0]}"
        except OSError as exc:
            exit_code, timed_out = 126, False
            stdout, stderr = "", f"could not execute {args[0]}: {exc}"

        result = RunResult(
            command=args,
            exit_code=exit_code,
            stdout=stdout or "",
            stderr=stderr or "",
            duration_s=round(time.monotonic() - t0, 2),
            timed_out=timed_out,
        )
        self._record(module, cmd_str, result)
        self._hook(self._on_finish, module, cmd_str, result)
        log.debug("%s -> exit=%s in %.2fs", cmd_str, exit_code, result.duration_s)
        return result

    def _record(self, module: str, cmd_str: str, result: RunResult) -> None:
        rec = CommandRecord(
            command=cmd_str,
            module=module,
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(
                timespec="seconds"
            ),
            exit_code=result.exit_code,
            duration_s=result.duration_s,
        )
        with self._lock:
            self._records.append(rec)
            with open(self._log_path, "a", encoding="utf-8") as fh:
                fh.write(
                    f"[{rec.timestamp}] (module={module}) (exit={rec.exit_code}) "
                    f"({rec.duration_s}s) {cmd_str}\n"
                )
