"""Optional live progress UI backed by ``rich``, with a plain-text fallback.

If ``rich`` is not installed, ``--no-progress`` is given, or stdout is not a
terminal (piped/redirected), every method degrades to plain ``print`` or a
no-op, so the scan never depends on the UI.
"""
from __future__ import annotations

import logging
import sys

try:  # rich is optional at runtime
    from rich.console import Console
    from rich.progress import (
        BarColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeElapsedColumn,
    )
    from rich.table import Column

    _RICH_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only when rich is absent
    _RICH_AVAILABLE = False

log = logging.getLogger("enumr8.ui")
_MAX_STATUS = 100


def _is_tty(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


class ProgressUI:
    """Thread-safe progress panel (status line + phase-2 progress bar)."""

    def __init__(self, enabled: bool = True, stream=None, console=None) -> None:
        self._stream = stream or sys.stdout
        self._console = console
        self._progress = None
        self._main_task = None
        self._pairs_task = None
        self._active = False
        self._use_rich = bool(
            enabled
            and _RICH_AVAILABLE
            and (console is not None or _is_tty(self._stream))
        )

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> "ProgressUI":
        if self._active:
            return self
        self._active = True
        if not self._use_rich:
            return self
        try:
            if self._console is None:
                self._console = Console(file=self._stream, highlight=False)
            self._progress = Progress(
                SpinnerColumn(style="cyan"),
                TextColumn("[bold]{task.description}",
                           table_column=Column(overflow="ellipsis", no_wrap=True)),
                BarColumn(bar_width=20),
                TimeElapsedColumn(),
                console=self._console,
                transient=False,
                refresh_per_second=8,
            )
            self._progress.start()
            self._main_task = self._progress.add_task("enumr8", total=None)
            self._pairs_task = self._progress.add_task(
                "Phase 2", total=0, visible=False
            )
        except Exception:  # UI must never break a scan
            log.debug("rich progress failed to start; using plain output",
                      exc_info=True)
            self._teardown()
            self._use_rich = False
        return self

    def stop(self) -> None:
        if self._progress is not None:
            try:
                self._progress.stop()
            except Exception:
                pass
        self._teardown()
        self._active = False

    def _teardown(self) -> None:
        self._progress = None
        self._main_task = None
        self._pairs_task = None

    def __enter__(self) -> "ProgressUI":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    # -- output ------------------------------------------------------------

    def log(self, message: str = "") -> None:
        """Print a line above the live panel (or plainly in fallback mode)."""
        if self._progress is not None and self._console is not None:
            try:
                self._console.print(message)
                return
            except Exception:
                pass
        print(message, file=self._stream, flush=True)

    # -- status updates (safe from worker threads) -------------------------

    def set_status(self, text: str) -> None:
        if self._progress is None or self._main_task is None:
            return
        try:
            self._progress.update(
                self._main_task, description=text[:_MAX_STATUS]
            )
        except Exception:
            pass

    def begin_pairs(self, total: int) -> None:
        if self._progress is None or self._pairs_task is None:
            return
        try:
            self._progress.update(
                self._pairs_task,
                total=total,
                completed=0,
                visible=total > 0,
                description=f"Phase 2 module/port ({total})",
            )
        except Exception:
            pass

    def advance(self, step: int = 1) -> None:
        if self._progress is None or self._pairs_task is None:
            return
        try:
            self._progress.advance(self._pairs_task, step)
        except Exception:
            pass

    def finish_pairs(self) -> None:
        if self._progress is None or self._pairs_task is None:
            return
        try:
            self._progress.update(self._pairs_task, visible=False)
        except Exception:
            pass
