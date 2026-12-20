"""Tests for core.ui.ProgressUI and the runner UI hooks."""
from __future__ import annotations

import concurrent.futures
import io
import tempfile

from core.runner import CommandRunner
from core.ui import ProgressUI, _RICH_AVAILABLE


def test_plain_mode_logs_and_noops():
    buf = io.StringIO()
    ui = ProgressUI(enabled=False, stream=buf)
    with ui:
        ui.set_status("status")
        ui.begin_pairs(3)
        ui.advance()
        ui.finish_pairs()
        ui.log("hello")
    assert "hello" in buf.getvalue()


def test_rich_mode_renders_status_and_progress():
    if not _RICH_AVAILABLE:
        return  # rich optional: skip
    from rich.console import Console

    buf = io.StringIO()
    # force_terminal makes rich's Live actually emit the panel to the buffer
    console = Console(file=buf, force_terminal=True, color_system=None,
                      width=120, highlight=False)
    ui = ProgressUI(enabled=True, console=console)
    with ui:
        ui.set_status("Phase 1: nmap")
        ui.log("[*] Phase 2: 2 modules")
        ui.begin_pairs(2)
        ui.advance()
        ui.advance()
        ui.finish_pairs()
        ui.set_status("done")
    text = buf.getvalue()
    # log lines are printed by console.print
    assert "[*] Phase 2: 2 modules" in text
    # the final live panel frame (rendered on stop) shows the last status
    assert "done" in text


def test_rich_mode_thread_safe_updates():
    if not _RICH_AVAILABLE:
        return
    from rich.console import Console

    console = Console(file=io.StringIO(), force_terminal=False, width=100)
    ui = ProgressUI(enabled=True, console=console)
    with ui:
        ui.begin_pairs(100)

        def worker(i: int) -> None:
            ui.set_status(f"worker {i}")
            ui.advance()

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(worker, range(100)))
        ui.finish_pairs()


def test_runner_hooks_fire_on_missing_tool():
    events: list[tuple] = []
    with tempfile.TemporaryDirectory() as d:
        runner = CommandRunner(
            d + "/commands.log",
            on_start=lambda mod, cmd: events.append(("start", mod, cmd)),
            on_finish=lambda mod, cmd, res: events.append(("finish", mod, res.exit_code)),
        )
        res = runner.run("test-mod", ["definitely-not-a-real-tool-enumr8", "x"])
        assert res.exit_code == 127
        assert events[0][0] == "start" and events[0][1] == "test-mod"
        assert events[1][0] == "finish" and events[1][1] == "test-mod"
        assert "definitely-not-a-real-tool-enumr8" in events[0][2]


def test_runner_hook_exception_does_not_break_run():
    def boom(*a):
        raise RuntimeError("ui broke")

    with tempfile.TemporaryDirectory() as d:
        runner = CommandRunner(d + "/commands.log", on_start=boom, on_finish=boom)
        res = runner.run("m", ["definitely-not-a-real-tool-enumr8"])
        assert res.exit_code == 127


def test_ui_with_fake_runner_ok():
    """Smoke: progress updates via a real CommandRunner hook while scanning."""
    buf = io.StringIO()
    ui = ProgressUI(enabled=False, stream=buf)
    with ui, tempfile.TemporaryDirectory() as d:
        runner = CommandRunner(
            d + "/commands.log",
            on_start=lambda mod, cmd: ui.set_status(f"{mod}: {cmd}"),
        )
        ui.begin_pairs(1)
        runner.run("x", ["definitely-not-a-real-tool-enumr8"])
        ui.advance()
        ui.finish_pairs()
