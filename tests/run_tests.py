"""Minimal test runner for environments without pytest.

Usage:  python tests/run_tests.py
Discovers test_*.py in this directory, runs every test_* function and reports.
"""
from __future__ import annotations

import importlib.util
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)


def _load(path: str):
    name = "t_" + os.path.splitext(os.path.basename(path))[0]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    files = sorted(
        f for f in os.listdir(HERE) if f.startswith("test_") and f.endswith(".py")
    )
    passed = failed = 0
    for fname in files:
        module = _load(os.path.join(HERE, fname))
        for attr in sorted(dir(module)):
            if not attr.startswith("test_"):
                continue
            fn = getattr(module, attr)
            if not callable(fn):
                continue
            try:
                fn()
            except Exception:
                failed += 1
                print(f"FAIL {fname}::{attr}")
                traceback.print_exc()
            else:
                passed += 1
                print(f"ok   {fname}::{attr}")
    print(f"\n{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
