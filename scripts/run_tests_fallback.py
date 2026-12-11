"""Minimal fallback test runner used ONLY when pytest is not installed.

It imports tests/test_*.py, runs every function named test_*, and reports pass/fail. It is NOT pytest: no
fixtures, no parametrisation, no assertion rewriting. Real runs should use `pytest -q`.
"""
import importlib
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
passed = failed = 0
for f in sorted((ROOT / "tests").glob("test_*.py")):
    mod = importlib.import_module(f"tests.{f.stem}")
    for name in sorted(n for n in dir(mod) if n.startswith("test_") and callable(getattr(mod, n))):
        try:
            getattr(mod, name)()
            passed += 1
            print(f"PASS {f.stem}::{name}")
        except Exception:
            failed += 1
            print(f"FAIL {f.stem}::{name}")
            traceback.print_exc(limit=4)
print(f"\n{passed} passed, {failed} failed (fallback runner, not pytest)")
sys.exit(1 if failed else 0)
