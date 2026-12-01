"""Run every sandbox test. Each one makes its own throwaway index and test folders and removes them afterwards.

    python tests\\run_tests.py            (the UI test also needs: pip install playwright, and Edge or Chrome)
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = ["test_integrity.py", "test_optimizer.py", "test_dependencies.py", "test_cleanup.py", "test_ui.py"]
results = []
for t in TESTS:
    t0 = time.time()
    r = subprocess.run([sys.executable, os.path.join(HERE, t)], cwd=HERE, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    ok = r.returncode == 0
    skipped = "SKIP" in r.stdout and "PASS" not in r.stdout
    results.append((t, ok, skipped, time.time() - t0))
    print(f"{'SKIP' if skipped else 'ok  ' if ok else 'FAIL'} {t} ({time.time() - t0:.0f}s)")
    if not ok:
        print(r.stdout[-3000:], r.stderr[-3000:])
sys.exit(0 if all(ok for _, ok, _, _ in results) else 1)
