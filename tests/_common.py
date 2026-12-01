"""Shared helpers for the sandbox tests: a throwaway app home + index, and test folders on fixed drives.
Import this BEFORE any app module (it sets the environment those modules read at import time)."""
import os
import shutil
import sys
import tempfile
import uuid

import multiprocessing

# Worker processes (the PDF reader pool) re-import the test script on Windows: they inherit the environment and
# must not create a second sandbox.
IN_WORKER = multiprocessing.parent_process() is not None
if IN_WORKER:
    HOME = os.environ.get("SHARXEARCH_FILES_HOME", tempfile.gettempdir())
else:
    HOME = tempfile.mkdtemp(prefix="sharxearch-files-test-")
    os.environ["SHARXEARCH_FILES_HOME"] = HOME
    os.environ["SHARXEARCH_INDEX_DIR"] = os.path.join(HOME, "index")


def _remove_home() -> None:
    """At exit: stop the PDF reader pool, let the index's SQLite connections close, then remove the sandbox home."""
    import gc
    fi = sys.modules.get("file_index")
    if fi is not None and getattr(fi, "_pdf_pool", None) is not None:
        fi._pdf_pool.shutdown(wait=True, cancel_futures=True)
        fi._pdf_pool = None
    gc.collect()
    shutil.rmtree(HOME, ignore_errors=True)


if not IN_WORKER:
    import atexit
    atexit.register(_remove_home)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app"))
TAG = "sharxearch-test-" + uuid.uuid4().hex[:6]
failed: list[str] = []


def check(label: str, cond) -> None:
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        failed.append(label)


def test_roots(max_disks: int = 3) -> list[str]:
    """A writable test folder on up to `max_disks` fixed drives, preferring separate physical disks."""
    import optimizer as so
    roots, disks = [], set()
    for d in sorted(so.drives(), key=lambda d: d["drive"] != os.environ.get("SystemDrive", "C:").upper()):
        if d["disk"] in disks:
            continue
        root = os.path.join(d["drive"] + "\\", TAG)
        try:
            os.makedirs(root)
        except OSError:
            continue
        roots.append(root)
        disks.add(d["disk"])
        if len(roots) >= max_disks:
            break
    if not roots:                                   # no writable drive root: use the temp folder
        root = os.path.join(tempfile.gettempdir(), TAG)
        os.makedirs(root, exist_ok=True)
        roots.append(root)
    return roots


def cleanup(roots, runs=()) -> None:
    import optimizer as so
    for r in roots:
        subprocess_attrib(r)
        shutil.rmtree(r, ignore_errors=True)
        q = os.path.join(r[:3], so.QUARANTINE)
        for run in runs:
            shutil.rmtree(os.path.join(q, run), ignore_errors=True)
        if os.path.isdir(q) and not os.listdir(q):
            os.rmdir(q)
        b = os.path.join(r[:3], so.BROKEN)
        shutil.rmtree(os.path.join(b, r[3:]), ignore_errors=True)
        if os.path.isdir(b) and not os.listdir(b):
            os.rmdir(b)
    shutil.rmtree(HOME, ignore_errors=True)


def subprocess_attrib(path: str) -> None:
    import subprocess
    if os.path.exists(path):
        subprocess.run(["attrib", "-r", "-h", "-s", os.path.join(path, "*"), "/s", "/d"], capture_output=True)


def finish() -> None:
    print("FAILED:", failed or "none")
    sys.exit(1 if failed else 0)
