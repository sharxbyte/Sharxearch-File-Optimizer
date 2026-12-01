"""Sharxearch file optimizer: duplicates, large/cold files, tidy moves, and labelled backup archives,
built on the file index (file_index.py). Served on 127.0.0.1 only by server.py (/opt/*).

Safety model
  * Nothing is ever deleted directly. "Remove" = move into <drive>:\\Sharxearch-Quarantine\\<run>\\...
    (same volume, instant). Emptying the quarantine (to the Recycle Bin) is a separate explicit step.
  * Every change is journalled (SQLite + a JSONL copy) and each run can be undone in reverse order.
  * Moves across drives are copy -> verify (BLAKE2b) -> delete source.
  * A source is only touched if it is still exactly what was analysed (size + mtime).
  * Destinations must be on a fixed drive and outside system / program folders.
  * Redundancy: copies on the same physical disk protect nothing, so extras there may go; across
    physical disks we keep `redundancy` copies (default 2: a working copy + a backup). Folders labelled
    backup are only trimmed when more than that many copies exist on different disks.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
import uuid
from collections import Counter, defaultdict
from pathlib import Path

import move_dependencies as deps
import integrity_checks as integ
import file_index as ix
from system_cleanup import CleanupMixin, in_onedrive, is_cloud_dir

log = logging.getLogger("sharxearch-files")
CREATE_NO_WINDOW = 0x08000000
OPT_DIR = ix.INDEX_DIR / "optimizer"
DB_PATH = OPT_DIR / "optimizer.sqlite3"
QUARANTINE = "Sharxearch-Quarantine"
BROKEN = "Sharxearch-Broken"             # corrupt files moved aside (undoable), with repair notes beside them
SEVEN_ZIP = next((p for p in (r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe")
                  if os.path.exists(p)), None)

GROUPS = {
    "images": ["jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic", "heif", "raw", "cr2", "cr3", "nef",
               "arw", "dng", "psd", "svg", "ico"],
    "videos": ["mp4", "mkv", "mov", "avi", "wmv", "m4v", "webm", "mpg", "mpeg", "ts", "m2ts", "flv", "3gp"],
    "audio": ["mp3", "flac", "wav", "m4a", "aac", "ogg", "opus", "wma", "aiff", "alac"],
    "documents": ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "txt", "md", "epub",
                  "mobi", "csv"],
    "archives": ["zip", "7z", "rar", "tar", "gz", "bz2", "xz", "zst", "tgz"],
    "disk images": ["iso", "img", "vhd", "vhdx", "vmdk", "qcow2", "dmg", "wim", "esd"],
    "installers": ["exe", "msi", "msix", "appx", "apk", "deb", "rpm", "pkg"],
    "3d / cad": ["stl", "3mf", "obj", "step", "stp", "fbx", "blend", "dwg", "dxf", "gcode"],
    "code / data": ["py", "js", "ts", "json", "sql", "db", "sqlite", "sqlite3", "parquet", "h5", "npz", "pt", "ckpt",
                    "safetensors", "gguf", "bin"],
}
BACKUP_RE = re.compile(r"(^|[\\/ _.\-])(backups?|bak|bkp|archived?|time ?machine|file ?history|snapshots?|"
                       r"mirror|old[ _\-]?(pc|computer|laptop|drive|phone)|redundan\w*|copy of [a-z]:)($|[\\/ _.\-\d])", re.I)
MESSY_RE = re.compile(r"\\(downloads|temp|tmp|desktop|new folder( \(\d+\))?|unsorted|misc)\\", re.I)


# Never grouped as duplicates, never suggested for moves, never touched. Add your own in optimizer.json
# ("protect": ["\\my game install", ...]), e.g. for games kept installed in several copies on purpose.
DEFAULT_PROTECT: list[str] = []


DEFAULT_SETTINGS = {
    "protect": [], "redundancy": 2, "keep_local": True, "exclude": {},
    # app settings (Settings tab). Everything that runs on its own is off by default except the index refresh.
    "index_hours": 6,                  # rescan the index every N hours (0 = only when you press Rescan)
    "ai_enabled": True,                # use a local OpenAI-compatible model (LM Studio) if one is running
    "ai_url": "http://127.0.0.1:1234",
    "ai_model": "",                    # empty: use the model the server has loaded
    "weekly_summary": False,           # weekly read-only check: duplicates, broken files, installers, quarantine
    "quarantine_expiry_days": 0,       # >0: quarantined runs older than this go to the Recycle Bin automatically
    "downloads_watch": False,          # suggest removing older installers when a newer one lands in Downloads
}
CATEGORIES = {"dupes", "large", "backups", "broken", "installers", "programs", "oldos"}


def settings() -> dict:
    """optimizer.json: protect patterns, redundancy, keep_local (no OneDrive destinations; move folders out)."""
    try:
        conf = json.loads((OPT_DIR / "optimizer.json").read_text(encoding="utf-8-sig"))
    except Exception:
        conf = {}
    return DEFAULT_SETTINGS | conf


def excluded(category: str, path: str, conf: dict | None = None) -> bool:
    """Marked by the user as not belonging in this list: an exact path, or anything under a folder entry
    (stored with a trailing backslash). Programs use their winget id / name."""
    low = path.lower()
    for e in (conf or settings()).get("exclude", {}).get(category, []):
        e = e.lower()
        if low == e.rstrip("\\") or (e.endswith("\\") and low.startswith(e)):
            return True
    return False


def set_excluded(category: str, path: str, on: bool = True) -> list:
    if category not in CATEGORIES or not path:
        raise ValueError("bad category")
    conf = settings()
    ex = dict(conf.get("exclude", {}))
    items = [x for x in ex.get(category, []) if x.lower() != path.lower()]
    if on:
        items.append(path)
    ex[category] = items
    save_settings(exclude=ex)
    return items


def save_settings(**kw) -> dict:
    conf = settings() | {k: v for k, v in kw.items() if k in DEFAULT_SETTINGS}
    OPT_DIR.mkdir(parents=True, exist_ok=True)
    (OPT_DIR / "optimizer.json").write_text(json.dumps(conf, indent=2), encoding="utf-8")
    return conf


def protected_patterns() -> list[str]:
    extra = []
    conf = OPT_DIR / "optimizer.json"
    try:
        extra = json.loads(conf.read_text(encoding="utf-8-sig")).get("protect", [])
    except FileNotFoundError:
        OPT_DIR.mkdir(parents=True, exist_ok=True)
        conf.write_text(json.dumps({"protect": [], "redundancy": 2}, indent=2), encoding="utf-8")
    except Exception:
        pass
    return DEFAULT_PROTECT + [p.lower() for p in extra]


def is_protected(path: str, pats: list[str] | None = None) -> bool:
    p = path.lower()
    return any(s in p for s in (pats or protected_patterns()))


def is_backup(path: str) -> bool:
    return bool(BACKUP_RE.search(os.path.dirname(path)))


def group_of(ext: str) -> str:
    return next((g for g, exts in GROUPS.items() if ext in exts), "other")


def drive_of(path: str) -> str:
    return path[:2].upper()


def in_special(path: str) -> bool:
    """Inside an optimizer-managed folder (quarantine or Broken)."""
    low = path.lower()
    return f"\\{QUARANTINE.lower()}\\" in low or f"\\{BROKEN.lower()}\\" in low


# ------------------------------------------------------------------ storage

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS hashes (path TEXT PRIMARY KEY, size INTEGER, mtime REAL, partial TEXT, full TEXT);
CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, label TEXT, kind TEXT, created REAL, ops INTEGER,
                                 bytes INTEGER, undone REAL);
CREATE TABLE IF NOT EXISTS journal (run TEXT, seq INTEGER, op TEXT, src TEXT, dst TEXT, size INTEGER, mtime REAL,
                                    hash TEXT, status TEXT, ts REAL, note TEXT, PRIMARY KEY (run, seq));
"""
_db_lock = threading.Lock()


def odb() -> sqlite3.Connection:
    ix.ensure_dir()
    OPT_DIR.mkdir(exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


# ------------------------------------------------------------------ drives

_drive_cache: tuple[float, list] | None = None


def drives() -> list[dict]:
    """Fixed drives with free space, model, physical disk number and SSD/HDD."""
    global _drive_cache
    if _drive_cache and time.time() - _drive_cache[0] < 300:
        return _drive_cache[1]
    ps = r"""
$media = @{}; Get-CimInstance -Namespace root/Microsoft/Windows/Storage MSFT_PhysicalDisk | % { $media[[string]$_.DeviceId] = $_.MediaType }
Get-CimInstance Win32_DiskDrive | % { $d = $_; Get-CimAssociatedInstance $d -ResultClassName Win32_DiskPartition | % {
  Get-CimAssociatedInstance $_ -ResultClassName Win32_LogicalDisk } | % { "$($_.DeviceID)|$($d.Index)|$($d.Model)|$($media[[string]$d.Index])|$($_.VolumeName)" } }
"""
    info = {}
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60,
                             creationflags=CREATE_NO_WINDOW).stdout
        for line in out.splitlines():
            p = line.strip().split("|")
            if len(p) == 5:
                info[p[0].upper()] = {"disk": int(p[1]), "model": p[2], "media": {"3": "HDD", "4": "SSD"}.get(p[3], "?"),
                                      "label": p[4]}
    except Exception as e:
        log.warning("drive info: %s", e)
    out = []
    for root in ix.fixed_drives():
        d = root[:2].upper()
        try:
            u = shutil.disk_usage(root)
        except OSError:
            continue
        if u.total < 2 * 1024 ** 3:                     # tiny system/recovery partitions
            continue
        out.append({"drive": d, "total": u.total, "free": u.free, **info.get(d, {"disk": ord(d[0]), "model": "?",
                                                                            "media": "?", "label": ""})})
    _drive_cache = (time.time(), out)
    return out


def disk_of(path: str) -> int:
    d = drive_of(path)
    return next((x["disk"] for x in drives() if x["drive"] == d), ord(d[0]))


# ------------------------------------------------------------------ jobs

class Job:
    def __init__(self, kind: str, params: dict):
        self.id = uuid.uuid4().hex[:12]
        self.kind, self.params = kind, params
        self.state, self.progress, self.message = "queued", 0.0, ""
        self.result: dict | None = None
        self.error: str | None = None
        self.started = time.time()
        self.cancel = False

    def view(self) -> dict:
        return {"id": self.id, "kind": self.kind, "state": self.state, "progress": round(self.progress, 3),
                "message": self.message, "error": self.error, "result": self.result, "started": self.started}


ANALYSES = {"dupes", "large", "backups", "broken", "installers", "programs", "oldos", "folders"}


class Optimizer(CleanupMixin):
    """One background worker thread: disk-heavy jobs run one at a time."""

    def __init__(self, ai=None):
        self.ai = ai                                     # callable(messages, max_tokens, schema) -> dict, or None
        self.jobs: dict[str, Job] = {}
        self.last: dict[str, dict] = {}
        self.queue: list[Job] = []
        self.cv = threading.Condition()
        threading.Thread(target=self._worker, name="optimizer", daemon=True).start()

    def submit(self, kind: str, params: dict) -> Job:
        j = Job(kind, params)
        with self.cv:
            self.jobs[j.id] = j
            self.queue.append(j)
            self.cv.notify()
        return j

    def _worker(self):
        while True:
            with self.cv:
                while not self.queue:
                    self.cv.wait()
                j = self.queue.pop(0)
            j.state = "running"
            try:
                fn = {"dupes": self.find_dupes, "large": self.find_large, "backups": self.find_backups,
                      "apply": self.apply, "undo": self.undo, "compress": self.compress,
                      "purge": self.purge, "auto": self.auto, "broken": self.find_broken,
                      "installers": self.find_installers, "programs": self.find_programs, "oldos": self.find_oldos,
                      "merge": self.merge, "delete_oldos": self.delete_oldos, "folders": self.find_folders,
                      "relocate": self.relocate, "restart_explorer": self.restart_explorer,
                      "block_kfm": self.block_kfm, "assess": self.assess, "winget_update": self.winget_update,
                      "batch": self.batch}[j.kind]
                j.result = fn(j, **j.params)
                j.state = "cancelled" if j.cancel else "done"
                if j.kind in ANALYSES and j.state == "done":
                    self.last[j.kind] = {"result": j.result, "params": j.params, "finished": time.time()}
            except Exception as e:
                log.exception("optimizer job %s failed", j.kind)
                j.state, j.error = "error", f"{type(e).__name__}: {e}"
            j.progress = 1.0

    # -------------------------------------------------------------- hashing

    @staticmethod
    def _partial(path: str, size: int) -> str:
        h = hashlib.blake2b(digest_size=16)
        h.update(str(size).encode())
        with open(path, "rb") as f:
            h.update(f.read(65536))
            if size > 3 * 65536:
                f.seek(size // 2)
                h.update(f.read(65536))
                f.seek(-65536, 2)
                h.update(f.read(65536))
        return h.hexdigest()

    @staticmethod
    def full_hash(path: str, job: Job | None = None) -> str:
        h = hashlib.blake2b(digest_size=32)
        with open(path, "rb") as f:
            while chunk := f.read(4 << 20):
                h.update(chunk)
                if job and job.cancel:
                    raise RuntimeError("cancelled")
        return h.hexdigest()

    def _hash(self, db, path: str, size: int, mtime: float, kind: str, job: Job) -> str | None:
        row = db.execute("SELECT partial, full FROM hashes WHERE path=? AND size=? AND mtime=?", (path, size, mtime)).fetchone()
        if row and row[kind]:
            return row[kind]
        try:
            val = self._partial(path, size) if kind == "partial" else self.full_hash(path, job)
        except OSError:
            return None
        db.execute("INSERT INTO hashes(path, size, mtime, partial, full) VALUES (?,?,?,?,?) ON CONFLICT(path) DO UPDATE "
                   f"SET size=excluded.size, mtime=excluded.mtime, {kind}=excluded.{kind}"
                   + (", full=NULL" if kind == "partial" else ""),
                   (path, size, mtime, val if kind == "partial" else None, val if kind == "full" else None))
        return val

    # -------------------------------------------------------------- duplicates

    def find_dupes(self, job: Job, groups=(), exts=(), drives_=(), min_size: int = 1 << 20, ai: bool = True,
                   redundancy: int = 2, **_) -> dict:
        want = set(e.lower().lstrip(".") for e in exts) | {e for g in groups for e in GROUPS.get(g, [])}
        pdb, db = ix.connect(readonly=True), odb()
        where, args = ["size >= ?"], [int(min_size)]
        if want:
            where.append(f"ext IN ({','.join('?' * len(want))})"); args += sorted(want)
        if drives_:
            where.append("(" + " OR ".join("path LIKE ?" for _ in drives_) + ")"); args += [d[:2] + "\\%" for d in drives_]
        w = " AND ".join(where)
        sizes = [r[0] for r in pdb.execute(f"SELECT size FROM files WHERE {w} GROUP BY size HAVING COUNT(*) > 1", args)]
        job.message = f"{len(sizes):,} file sizes shared by more than one file"
        groups_out, done = [], 0
        pats = protected_patterns()
        conf = settings()
        for size in sizes:
            if job.cancel:
                break
            files = [dict(r) for r in pdb.execute(f"SELECT id, path, name, ext, size, mtime FROM files WHERE {w} AND size = ?",
                                                    args + [size]) if not is_protected(r["path"], pats) and not in_special(r["path"])
                     and not excluded("dupes", r["path"], conf)]
            by_partial = defaultdict(list)
            for f in files:
                if os.path.exists(f["path"]):
                    p = self._hash(db, f["path"], f["size"], f["mtime"], "partial", job)
                    if p:
                        by_partial[p].append(f)
            for cand in by_partial.values():
                if len(cand) < 2:
                    continue
                by_full = defaultdict(list)
                for f in cand:
                    job.message = f"comparing {f['name']}"
                    fh = self._hash(db, f["path"], f["size"], f["mtime"], "full", job)
                    if fh:
                        by_full[fh].append(f)
                for fh, same in by_full.items():
                    if len(same) > 1:
                        groups_out.append(self._plan_group(fh, same, redundancy))
            db.commit()
            done += 1
            job.progress = done / max(1, len(sizes))
        db.commit()
        groups_out.sort(key=lambda g: g["reclaim"], reverse=True)
        if ai and self.ai and groups_out:
            job.message = "AI reviewing the keep/remove choices"
            self._ai_review_groups(groups_out[:40])
        return {"groups": groups_out, "reclaim": sum(g["reclaim"] for g in groups_out),
                "wasted": sum(g["size"] * (len(g["files"]) - 1) for g in groups_out)}

    def _rank_keep(self, f: dict) -> tuple:
        """Lower is better to keep: organised location, not Downloads/Desktop/temp, shallower, older."""
        p = f["path"]
        return (bool(MESSY_RE.search(p)), "copy" in f["name"].lower() or bool(re.search(r"\(\d+\)\.\w+$", f["name"])),
                p.count("\\"), -f["size"], f["mtime"])

    def _plan_group(self, fh: str, files: list[dict], redundancy: int) -> dict:
        for f in files:
            f["drive"], f["disk"], f["backup"] = drive_of(f["path"]), disk_of(f["path"]), is_backup(f["path"])
        by_disk: dict[int, list] = defaultdict(list)
        for f in files:
            by_disk[f["disk"]].append(f)
        keep, remove, notes = [], [], []
        # 1) one copy per physical disk: extra copies on the same disk protect nothing
        per_disk_best = {}
        for disk, fs in by_disk.items():
            fs.sort(key=self._rank_keep)
            # on a disk that holds both a working copy and a backup copy, keep the working copy
            best = next((f for f in fs if not f["backup"]), fs[0])
            per_disk_best[disk] = best
            for f in fs:
                if f is not best:
                    remove.append((f, "another identical copy is kept on the same physical disk"))
            if best["backup"] is False and any(f["backup"] for f in fs if f is not best):
                notes.append("A backup copy sat on the same disk as the original, which protects nothing. "
                             "Keep a backup on a different drive.")
        # 2) across disks keep `redundancy` copies: the best working copy + backups on other disks
        candidates = sorted(per_disk_best.values(), key=lambda f: (f["backup"], self._rank_keep(f)))
        primary = candidates[0]
        others = sorted(candidates[1:], key=lambda f: (not f["backup"], self._rank_keep(f)))   # prefer backup-labelled
        keep = [primary] + others[:max(0, redundancy - 1)]
        for f in others[max(0, redundancy - 1):]:
            remove.append((f, f"{redundancy} copies are already kept on separate disks"))
        if len(per_disk_best) < 2:
            notes.append("All copies are on one physical disk: there is no real backup of this file.")
        size = files[0]["size"]
        return {"hash": fh, "size": size, "name": primary["name"], "group": group_of(primary["ext"]),
                "files": [{k: f[k] for k in ("id", "path", "drive", "disk", "backup", "mtime")} for f in files],
                "keep": [f["path"] for f in keep],
                "remove": [{"path": f["path"], "reason": why} for f, why in remove],
                "reclaim": size * len(remove), "notes": notes}

    def _ai_review_groups(self, groups: list[dict]) -> None:
        """Ask the model to sanity-check which copy to keep (it sees paths only)."""
        items = []
        for i, g in enumerate(groups):
            items.append(f"[{i}] keep: {g['keep']} | remove: {[r['path'] for r in g['remove']]}")
        try:
            out = self.ai([{"role": "system", "content": "You review duplicate-file cleanup plans. For each group, keep the "
                            "copy that lives in the most sensible, organised place (e.g. a Photos or Projects folder rather "
                            "than Downloads or a 'New folder'). Never suggest removing the only copy outside a backup folder. "
                            "Reply only for groups where you'd change the choice or have a useful note."},
                           {"role": "user", "content": "\n".join(items)}], 2500,
                          {"type": "object", "additionalProperties": False, "required": ["groups"],
                           "properties": {"groups": {"type": "array", "items": {
                               "type": "object", "additionalProperties": False, "required": ["index", "keep_path", "note"],
                               "properties": {"index": {"type": "integer"}, "keep_path": {"type": "string"},
                                              "note": {"type": "string"}}}}}})
        except Exception as e:
            log.warning("AI review skipped: %s", e)
            return
        for s in out.get("groups", []):
            i = s.get("index")
            if not isinstance(i, int) or not 0 <= i < len(groups):
                continue
            g = groups[i]
            if s.get("note"):
                g.setdefault("notes", []).append("AI: " + s["note"][:300])
            kp = s.get("keep_path", "")
            paths = [f["path"] for f in g["files"]]
            if kp in paths and kp not in g["keep"]:
                # swap: keep the AI's choice instead of the first kept copy on the same disk
                rm = next((r for r in g["remove"] if r["path"] == kp), None)
                same_disk = next((k for k in g["keep"] if disk_of(k) == disk_of(kp)), None)
                if rm and same_disk:
                    g["remove"].remove(rm)
                    g["remove"].append({"path": same_disk, "reason": "AI preferred the other copy's location"})
                    g["keep"][g["keep"].index(same_disk)] = kp

    # -------------------------------------------------------------- large / cold / new files

    def find_large(self, job: Job, drives_=(), min_size: int = 500 << 20, mode: str = "all", days: int = 180,
                   groups=(), ai: bool = True, limit: int = 300, check_deps: bool = True, **_) -> dict:
        pdb = ix.connect(readonly=True)
        where, args = ["size >= ?"], [int(min_size)]
        want = {e for g in groups for e in GROUPS.get(g, [])}
        if want:
            where.append(f"ext IN ({','.join('?' * len(want))})"); args += sorted(want)
        if drives_:
            where.append("(" + " OR ".join("path LIKE ?" for _ in drives_) + ")"); args += [d[:2] + "\\%" for d in drives_]
        rows = [dict(r) for r in pdb.execute(f"SELECT id, path, name, dir, ext, size, mtime FROM files WHERE "
                                             f"{' AND '.join(where)} ORDER BY size DESC LIMIT ?", args + [limit * 4])]
        if not days or days <= 0:
            mode = "all"                                 # 0 days = all time
        now, cutoff = time.time(), max(0, days or 0) * 86400
        dinfo = {d["drive"]: d for d in drives()}
        conf = settings()
        out = []
        pats = protected_patterns()
        for i, r in enumerate(rows):
            job.progress = i / max(1, len(rows))
            if is_protected(r["path"], pats) or in_special(r["path"]) or excluded("large", r["path"], conf):
                continue
            try:
                st = os.stat(r["path"])
            except OSError:
                continue
            r["atime"], r["ctime"] = st.st_atime, st.st_ctime
            used = max(st.st_atime, st.st_mtime)
            if mode == "unused" and now - used < cutoff:
                continue
            if mode == "stale" and now - st.st_mtime < cutoff:
                continue
            if mode == "new" and now - st.st_ctime > cutoff:
                continue
            r["group"], r["drive"], r["backup"] = group_of(r["ext"]), drive_of(r["path"]), is_backup(r["path"])
            r["media"] = dinfo.get(r["drive"], {}).get("media", "?")
            r["suggest"] = self._suggest_dest(pdb, r, dinfo, cold=now - used > max(cutoff, 180 * 86400))
            out.append(r)
            if len(out) >= limit:
                break
        if check_deps and out:
            sc = deps.Scanner(ix, lambda m: setattr(job, "message", m))
            for f in out[:150]:
                job.message = f"checking what depends on {f['name']}"
                try:
                    f["deps"] = sc.assess(f["path"])
                except Exception as e:
                    log.warning("deps check failed for %s: %s", f["path"], e)
        if ai and self.ai and out:
            job.message = "AI choosing destinations"
            self._ai_destinations(out[:60])
        return {"files": out, "total": sum(f["size"] for f in out)}

    def _suggest_dest(self, pdb, f: dict, dinfo: dict, cold: bool) -> list[dict]:
        """Folders that already hold the most files like this one (same type group, similar names)."""
        exts = GROUPS.get(f["group"], [f["ext"]]) if f["group"] != "other" else [f["ext"]]
        words = {w for w in re.findall(r"[a-z]{3,}", f["name"].lower())} - {"the", "and", "copy", "final", "new"}
        rows = pdb.execute(f"SELECT dir, COUNT(*) AS n, SUM(size) AS sz FROM files WHERE ext IN "
                           f"({','.join('?' * len(exts))}) AND dir != ? GROUP BY dir ORDER BY n DESC LIMIT 60",
                           exts + [f["dir"]]).fetchall()
        cands = []
        keep_local = settings()["keep_local"]
        od_roots = self.__dict__.setdefault("_od_roots", __import__("system_cleanup").onedrive_roots())
        for r in rows:
            d, drv = r["dir"], drive_of(r["dir"])
            free = dinfo.get(drv, {}).get("free", 0)
            if free < f["size"] * 1.2 or MESSY_RE.search(d + "\\") or is_backup(d + "\\x") != f.get("backup", False):
                continue
            score = min(r["n"], 200) / 200
            score += 0.4 * len(words & set(re.findall(r"[a-z]{3,}", d.lower()))) / max(1, len(words) or 1)
            media = dinfo.get(drv, {}).get("media")
            if cold and media == "HDD":
                score += 0.3                              # cold data belongs on spinning disks
            if not cold and media == "SSD":
                score += 0.15
            if drv == "C:":
                score -= 0.4                              # keep the system drive free
            if keep_local and in_onedrive(d, od_roots):
                continue
            cands.append({"dir": d, "score": round(score, 3), "files": r["n"], "drive": drv, "media": media})
        cands.sort(key=lambda c: c["score"], reverse=True)
        return cands[:4]

    def _ai_destinations(self, files: list[dict]) -> None:
        lines = []
        for i, f in enumerate(files):
            opts = " | ".join(c["dir"] for c in f["suggest"]) or "(none)"
            lines.append(f"[{i}] {f['path']} ({f['size'] // 2**20} MB) -> options: {opts}")
        try:
            out = self.ai([{"role": "system", "content": "Pick the best existing folder for each file so it sits with "
                            "similar files. Choose only from the listed options, or '' to leave the file where it is. "
                            "Give a short reason."},
                           {"role": "user", "content": "\n".join(lines)}], 3000,
                          {"type": "object", "additionalProperties": False, "required": ["picks"],
                           "properties": {"picks": {"type": "array", "items": {
                               "type": "object", "additionalProperties": False, "required": ["index", "dir", "reason"],
                               "properties": {"index": {"type": "integer"}, "dir": {"type": "string"},
                                              "reason": {"type": "string"}}}}}})
        except Exception as e:
            log.warning("AI destinations skipped: %s", e)
            return
        for p in out.get("picks", []):
            i = p.get("index")
            if isinstance(i, int) and 0 <= i < len(files):
                f = files[i]
                if p.get("dir") in [c["dir"] for c in f["suggest"]]:
                    f["ai_dir"], f["ai_reason"] = p["dir"], p.get("reason", "")[:200]
                elif p.get("dir") == "":
                    f["ai_dir"], f["ai_reason"] = "", p.get("reason", "")[:200]

    # -------------------------------------------------------------- backups

    def find_backups(self, job: Job, drives_=(), **_) -> dict:
        """Top-level folders whose name says they're backups, with what's in them (from the index)."""
        pdb = ix.connect(readonly=True)
        dirs = [r[0] for r in pdb.execute("SELECT DISTINCT dir FROM files")]
        tops = set()
        for d in dirs:
            if drives_ and d[:2].upper() not in [x[:2].upper() for x in drives_]:
                continue
            parts = d.split("\\")
            for i in range(1, len(parts)):
                if BACKUP_RE.search("\\" + parts[i] + "\\"):
                    tops.add("\\".join(parts[:i + 1]))
                    break
        out = []
        conf = settings()
        for t in sorted(tops):
            if (any(t != o and t.startswith(o + "\\") for o in tops) or QUARANTINE.lower() in t.lower()
                    or excluded("backups", t, conf)):
                continue
            st = pdb.execute("SELECT COUNT(*) n, SUM(size) sz, MIN(mtime) a, MAX(mtime) b FROM files WHERE path LIKE ?",
                             (t + "\\%",)).fetchone()
            if not st["n"]:
                continue
            exts = Counter({r[0]: r[1] for r in pdb.execute("SELECT ext, SUM(size) FROM files WHERE path LIKE ? GROUP BY ext",
                                                            (t + "\\%",))})
            out.append({"path": t, "files": st["n"], "size": st["sz"] or 0, "oldest": st["a"], "newest": st["b"],
                        "types": dict(Counter({group_of(e): s for e, s in exts.items()}).most_common(5)),
                        "compressed": t.lower().endswith((".zip", ".7z"))})
        out.sort(key=lambda b: b["size"], reverse=True)
        return {"backups": out}

    def compress(self, job: Job, folders=(), dest: str = "", ai: bool = True, level: int = 5,
                 quarantine_original: bool = False, **_) -> dict:
        if not SEVEN_ZIP:
            raise RuntimeError("7-Zip is not installed")
        pdb = ix.connect(readonly=True)
        run = self._new_run("Compress backups", "compress") if quarantine_original else None
        results = []
        for n, folder in enumerate(folders):
            folder = folder.rstrip("\\")
            if not os.path.isdir(folder):
                continue
            stamp = dt.date.today().isoformat()
            base = f"{os.path.basename(folder)} - backup {stamp}"
            outdir = dest or os.path.dirname(folder)
            check_dest(outdir)
            archive = os.path.join(outdir, base + ".7z")
            job.message = f"compressing {folder}"
            p = subprocess.Popen([SEVEN_ZIP, "a", "-t7z", f"-mx={int(level)}", "-mmt=on", "-bsp1", "-y", archive,
                                  os.path.join(folder, "*")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, creationflags=CREATE_NO_WINDOW | 0x00004000)
            for line in p.stdout:
                m = re.search(r"(\d+)%", line)
                if m:
                    job.progress = (n + int(m.group(1)) / 100) / max(1, len(folders))
                if job.cancel:
                    p.kill()
            if p.wait() != 0 or job.cancel:
                raise RuntimeError(f"7-Zip failed on {folder}")
            job.message = f"verifying {os.path.basename(archive)}"
            if subprocess.run([SEVEN_ZIP, "t", archive], capture_output=True, creationflags=CREATE_NO_WINDOW).returncode:
                raise RuntimeError(f"archive test failed: {archive}")
            sha = hashlib.sha256()
            with open(archive, "rb") as f:
                while chunk := f.read(8 << 20):
                    sha.update(chunk)
            desc = self._describe_backup(pdb, folder, archive, sha.hexdigest(), ai)
            desc_path = os.path.join(outdir, base + ".txt")
            Path(desc_path).write_text(desc, encoding="utf-8")
            res = {"folder": folder, "archive": archive, "description": desc_path, "archive_size": os.path.getsize(archive)}
            if quarantine_original and run:
                self._quarantine_tree(run, folder)
                res["original"] = "moved to quarantine (undoable)"
            results.append(res)
        if run:
            self._finish_run(run)
        return {"archives": results, "run": run}

    def _describe_backup(self, pdb, folder: str, archive: str, sha: str, ai: bool) -> str:
        rows = []                                        # read the folder itself: the index may lag behind
        for root, _, names in os.walk(folder):
            for n in names:
                p = os.path.join(root, n)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                rows.append({"path": p, "name": n, "ext": n.rsplit(".", 1)[-1].lower() if "." in n else "",
                             "size": st.st_size, "mtime": st.st_mtime})
        total = sum(r["size"] for r in rows)
        span = (min((r["mtime"] for r in rows), default=0), max((r["mtime"] for r in rows), default=0))
        by_group = Counter()
        for r in rows:
            by_group[group_of(r["ext"])] += r["size"]
        tops = Counter()
        for r in rows:
            rel = r["path"][len(folder) + 1:]
            tops[rel.split("\\")[0] if "\\" in rel else "(top level)"] += r["size"]
        fmt = lambda t: time.strftime("%Y-%m-%d", time.localtime(t)) if t else "?"
        gb = lambda b: f"{b / 2**30:.2f} GB" if b >= 2**30 else f"{b / 2**20:.1f} MB"
        lines = [f"BACKUP ARCHIVE: {os.path.basename(archive)}",
                 f"Archive created: {dt.datetime.now().strftime('%Y-%m-%d %H:%M')}",
                 f"Source folder:   {folder}",
                 f"Contents dated:  {fmt(span[0])} to {fmt(span[1])} (file modification times)",
                 f"Files:           {len(rows):,}   Uncompressed: {gb(total)}   Archive: {gb(os.path.getsize(archive))}",
                 f"SHA-256:         {sha}", "", "WHAT'S INSIDE (by size)"]
        lines += [f"  {g:<14} {gb(s)}" for g, s in by_group.most_common()]
        lines += ["", "TOP-LEVEL FOLDERS"] + [f"  {gb(s):>10}  {d}" for d, s in tops.most_common(40)]
        if ai and self.ai and rows:
            sample = "\n".join(r["path"][len(folder) + 1:] for r in sorted(rows, key=lambda r: -r["size"])[:120])
            try:
                summ = self.ai([{"role": "system", "content": "Describe what this backup contains in 3-6 plain sentences "
                                 "for someone deciding whether to download it later: what kind of data, which projects/"
                                 "people/devices/years it seems to cover, anything notable. No speculation beyond the names."},
                                {"role": "user", "content": f"Folder: {folder}\nTop folders: {list(tops)[:30]}\n"
                                                            f"Largest files:\n{sample}"}], 1500,
                               {"type": "object", "additionalProperties": False, "required": ["summary"],
                                "properties": {"summary": {"type": "string"}}})
                lines[7:7] = ["SUMMARY (AI-written from file names)", "  " + summ.get("summary", "").strip(), ""]
            except Exception as e:
                log.warning("backup summary skipped: %s", e)
        lines += ["", "FILE LIST (largest first, up to 3000)"]
        lines += [f"  {gb(r['size']):>10}  {fmt(r['mtime'])}  {r['path'][len(folder) + 1:]}"
                  for r in sorted(rows, key=lambda r: -r["size"])[:3000]]
        return "\n".join(lines) + "\n"

    # -------------------------------------------------------------- broken / corrupt files

    def find_broken(self, job: Job, drives_=(), check: bool = True, suspect: bool = True, limit: int = 3000,
                    **_) -> dict:
        """Integrity-check indexed files not checked yet (cheap header/tail tests), then list the flagged ones
        with any other copies of the same file the index knows about."""
        prefixes = [d[:2] + "\\" for d in drives_] or None
        db = ix.connect()
        try:
            if check:
                total = ix.pending_checks(db, prefixes)

                def prog(done: int, found: int) -> None:
                    job.progress = done / max(1, total)
                    job.message = f"checked {done:,} of {total:,} files · {found} problems"
                job.message = f"checking {total:,} files"
                ix.check_pending(db, prefixes, progress=prog, cancel=lambda: job.cancel)
            job.message = "listing problems"
            w, a = ix._prefix_where(prefixes)
            rows = [dict(r) for r in db.execute(f"SELECT id, path, name, dir, ext, size, mtime, problem FROM files "
                                                f"WHERE (problem LIKE 'broken|%' OR problem LIKE 'suspect|%'){w} ORDER BY path LIMIT ?",
                                                a + [limit])]
            pats = protected_patterns()
            out = []
            for r in rows:
                sev, _, why = r["problem"].partition("|")
                if ((sev == "suspect" and not suspect) or is_protected(r["path"], pats) or excluded("broken", r["path"]) or
                        (_off_limits(r["path"]) and not in_special(r["path"])) or not os.path.exists(r["path"])):
                    continue
                copies = []
                for c in db.execute("SELECT path, size, mtime, problem FROM files WHERE name = ? COLLATE NOCASE "
                                    "AND id != ? LIMIT 20", (r["name"], r["id"])):
                    if in_special(c["path"]) and QUARANTINE.lower() in c["path"].lower():
                        continue
                    copies.append({"path": c["path"], "size": c["size"], "mtime": c["mtime"],
                                   "ok": not c["problem"], "same_size": c["size"] == r["size"]})
                copies.sort(key=lambda c: (not c["ok"], c["size"] < r["size"], -c["size"]))
                out.append({"id": r["id"], "path": r["path"], "name": r["name"], "ext": r["ext"], "size": r["size"],
                            "mtime": r["mtime"], "severity": sev, "why": why, "drive": drive_of(r["path"]),
                            "in_broken": f"\\{BROKEN.lower()}\\" in r["path"].lower(), "copies": copies[:6]})
            return {"files": out, "unchecked": ix.pending_checks(db, prefixes),
                    "broken": sum(f["severity"] == "broken" for f in out),
                    "suspect": sum(f["severity"] == "suspect" for f in out)}
        finally:
            db.close()

    def _broken_path(self, src: str) -> str:
        return self._free_name(os.path.join(src[:2] + "\\", BROKEN, src[3:]))

    def _repair_advice(self, ext: str, why: str, size: int, ai: bool) -> tuple[list[str], dict | None]:
        """Baseline tool list, plus the local model's tailored take (cached per type + problem within a job)."""
        base = integ.advice(ext, why)
        key = (ext, why, bool(ai and self.ai))
        cache = self.__dict__.setdefault("_advice_cache", {})
        if key in cache:
            return base, cache[key]
        extra = None
        if ai and self.ai:
            try:
                extra = self.ai([
                    {"role": "system", "content": "A file on the user's Windows 11 PC failed an integrity check. Give "
                     "practical repair advice: first a one-to-three sentence honest assessment of the chance of "
                     "recovering it, then ordered steps naming specific tools (free first) with exact commands where "
                     "useful. Start from the baseline suggestions, reorder or trim them to fit this exact problem, and "
                     "add a tool only if you are sure it exists and fits. Never invent tools, options or URLs."},
                    {"role": "user", "content": f"File type: .{ext}\nSize: {size:,} bytes\nProblem: {why}\n"
                     "Baseline suggestions:\n" + "\n".join(f"- {b}" for b in base)}], 2000,
                    {"type": "object", "additionalProperties": False, "required": ["assessment", "steps"],
                     "properties": {"assessment": {"type": "string"},
                                    "steps": {"type": "array", "items": {"type": "string"}}}})
            except Exception as e:
                log.warning("repair advice AI skipped: %s", e)
        cache[key] = extra
        return base, extra

    def _write_note(self, run: str, src: str, dst: str, op: dict) -> None:
        """'fixing <name> suggested utilities.txt' beside the moved file."""
        name = os.path.basename(dst)
        note = os.path.join(os.path.dirname(dst), f"fixing {name} suggested utilities.txt")
        if os.path.exists(note):
            return
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        why, sev = op.get("why", "") or "failed an integrity check", op.get("severity", "broken")
        st = os.stat(dst)
        base, extra = self._repair_advice(ext, why, st.st_size, bool(op.get("ai", True)))
        when = lambda t: dt.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M")
        lines = [f"FIXING: {name}", "",
                 f"Original location : {src}",
                 f"Moved here        : {when(time.time())} by Sharxearch File Optimizer > Broken files",
                 "                    (History & undo puts it back where it was)",
                 f"Size / modified   : {st.st_size:,} bytes / {when(st.st_mtime)}",
                 f"Problem found     : {why}",
                 f"Confidence        : {'definitely damaged' if sev == 'broken' else 'probably damaged (worth a try opening it)'}",
                 "", "OTHER COPIES ON THIS PC (from the My PC index)"]
        copies = op.get("copies") or []
        if copies:
            for c in copies:
                tag = "looks OK" if c.get("ok") else "also flagged"
                tag += ", same size" if c.get("same_size") else ""
                lines.append(f"  [{tag}] {c['path']}  ({int(c.get('size') or 0):,} bytes, {when(c.get('mtime') or 0)})")
            if any(c.get("ok") and c.get("same_size") for c in copies):
                lines.append("  A same-size copy that looks OK is most likely an intact version: try it before repairing.")
            elif any(c.get("ok") for c in copies):
                lines.append("  A copy that looks OK may be a different version (sizes differ), but check it first.")
        else:
            lines.append("  none found")
        lines += ["", "SUGGESTED UTILITIES"]
        lines += [f"  {i}. {b}" for i, b in enumerate(base, 1)]
        if extra and (extra.get("assessment") or extra.get("steps")):
            lines += ["", "AI ASSESSMENT (local model; double-check before running commands)",
                      "  " + (extra.get("assessment") or "").strip()]
            lines += [f"  {i}. {s.strip()}" for i, s in enumerate(extra.get("steps") or [], 1) if s.strip()]
        lines += ["", "Work on a COPY of the broken file, never the only one you have."]
        with open(note, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        self._journal(run, "note", "", note, os.path.getsize(note), 0, "done", note="repair suggestions")

    @staticmethod
    def _prune(path: str) -> None:
        """Remove now-empty folders under a quarantine/Broken root after files were restored."""
        d = os.path.dirname(path)
        while in_special(d + "\\") and os.path.basename(d).lower() not in (QUARANTINE.lower(), BROKEN.lower()):
            try:
                os.rmdir(d)
            except OSError:
                return
            d = os.path.dirname(d)

    # -------------------------------------------------------------- applying changes

    def _new_run(self, label: str, kind: str) -> str:
        run = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]
        with _db_lock:
            db = odb()
            db.execute("INSERT INTO runs(id, label, kind, created, ops, bytes) VALUES (?,?,?,?,0,0)",
                       (run, label[:200], kind, time.time()))
            db.commit()
        return run

    def _finish_run(self, run: str) -> None:
        with _db_lock:
            db = odb()
            db.execute("UPDATE runs SET ops=(SELECT COUNT(*) FROM journal WHERE run=? AND status='done'), "
                       "bytes=(SELECT COALESCE(SUM(size),0) FROM journal WHERE run=? AND status='done') WHERE id=?",
                       (run, run, run))
            db.commit()
            rows = [dict(r) for r in db.execute("SELECT * FROM journal WHERE run=? ORDER BY seq", (run,))]
        with open(OPT_DIR / f"run-{run}.jsonl", "w", encoding="utf-8") as f:   # human-readable copy of the log
            for r in rows:
                f.write(json.dumps(r) + "\n")

    def _journal(self, run: str, op: str, src: str, dst: str, size: int, mtime: float, status: str,
                 hash_: str = "", note: str = "") -> None:
        with _db_lock:
            db = odb()
            seq = db.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM journal WHERE run=?", (run,)).fetchone()[0]
            db.execute("INSERT INTO journal VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                       (run, seq, op, src, dst, size, mtime, hash_, status, time.time(), note))
            db.commit()

    def _move(self, src: str, dst: str, job: Job | None = None) -> str:
        """Move one file safely; returns the content hash when it crossed volumes."""
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.exists(dst):
            raise FileExistsError(dst)
        if drive_of(src) == drive_of(dst):
            os.rename(src, dst)                          # same volume: atomic, nothing copied
            return ""
        h_src = self.full_hash(src, job)
        shutil.copy2(src, dst)
        if self.full_hash(dst, job) != h_src:
            os.remove(dst)
            raise IOError(f"copy verification failed for {src}")
        os.remove(src)
        return h_src

    @staticmethod
    def _free_name(dst: str) -> str:
        if not os.path.exists(dst):
            return dst
        stem, ext = os.path.splitext(dst)
        for i in range(2, 1000):
            cand = f"{stem} ({i}){ext}"
            if not os.path.exists(cand):
                return cand
        raise FileExistsError(dst)

    def _reindex(self, old: str, new: str | None) -> None:
        """Keep the My PC index in step: move the row, or drop it when the file went to quarantine."""
        db = ix.connect()
        try:
            row = db.execute("SELECT id FROM files WHERE path=?", (old,)).fetchone()
            if new is None:
                if row:
                    db.execute("DELETE FROM files_fts WHERE rowid=?", (row["id"],))
                    db.execute("DELETE FROM files WHERE id=?", (row["id"],))
            elif row:
                db.execute("UPDATE files SET path=?, name=?, dir=? WHERE id=?",
                           (new, os.path.basename(new), os.path.dirname(new), row["id"]))
                db.execute("UPDATE files_fts SET name=?, dir=? WHERE rowid=?",
                           (ix._split_name(os.path.basename(new)), os.path.dirname(new), row["id"]))
            else:                                        # restored from quarantine: index it fully again
                st = os.stat(new)
                ext = new.rsplit(".", 1)[-1].lower() if "." in os.path.basename(new) else ""
                gen = int(ix.get_meta(db, "gen", 0))
                body = ix.extract(new, ext, st.st_size, ix.load_conf()) if (ext in ix.TEXT_EXT or ext in ix.DOC_EXT) else ""
                cur = db.execute("INSERT OR IGNORE INTO files(path, name, dir, ext, size, mtime, gen, has_text) "
                                 "VALUES (?,?,?,?,?,?,?,?)", (new, os.path.basename(new), os.path.dirname(new), ext,
                                                              st.st_size, st.st_mtime, gen, int(bool(body))))
                if cur.rowcount:
                    db.execute("INSERT INTO files_fts(rowid, name, dir, body) VALUES (?,?,?,?)",
                               (cur.lastrowid, ix._clean(ix._split_name(os.path.basename(new))),
                                ix._clean(os.path.dirname(new)), ix._clean(body)))
            db.commit()
        finally:
            db.close()

    def _quarantine_path(self, run: str, src: str) -> str:
        return os.path.join(src[:2] + "\\", QUARANTINE, run, src[3:])

    def _quarantine_tree(self, run: str, folder: str) -> None:
        for root, _, names in os.walk(folder):
            for n in names:
                p = os.path.join(root, n)
                self._do(run, {"op": "quarantine", "src": p})
        for a, _, _ in os.walk(folder, topdown=False):  # remove only folders that are now empty: a file that
            try:                                         # failed to move (in use) must stay where it is
                os.rmdir(a)
            except OSError:
                pass

    def _do(self, run: str, op: dict, job: Job | None = None) -> bool:
        src = op["src"]
        try:
            if op["op"] == "quarantine" and os.path.isdir(src):
                self._quarantine_tree(run, src)              # each file journalled: undo restores the folder
                return True
            if op["op"] == "recycle":
                from send2trash import send2trash
                size = (sum(os.path.getsize(os.path.join(a, f)) for a, _, fs in os.walk(src) for f in fs)
                        if os.path.isdir(src) else os.path.getsize(src))
                send2trash(src)
                self._reindex(src, None)
                self._journal(run, "recycle", src, "Recycle Bin", size, 0, "done",
                              note="in the Recycle Bin (restore it from there)")
                return True
            st = os.stat(src)
            if op.get("size") is not None and (st.st_size != op["size"] or abs(st.st_mtime - op.get("mtime", st.st_mtime)) > 1):
                raise RuntimeError("file changed since it was analysed")
            if op["op"] == "quarantine":
                dst = self._quarantine_path(run, src)
            elif op["op"] == "broken":
                dst = self._broken_path(src)
            else:
                dst = self._free_name(os.path.join(op["dst_dir"], os.path.basename(src)))
                check_dest(dst)
            h = self._move(src, dst, job)
            self._reindex(src, None if op["op"] == "quarantine" else dst)
            self._journal(run, op["op"], src, dst, st.st_size, st.st_mtime, "done", h,
                          op.get("reason", "") or op.get("why", ""))
            if op.get("redirect", True) and self._scanner is not None:
                target = dst if op["op"] != "quarantine" else op.get("redirect_to")
                if target and os.path.exists(target):
                    r = self._redirect(run, self._scanner, src, target, link=bool(op.get("link")) and
                                       op["op"] != "quarantine", is_dir=False, job=job)
                    if r.get("failed"):
                        log.warning("redirect issues for %s: %s", src, r["failed"][:3])
            if op["op"] == "broken" and op.get("note"):
                try:
                    if job:
                        job.message = f"writing repair notes for {os.path.basename(src)}"
                    self._write_note(run, src, dst, op)
                except Exception as e:
                    log.warning("repair note failed for %s: %s", dst, e)
            return True
        except Exception as e:
            self._journal(run, op["op"], src, op.get("dst_dir", ""), op.get("size") or 0, 0, "failed", note=str(e)[:300])
            return False

    _scanner = None

    def apply(self, job: Job, ops=(), label: str = "Optimizer changes", kind: str = "manual", **_) -> dict:
        check_ops(ops)
        run = self._new_run(label, kind)
        ok = 0
        # one dependency scan for the whole run (shortcuts, registry, AppData settings, project/VM/playlist files)
        self._scanner = deps.Scanner(ix, lambda m: setattr(job, "message", m)) \
            if any(o.get("redirect", True) and o["op"] in ("move", "quarantine", "broken") for o in ops) else None
        for i, op in enumerate(ops):
            if job.cancel:
                break
            job.message = f"{op['op']}: {os.path.basename(op['src'])}"
            ok += self._do(run, op, job)
            job.progress = (i + 1) / max(1, len(ops))
        self._scanner = None
        self._finish_run(run)
        return {"run": run, "done": ok, "failed": len(ops) - ok}

    def assess(self, job: Job, paths=(), **_) -> dict:
        """What depends on these files (before moving them)."""
        sc = deps.Scanner(ix, lambda m: setattr(job, "message", m))
        out = {}
        for i, p in enumerate(paths[:300]):
            job.progress = i / max(1, len(paths))
            out[p] = sc.assess(p, os.path.isdir(p))
        return {"deps": out}

    def auto(self, job: Job, dupes: dict | None = None, large: dict | None = None, **_) -> dict:
        """Auto-mode: run the analyses and apply only the confident suggestions, as one undoable run."""
        ops = []
        if dupes is not None:
            job.message = "finding duplicates"
            res = self.find_dupes(job, **dupes)
            ops += [{"op": "quarantine", "src": r["path"], "reason": r["reason"],
                     "size": g["size"], "mtime": next(f["mtime"] for f in g["files"] if f["path"] == r["path"])}
                    for g in res["groups"] for r in g["remove"]]
        if large is not None:
            job.message = "finding large files"
            res = self.find_large(job, **large)
            for f in res["files"]:
                dest = f.get("ai_dir") if f.get("ai_dir") is not None else (f["suggest"][0]["dir"] if f["suggest"] and
                                                                              f["suggest"][0]["score"] >= 0.8 else "")
                if dest:
                    ops.append({"op": "move", "src": f["path"], "dst_dir": dest, "size": f["size"], "mtime": f["mtime"],
                                "reason": f.get("ai_reason") or "with similar files"})
        job.progress = 0
        res = self.apply(job, ops=ops, label="Auto-mode", kind="auto")
        return res | {"planned": len(ops)}

    def undo(self, job: Job, run: str = "", **_) -> dict:
        db = odb()
        rows = [dict(r) for r in db.execute("SELECT * FROM journal WHERE run=? AND status='done' ORDER BY seq DESC", (run,))]
        undo_run = self._new_run(f"Undo {run}", "undo")
        ok = 0
        for i, r in enumerate(rows):
            job.progress = i / max(1, len(rows))
            job.message = f"restoring {os.path.basename(r['src'])}"
            try:
                if r["op"] == "note":                    # a file we generated: just take it away again
                    if os.path.exists(r["dst"]):
                        os.remove(r["dst"])
                    self._prune(r["dst"])
                    self._journal(undo_run, "remove-note", r["dst"], "", r["size"], 0, "done")
                elif r["op"] in ("lnkset", "regset", "fileedit", "link"):   # reference rewrites, links
                    deps.undo_entry(r["op"], r["src"], r["dst"], json.loads(r["note"] or "{}"))
                    self._journal(undo_run, "restore-" + r["op"], r["src"], r["dst"], 0, 0, "done")
                elif r["op"] in ("delete", "recycle"):
                    continue                                 # final / restore from the Recycle Bin by hand
                else:
                    if os.path.exists(r["src"]):
                        raise FileExistsError(r["src"])
                    self._move(r["dst"], r["src"], job)
                    (self._reindex(r["dst"], r["src"]) if r["op"] in ("move", "broken")
                     else self._reindex("", r["src"]))
                    self._prune(r["dst"])
                    self._journal(undo_run, "restore", r["dst"], r["src"], r["size"], r["mtime"], "done")
                with _db_lock:
                    d2 = odb()
                    d2.execute("UPDATE journal SET status='undone' WHERE run=? AND seq=?", (run, r["seq"]))
                    d2.commit()
                ok += 1
            except Exception as e:
                self._journal(undo_run, "restore", r["dst"], r["src"], r["size"], r["mtime"], "failed", note=str(e)[:300])
        with _db_lock:
            d2 = odb()
            d2.execute("UPDATE runs SET undone=? WHERE id=?", (time.time(), run))
            d2.commit()
        self._finish_run(undo_run)
        return {"restored": ok, "failed": len(rows) - ok}

    def purge(self, job: Job, days: int = 30, **_) -> dict:
        """Empty quarantine folders older than `days` into the Recycle Bin (the only step that frees space)."""
        from send2trash import send2trash
        cutoff, freed, moved = time.time() - max(0, days or 0) * 86400, 0, 0
        log_run = None
        for d in drives():
            qroot = os.path.join(d["drive"] + "\\", QUARANTINE)
            if not os.path.isdir(qroot):
                continue
            for run in os.listdir(qroot):
                p = os.path.join(qroot, run)
                if os.path.getmtime(p) > cutoff:
                    continue
                size = sum(os.path.getsize(os.path.join(a, f)) for a, _, fs in os.walk(p) for f in fs)
                send2trash(p)
                if log_run is None:
                    log_run = self._new_run("Emptied quarantine to the Recycle Bin", "purge")
                self._journal(log_run, "purge", p, "Recycle Bin", size, 0, "done", note="space freed")
                freed += size
                moved += 1
        if log_run:
            self._finish_run(log_run)
        return {"runs_emptied": moved, "bytes": freed}

    def stats(self) -> dict:
        """Space saved so far: removed (quarantine / Recycle Bin / old Windows), freed for good, tidied (moved)."""
        db = odb()
        q = lambda ops: db.execute(f"SELECT COALESCE(SUM(size), 0), COUNT(*) FROM journal WHERE status = 'done' AND "
                                   f"op IN ({','.join('?' * len(ops))})", ops).fetchone()
        removed, moved, freed = q(["quarantine", "recycle", "delete"]), q(["move", "broken"]), q(["purge"])
        return {"removed_bytes": removed[0], "removed_files": removed[1], "moved_bytes": moved[0],
                "moved_files": moved[1], "freed_bytes": freed[0],
                "runs": db.execute("SELECT COUNT(*) FROM runs WHERE kind NOT IN ('undo', 'purge')").fetchone()[0]}

    def jobs_view(self) -> list[dict]:
        js = sorted(self.jobs.values(), key=lambda j: j.started, reverse=True)[:20]
        return [{k: v for k, v in j.view().items() if k != "result"} for j in js]

    def quarantine_usage(self) -> list[dict]:
        out = []
        for d in drives():
            qroot = os.path.join(d["drive"] + "\\", QUARANTINE)
            if os.path.isdir(qroot):
                size = sum(os.path.getsize(os.path.join(a, f)) for a, _, fs in os.walk(qroot) for f in fs)
                out.append({"drive": d["drive"], "path": qroot, "size": size,
                            "runs": len(os.listdir(qroot))})
        return out

    def runs(self) -> list[dict]:
        db = odb()
        return [dict(r) for r in db.execute("SELECT * FROM runs ORDER BY created DESC LIMIT 100")]


# ------------------------------------------------------------------ validation

def _off_limits(p: str) -> bool:
    low = p.lower()
    return (ix.excluded(low, []) or any(seg in ix.SKIP_NAMES for seg in low.split("\\"))
            or is_protected(low) or str(ix.INDEX_DIR).lower() in low)


def check_dest(path: str) -> None:
    p = os.path.abspath(path)
    if len(p) < 3 or p[1:3] != ":\\" or p[:2].upper() not in [d["drive"] for d in drives()]:
        raise ValueError(f"destination must be on a fixed drive: {path}")
    if _off_limits(p) or in_special(p + "\\"):
        raise ValueError(f"destination is a system/program/protected/quarantine/Broken folder: {path}")
    if settings()["keep_local"] and (in_onedrive(p) or is_cloud_dir(p)):
        raise ValueError(f"'Keep everything local' is on and this is a OneDrive folder: {path}")


def check_ops(ops) -> None:
    for op in ops:
        if op.get("op") not in ("move", "quarantine", "broken", "recycle") or not isinstance(op.get("src"), str):
            raise ValueError("bad operation")
        p = os.path.abspath(op["src"])
        if _off_limits(p) or f"\\{QUARANTINE.lower()}\\" in p.lower():
            raise ValueError(f"refusing to touch a system/program/protected file: {p}")
        if op["op"] == "broken" and f"\\{BROKEN.lower()}\\" in p.lower():
            raise ValueError(f"already in the Broken folder: {p}")
        if op["op"] == "move":
            check_dest(op.get("dst_dir", ""))
