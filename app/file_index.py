"""Sharxearch file index: every file on the fixed drives (name, folder, size, date) plus the text inside
documents, in a local SQLite FTS5 database. Search and the File Optimizer are served on 127.0.0.1 only by
server.py; nothing here listens on the network.

Skipped: Windows, Program Files, ProgramData, AppData, game libraries, package caches
(node_modules, .git, site-packages, ...), and anything in "exclude" in pcindex.json.

    pythonw file_index.py scan        # one incremental pass (idle priority)
    python  file_index.py search "tax return 2024"
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import sqlite3
import stat
import string
import sys
import time
import zipfile
from pathlib import Path

import integrity_checks as integ

APP_DIR = Path(os.environ.get("SHARXEARCH_FILES_HOME") or
               Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Sharxearch-Files")


def _index_dir() -> Path:
    """Where the index lives: chosen by the installer (location.json), in a folder only this account can read.
    The installer prefers a non-system drive with the most free space."""
    if os.environ.get("SHARXEARCH_INDEX_DIR"):
        return Path(os.environ["SHARXEARCH_INDEX_DIR"])
    try:
        return Path(json.loads((APP_DIR / "location.json").read_text(encoding="utf-8-sig"))["index_dir"])
    except (OSError, ValueError, KeyError):
        return APP_DIR / "index"


INDEX_DIR = _index_dir()
DB_PATH = INDEX_DIR / "index.sqlite3"
CONF_PATH = INDEX_DIR / "pcindex.json"

DEFAULT_CONF = {
    "roots": [],                     # empty = every fixed drive
    "exclude": [],                   # extra path prefixes to skip (e.g. huge source trees, VM disks)
    "unknown_ext": "name-only",      # "skip": leave files with unrecognised extensions out of the index
    "max_text_bytes": 2_000_000,     # plain-text files larger than this: name only
    "max_doc_bytes": 60_000_000,     # PDFs / Office files larger than this: name only
    "max_chars": 100_000,            # text kept per file
}

# path prefixes (lower-case, any drive letter handled below) that are system or installed software
SYSTEM_DIRS = ["\\windows", "\\program files", "\\program files (x86)", "\\programdata", "\\$recycle.bin",
               "\\system volume information", "\\recovery", "\\$winreagent", "\\perflogs", "\\msocache",
               "\\windows.old", "\\$sysreset", "\\$windows.~bt", "\\$windows.~ws", "\\config.msi",
               "\\windowsapps", "\\xboxgames", "\\intel", "\\amd", "\\drivers", "\\onedrivetemp",
               "\\users\\default", "\\users\\all users", "\\users\\default user"]
SKIP_NAMES = {"appdata", "node_modules", ".git", ".svn", ".hg", "__pycache__", ".venv", "venv", "site-packages",
              ".gradle", ".m2", ".npm", ".nuget", ".cache", ".tox", ".mypy_cache", ".pytest_cache", "steamapps",
              "epic games", "riot games", "ubisoft game launcher", "gog galaxy", "$recycle.bin", "system volume information", ".idea", ".vs", "bower_components",
              "pkg-cache", ".cargo", ".rustup", "sharxearch-quarantine", "__macosx"}   # optimizer quarantine: not live files
# installed tooling/packages that live under the user profile rather than Program Files
SKIP_SUBPATHS = ("\\go\\pkg\\mod", "\\.vscode\\extensions", "\\.vscode-insiders\\extensions", "\\.cursor\\extensions",
                 "\\scoop\\apps", "\\scoop\\cache", "\\.android\\avd", "\\.lmstudio\\models", "\\.ollama\\models",
                 "\\.dotnet\\tools", "\\miniconda3\\pkgs", "\\anaconda3\\pkgs", "\\.conda\\pkgs")
SKIP_FILES ={"pagefile.sys", "hiberfil.sys", "swapfile.sys", "dumpstack.log.tmp", "desktop.ini", "thumbs.db"}
TEXT_EXT = {"txt", "md", "markdown", "rst", "log", "csv", "tsv", "json", "jsonl", "yaml", "yml", "toml", "ini", "cfg",
            "conf", "xml", "html", "htm", "css", "js", "mjs", "ts", "tsx", "jsx", "py", "pyw", "ps1", "psm1", "bat",
            "cmd", "sh", "c", "h", "cc", "cpp", "hpp", "cs", "java", "kt", "kts", "go", "rs", "rb", "php", "pl", "lua",
            "sql", "r", "m", "swift", "vb", "gradle", "properties", "tex", "bib", "srt", "vtt", "sub", "nfo", "gcode",
            "eml", "ics", "vcf", "env", "gitignore", "dockerfile", "makefile", "cmake", "gn", "gni", "patch", "diff"}
DOC_EXT = {"pdf", "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub", "rtf"}
SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY, path TEXT UNIQUE NOT NULL, name TEXT NOT NULL, dir TEXT NOT NULL, ext TEXT NOT NULL,
    size INTEGER NOT NULL, mtime REAL NOT NULL, gen INTEGER NOT NULL, has_text INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS files_ext ON files(ext);
CREATE INDEX IF NOT EXISTS files_mtime ON files(mtime);
CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
    name, dir, body, tokenize='unicode61 remove_diacritics 2', prefix='3');
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


def load_conf() -> dict:
    conf = dict(DEFAULT_CONF)
    if CONF_PATH.exists():
        conf.update(json.loads(CONF_PATH.read_text(encoding="utf-8-sig")))
    else:
        ensure_dir()
        CONF_PATH.write_text(json.dumps(conf, indent=2), encoding="utf-8")
    return conf


def ensure_dir() -> None:
    """Create the index folder readable only by this account (+ SYSTEM/Administrators). The permissions are
    applied once (marker file), also when the folder already existed, e.g. one chosen during install."""
    marker = INDEX_DIR / ".private"
    if marker.exists():
        return
    INDEX_DIR.mkdir(parents=True, exist_ok=True)
    user = os.environ.get("USERDOMAIN", "") + "\\" + os.environ.get("USERNAME", "")
    import subprocess
    r = subprocess.run(["icacls", str(INDEX_DIR), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F",
                        "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F"],
                       capture_output=True, creationflags=0x08000000)
    if r.returncode == 0:
        marker.write_text("permissions limited to this account, SYSTEM and Administrators\n", encoding="utf-8")


def connect(readonly: bool = False) -> sqlite3.Connection:
    ensure_dir()
    if readonly:
        db = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, check_same_thread=False, timeout=10)
    else:
        db = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30)
        db.executescript(SCHEMA)
        cols = [r[1] for r in db.execute("PRAGMA table_info(files)")]
        if "tried" not in cols:
            db.execute("ALTER TABLE files ADD COLUMN tried INTEGER NOT NULL DEFAULT 0")
        if "checked" not in cols:                          # integrity check done (integrity_checks)
            db.execute("ALTER TABLE files ADD COLUMN checked INTEGER NOT NULL DEFAULT 0")
            db.execute("ALTER TABLE files ADD COLUMN problem TEXT NOT NULL DEFAULT ''")   # "broken|why" / "suspect|why"
            db.commit()
        db.execute("CREATE INDEX IF NOT EXISTS files_name ON files(name COLLATE NOCASE)")   # finding other copies
        db.execute("CREATE INDEX IF NOT EXISTS files_problem ON files(problem) WHERE problem != ''")
    db.row_factory = sqlite3.Row
    return db


def fixed_drives() -> list[str]:
    out = []
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    for i, letter in enumerate(string.ascii_uppercase):
        if mask >> i & 1:
            root = f"{letter}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:      # DRIVE_FIXED
                out.append(root)
    return out


def excluded(path_lower: str, extra: list[str]) -> bool:
    rest = path_lower[2:] if len(path_lower) > 1 and path_lower[1] == ":" else path_lower
    if any(rest == d or rest.startswith(d + "\\") for d in SYSTEM_DIRS):
        return True
    if any(s in path_lower for s in SKIP_SUBPATHS):
        return True
    return any(path_lower == e or path_lower.startswith(e.rstrip("\\") + "\\") for e in extra)


# ------------------------------------------------------------------ text extraction

_TAGS = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")


def _xml_text(z: zipfile.ZipFile, names: list[str], limit: int) -> str:
    parts, total = [], 0
    for n in names:
        try:
            raw = z.read(n).decode("utf-8", "ignore")
        except KeyError:
            continue
        t = _WS.sub(" ", _TAGS.sub(" ", raw.replace("</w:p>", "\n").replace("</a:p>", "\n")))
        parts.append(t)
        total += len(t)
        if total > limit:
            break
    return " ".join(parts)


def _pdf_text(path: str, limit: int, pages: int) -> str:
    from pypdf import PdfReader
    r = PdfReader(path, strict=False)
    out = []
    for i, page in enumerate(r.pages):
        if i >= pages or sum(map(len, out)) > limit:
            break
        out.append(page.extract_text() or "")
    return _WS.sub(" ", " ".join(out))[:limit]


_pdf_pool = None
INDEX_PDF_PAGES, INDEX_PDF_CHARS, INDEX_PDF_TIMEOUT = 3, 8000, 10   # index: just enough to know what it is


def extract_pdf(path: str, limit: int = INDEX_PDF_CHARS, pages: int = INDEX_PDF_PAGES,
                timeout: float = INDEX_PDF_TIMEOUT) -> str:
    """pypdf can spin forever on malformed PDFs, so it runs in a worker process that gets killed
    after `timeout`; such files are indexed by name only. The index keeps only the first few pages;
    deeper reading happens on demand when a PDF turns out to be relevant (PcService.answer)."""
    global _pdf_pool, last_pdf_error
    import concurrent.futures as cf
    last_pdf_error = ""
    if _pdf_pool is None:
        _pdf_pool = cf.ProcessPoolExecutor(max_workers=1)
    try:
        return _pdf_pool.submit(_pdf_text, path, limit, pages).result(timeout=timeout)
    except cf.TimeoutError:
        last_pdf_error = "the PDF reader got stuck in it (malformed internal structure)"
        for p in list(getattr(_pdf_pool, "_processes", {}).values()):
            p.kill()
        _pdf_pool.shutdown(wait=False, cancel_futures=True)
        _pdf_pool = None
        return ""
    except Exception as e:
        if _pdf_pool is not None and getattr(_pdf_pool, "_broken", False):
            _pdf_pool = None
        elif type(e).__name__ in ("PdfReadError", "PdfStreamError", "EmptyFileError"):
            last_pdf_error = f"the PDF reader couldn't parse it ({str(e)[:120]})"
        return ""


last_pdf_error = ""


def extract(path: str, ext: str, size: int, conf: dict) -> str:
    limit = conf["max_chars"]
    try:
        if ext in TEXT_EXT:
            if size > conf["max_text_bytes"]:
                return ""
            with open(path, "rb") as f:
                raw = f.read(limit * 2)
            if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
                return raw.decode("utf-16", "ignore")[:limit]
            if b"\x00" in raw[:4096]:
                return ""                                  # binary despite the extension
            return raw.decode("utf-8", "ignore")[:limit]
        if ext not in DOC_EXT or size > conf["max_doc_bytes"]:
            return ""
        if ext == "pdf":
            return extract_pdf(path)
        if ext == "rtf":
            with open(path, "rb") as f:
                raw = f.read(limit * 3).decode("latin-1", "ignore")
            return _WS.sub(" ", re.sub(r"\\[a-z]+-?\d* ?|[{}]", " ", raw))[:limit]
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if ext == "docx":
                sel = [n for n in names if n.startswith("word/") and n.endswith(".xml")
                       and ("document" in n or "header" in n or "footer" in n or "footnotes" in n)]
            elif ext == "xlsx":
                sel = ["xl/sharedStrings.xml"] + [n for n in names if n.startswith("xl/worksheets/")][:20]
            elif ext == "pptx":
                sel = sorted(n for n in names if n.startswith("ppt/slides/slide") and n.endswith(".xml"))
            elif ext in ("odt", "ods", "odp"):
                sel = ["content.xml"]
            else:                                          # epub
                sel = [n for n in names if n.endswith((".xhtml", ".html", ".htm"))][:200]
            return _xml_text(z, sel, limit)[:limit]
    except Exception:
        return ""


# ------------------------------------------------------------------ scanning

def set_meta(db, k: str, v) -> None:
    db.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", (k, json.dumps(v)))


def get_meta(db, k: str, default=None):
    row = db.execute("SELECT v FROM meta WHERE k = ?", (k,)).fetchone()
    return json.loads(row["v"]) if row else default


def low_priority() -> None:
    # BELOW_NORMAL CPU priority (set by the launcher too). Not PROCESS_MODE_BACKGROUND: its "very low"
    # I/O priority throttled scanning to ~130 files/s even on an idle machine.
    try:
        k = ctypes.windll.kernel32
        k.SetPriorityClass(k.GetCurrentProcess(), 0x00004000)
    except Exception:
        pass


def scan() -> dict:
    ensure_dir()
    import msvcrt
    lockf = open(INDEX_DIR / "scan.lock", "a+")
    try:
        msvcrt.locking(lockf.fileno(), msvcrt.LK_NBLCK, 1)   # one scan at a time, even across agent restarts
    except OSError:
        return {"state": "already-running"}
    low_priority()
    conf = load_conf()
    db = connect()
    db.execute("PRAGMA synchronous=NORMAL")                 # WAL + NORMAL: safe, far fewer fsyncs
    db.execute("PRAGMA cache_size=-65536")                 # 64 MB page cache
    gen =int(get_meta(db, "gen", 0)) + 1
    roots = conf["roots"] or fixed_drives()
    skip_unknown = conf.get("unknown_ext", "name-only") == "skip"
    extra = [e.lower().rstrip("\\") for e in conf["exclude"]] + [str(INDEX_DIR).lower()]   # never index itself
    started = time.time()
    st = {"state": "scanning", "started": started, "seen": 0, "changed": 0, "root": "", "gen": gen}
    set_meta(db, "status", st)
    db.commit()
    batch = 0
    last_flush = time.time()
    for root in roots:
        st["root"] = root
        stack = [root]
        while stack:
            d = stack.pop()
            try:
                it = os.scandir(d)
            except OSError:
                continue
            with it:
                for e in it:
                    try:
                        name_l = e.name.lower()
                        if e.is_dir(follow_symlinks=False):
                            attrs = e.stat(follow_symlinks=False).st_file_attributes
                            if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                                continue                   # junctions/symlinks: avoid loops and duplicates
                            if name_l in SKIP_NAMES or excluded(e.path.lower(), extra):
                                continue
                            stack.append(e.path)
                            continue
                        if not e.is_file(follow_symlinks=False) or name_l in SKIP_FILES:
                            continue
                        s = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    ext = name_l.rsplit(".", 1)[-1] if "." in name_l else ""
                    if transient(name_l, ext, s.st_file_attributes) or (skip_unknown and ext not in KNOWN_EXT):
                        continue                           # temp files / partial downloads: never indexed
                    st["seen"] += 1
                    prev = db.execute("SELECT id, size, mtime FROM files WHERE path = ?", (e.path,)).fetchone()
                    if prev and prev[1] == s.st_size and abs(prev[2] - s.st_mtime) < 1:
                        db.execute("UPDATE files SET gen = ? WHERE id = ?", (gen, prev[0]))
                    else:
                        # Office/ZIP documents are checked before we open them; everything else that can be
                        # checked waits for the integrity pass so listing stays fast.
                        checked, problem = 0, ""
                        pre = by_attrs(ext, s.st_file_attributes)   # cloud-only / encrypted: never opened
                        if pre:
                            checked, problem = 1, pre
                        elif ext in DOC_EXT and ext != "pdf":
                            checked, problem = check_file(e.path, ext, s.st_size)
                        # PDFs are slow to read: name/size/date now, first-page text in the second pass.
                        # Unknown extensions are never opened (name/size/date only).
                        body = "" if ext == "pdf" or problem else (
                            extract(e.path, ext, s.st_size, conf) if (ext in TEXT_EXT or ext in DOC_EXT) else "")
                        if prev:
                            db.execute("DELETE FROM files_fts WHERE rowid = ?", (prev[0],))
                            db.execute("UPDATE files SET size=?, mtime=?, gen=?, has_text=?, tried=0, checked=?, "
                                       "problem=? WHERE id=?",
                                       (s.st_size, s.st_mtime, gen, int(bool(body)), checked, problem, prev[0]))
                            fid = prev[0]
                        else:
                            cur = db.execute("INSERT INTO files(path, name, dir, ext, size, mtime, gen, has_text, "
                                             "checked, problem) VALUES (?,?,?,?,?,?,?,?,?,?)",
                                             (e.path, e.name, d, ext, s.st_size, s.st_mtime, gen, int(bool(body)),
                                              checked, problem))
                            fid = cur.lastrowid
                        db.execute("INSERT INTO files_fts(rowid, name, dir, body) VALUES (?,?,?,?)",
                                   (fid, _clean(_split_name(e.name)), _clean(d), _clean(body)))
                        st["changed"] += 1
                    batch += 1
                    if batch >= 2000 or time.time() - last_flush > 15:   # progress visible while slow
                        set_meta(db, "status", st)
                        db.commit()
                        batch = 0
                        last_flush = time.time()
        # files under this root that weren't seen this pass are gone
        stale = [r[0] for r in db.execute("SELECT id FROM files WHERE path LIKE ? AND gen != ?", (root + "%", gen))]
        for i in range(0, len(stale), 500):
            chunk = stale[i:i + 500]
            q = ",".join("?" * len(chunk))
            db.execute(f"DELETE FROM files_fts WHERE rowid IN ({q})", chunk)
            db.execute(f"DELETE FROM files WHERE id IN ({q})", chunk)
        db.commit()
    # second pass: integrity-check files whose format we can test (before anything reads them further)
    st.update(state="checking-files", root="", checks_done=0,
              checks_total=pending_checks(db))
    set_meta(db, "status", st)
    db.commit()

    def progress(done: int, found: int) -> None:
        nonlocal last_flush
        st["checks_done"], st["problems"] = done, found
        if time.time() - last_flush > 15:
            set_meta(db, "status", st)
            db.commit()
            last_flush = time.time()
    check_pending(db, progress=progress)
    # third pass: the first pages of PDFs that are new or changed (files flagged broken are left alone)
    todo = db.execute("SELECT id, path, name, dir, size FROM files WHERE ext = 'pdf' AND tried = 0 "
                      "AND (problem = '' OR (problem LIKE 'suspect|%' AND problem NOT LIKE 'suspect|no recognisable%'))"
                      ).fetchall()
    st.update(state="reading-pdfs", root="", pdfs_total=len(todo), pdfs_done=0)
    set_meta(db, "status", st)
    db.commit()
    for r in todo:
        body = extract_pdf(r["path"]) if r["size"] <= conf["max_doc_bytes"] and os.path.exists(r["path"]) else ""
        if not body and last_pdf_error:
            db.execute("UPDATE files SET problem = ? WHERE id = ? AND problem = ''", ("suspect|" + last_pdf_error, r["id"]))
        db.execute("UPDATE files SET tried = 1, has_text = ? WHERE id = ?", (int(bool(body)), r["id"]))
        if body:
            db.execute("DELETE FROM files_fts WHERE rowid = ?", (r["id"],))
            db.execute("INSERT INTO files_fts(rowid, name, dir, body) VALUES (?,?,?,?)",
                       (r["id"], _clean(_split_name(r["name"])), _clean(r["dir"]), _clean(body)))
        st["pdfs_done"] += 1
        if time.time() - last_flush > 15:
            set_meta(db, "status", st)
            db.commit()
            last_flush = time.time()
    st.update(state="idle", finished=time.time(), root="")
    st["total"] = db.execute("SELECT COUNT(*) FROM files").fetchone()[0]
    st["with_text"] = db.execute("SELECT COUNT(*) FROM files WHERE has_text").fetchone()[0]
    set_meta(db, "status", st)
    set_meta(db, "gen", gen)
    db.commit()
    db.execute("PRAGMA optimize")
    db.close()
    return st


# Never indexed: temporary files and unfinished downloads (they vanish or get renamed anyway).
TEMP_EXT = {"tmp", "temp", "~tmp", "swp", "swo", "swx", "lck", "laccdb", "ldb", "$$$"}
PARTIAL_EXT = {"crdownload", "part", "partial", "download", "opdownload", "!ut", "!qb", "!bt", "aria2", "filepart",
               "dtapart", "xltd", "bc!", "fdmdownload", "dlpart", "downloading", "incomplete"}
# Name/size/date only, never opened or integrity-checked: encrypted containers, keys and password vaults.
ENC_EXT = {"gpg", "pgp", "aes", "enc", "encrypted", "locked", "crypt", "crypted", "axx", "kdbx", "kdb", "age", "c9r",
           "hc", "tc", "p7m", "cpt", "bfe", "vault", "1pif", "psafe3", "opvault", "keychain", "jks", "pfx", "p12",
           "ppk", "wallet"}
FILE_ATTRIBUTE_TEMPORARY, FILE_ATTRIBUTE_ENCRYPTED = 0x100, 0x4000
CLOUD_ONLY = 0x1000 | 0x40000 | 0x400000      # OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS (OneDrive etc.)
# "unknown_ext": "skip" in pcindex.json drops everything not in this list from the index entirely.
KNOWN_EXT = (TEXT_EXT | DOC_EXT | integ.CHECK_EXT | ENC_EXT | {
    "doc", "xls", "ppt", "pps", "ppsx", "vsdx", "one", "pub", "mobi", "azw", "azw3", "djvu", "cbr", "fb2", "pages",
    "numbers", "key", "odg", "wpd", "wps", "heic", "heif", "avif", "raw", "cr2", "cr3", "nef", "arw", "dng", "orf",
    "rw2", "svg", "ico", "kra", "xcf", "ai", "eps", "indd", "afphoto", "afdesign", "clip", "aseprite", "jxl",
    "avi", "wmv", "flv", "mpg", "mpeg", "ts", "m2ts", "mts", "vob", "aac", "wma", "aiff", "aif", "alac", "mid", "midi",
    "ape", "dsf", "iso", "img", "vhd", "vhdx", "vmdk", "vdi", "qcow2", "dmg", "wim", "esd", "tar", "tgz", "lz", "lzma",
    "cab", "cpio", "zpaq", "msu", "pkg", "deb", "rpm", "appimage", "lnk", "url", "torrent", "stl", "obj", "fbx",
    "step", "stp", "iges", "igs", "blend", "blend1", "dwg", "dxf", "skp", "f3d", "f3z", "sldprt", "sldasm", "3ds", "max",
    "c4d", "ma", "mb", "usd", "usdz", "gltf", "glb", "ply", "scad", "kicad_pcb", "kicad_sch", "kicad_pro", "brd", "sch",
    "ipynb", "db", "accdb", "mdb", "parquet", "feather", "h5", "hdf5", "npz", "npy", "pkl", "pt", "pth", "ckpt",
    "safetensors", "gguf", "onnx", "bin", "dat", "sav", "ttf", "otf", "woff", "woff2", "fon", "sln", "csproj",
    "vcxproj", "uproject", "unity", "prefab", "uasset", "pak", "flp", "als", "ptx", "logicx", "aup", "aup3", "mscz",
    "gpx", "kml", "shp", "geojson", "pst", "ost", "mbox", "reg", "inf", "sys", "cat", "ocx", "so", "dylib",
    "class", "wasm", "pyc", "xapk", "xpi", "crx", "bak", "old", "orig", "001", "002", "z01", "r00", "nzb",
    "par2", "sfv", "md5", "sha1", "sha256", "sig", "asc", "pem", "crt", "cer", "der", "csr", "pub", "dmp", "lock", ""})


def transient(name_l: str, ext: str, attrs: int) -> bool:
    """Temporary file or unfinished download: not worth indexing, reading or checking."""
    if attrs & FILE_ATTRIBUTE_TEMPORARY or ext in TEMP_EXT or ext in PARTIAL_EXT:
        return True
    if name_l.startswith(("~$", ".~lock.", "~wr", "._")):        # Office/LibreOffice lock files, macOS "._" stubs
        return True
    return name_l.startswith("~") and ext in {"doc", "docx", "xls", "xlsx", "ppt", "pptx", "dwl", "dwl2"}


def by_attrs(ext: str, attrs: int) -> str:
    """Problem marker decided from attributes/extension alone (no file read): '' if the file may be opened."""
    if attrs & CLOUD_ONLY:
        return "offline|stored only in the cloud (OneDrive placeholder): not downloaded to this PC"
    if attrs & FILE_ATTRIBUTE_ENCRYPTED:
        return "encrypted|encrypted with Windows EFS"
    if ext in ENC_EXT:
        return "encrypted|an encrypted container, key or password vault"
    return ""


def check_file(path: str, ext: str, size: int) -> tuple[int, str]:
    """(checked, problem) for the files table: problem is '' or 'severity|why'; severity is broken or suspect
    (damaged), encrypted (password-protected: never read) or offline (cloud-only placeholder: never read)."""
    try:
        pre = by_attrs(ext, os.stat(path).st_file_attributes)
    except OSError:
        return 0, ""
    if pre:
        return 1, pre
    try:
        res = integ.check(path, ext, size)
    except integ.Unchecked:
        return 0, ""                                     # in use right now: try again next pass
    except Exception as e:                               # a bug in a check must never stop the scan
        return 1, f"suspect|couldn't be checked ({type(e).__name__})"
    return 1, (f"{res[0]}|{res[1]}" if res else "")


_CHECK_SQL = f"checked = 0 AND ext IN ({','.join(repr(e) for e in sorted(integ.CHECK_EXT))})"


def pending_checks(db, path_prefixes: list[str] | None = None) -> int:
    w, a = _prefix_where(path_prefixes)
    return db.execute(f"SELECT COUNT(*) FROM files WHERE {_CHECK_SQL}{w}", a).fetchone()[0]


def _prefix_where(path_prefixes):
    if not path_prefixes:
        return "", []
    return " AND (" + " OR ".join("path LIKE ?" for _ in path_prefixes) + ")", [p + "%" for p in path_prefixes]


def check_pending(db, path_prefixes: list[str] | None = None, progress=None, cancel=lambda: False) -> int:
    """Integrity-check every indexed file not checked yet; returns how many problems were found."""
    w, a = _prefix_where(path_prefixes)
    last, done, found = 0, 0, 0
    while not cancel():
        rows = db.execute(f"SELECT id, path, ext, size FROM files WHERE {_CHECK_SQL}{w} AND id > ? ORDER BY id LIMIT 2000",
                          a + [last]).fetchall()
        if not rows:
            break
        for r in rows:
            last = r[0]
            if cancel():
                break
            if not os.path.exists(r[1]):
                continue
            checked, problem = check_file(r[1], r[2], r[3])
            if checked:
                db.execute("UPDATE files SET checked = 1, problem = ? WHERE id = ?", (problem, r[0]))
            found += bool(problem)
            done += 1
            if progress:
                progress(done, found)
        db.commit()
    db.commit()
    return found


def _clean(text: str) -> str:
    """Text extractors can return lone surrogates, which SQLite refuses to store."""
    return text.encode("utf-8", "replace").decode("utf-8") if text else text


def _split_name(name: str) -> str:
    """'TaxReturn_2024-final.pdf' -> also searchable as 'tax return 2024 final pdf'."""
    spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", name)
    return name + " " + re.sub(r"[_\-.]+", " ", spaced)


# ------------------------------------------------------------------ searching

def fts_terms(words: list[str], match_all: bool) -> str:
    terms = []
    for w in words:
        for t in re.findall(r"\w+", w.lower()):
            if len(t) > 1:
                terms.append(f'"{t}"*' if len(t) >= 3 else f'"{t}"')
    return (" AND " if match_all else " OR ").join(dict.fromkeys(terms))


def search(db, words: list[str], exts: list[str] | None = None, after: float | None = None,
           before: float | None = None, path_contains: str = "", limit: int = 60) -> list[dict]:
    out: list[dict] = []
    for match_all in (True, False):                    # every term first; fall back to any term
        fq = fts_terms(words, match_all)
        if not fq:
            break
        sql = ["SELECT f.id, f.path, f.name, f.dir, f.ext, f.size, f.mtime, f.has_text, f.problem,",
               "snippet(files_fts, 2, '[', ']', ' … ', 14) AS snip, bm25(files_fts, 8.0, 2.0, 1.0) AS score",
               "FROM files_fts JOIN files f ON f.id = files_fts.rowid WHERE files_fts MATCH ?"]
        args: list = [fq]
        if exts:
            sql.append(f"AND f.ext IN ({','.join('?' * len(exts))})")
            args += [e.lower().lstrip(".") for e in exts]
        if after:
            sql.append("AND f.mtime >= ?")
            args.append(after)
        if before:
            sql.append("AND f.mtime <= ?")
            args.append(before)
        if path_contains:
            sql.append("AND f.path LIKE ?")
            args.append(f"%{path_contains}%")
        sql.append("ORDER BY score LIMIT ?")
        args.append(limit)
        seen = {r["id"] for r in out}
        out += [dict(r) for r in db.execute(" ".join(sql), args) if r["id"] not in seen]
        if len(out) >= 10:
            break
    return out[:limit]


def filtered(db, exts: list[str] | None, after: float | None, before: float | None, path_contains: str = "",
             limit: int = 60) -> list[dict]:
    """No keywords: newest files matching type/date/folder filters."""
    where, args = ["1"], []
    if exts:
        where.append(f"ext IN ({','.join('?' * len(exts))})")
        args += [e.lower().lstrip(".") for e in exts]
    if after:
        where.append("mtime >= ?"); args.append(after)
    if before:
        where.append("mtime <= ?"); args.append(before)
    if path_contains:
        where.append("path LIKE ?"); args.append(f"%{path_contains}%")
    if len(where) == 1:
        return []
    rows = db.execute(f"SELECT id, path, name, dir, ext, size, mtime, has_text, problem, '' AS snip FROM files "
                      f"WHERE {' AND '.join(where)} ORDER BY mtime DESC LIMIT ?", args + [limit])
    return [dict(r) for r in rows]


def body_excerpt(db, fid: int, words: list[str], chars: int = 1500) -> str:
    row = db.execute("SELECT body FROM files_fts WHERE rowid = ?", (fid,)).fetchone()
    body = (row["body"] if row else "") or ""
    low = body.lower()
    pos = min((p for w in words for p in [low.find(w.lower())] if p >= 0), default=0)
    start = max(0, pos - chars // 3)
    return body[start:start + chars]


def scan_running() -> bool:
    """True while some process holds the scan lock (survives agent restarts)."""
    import msvcrt
    p = INDEX_DIR / "scan.lock"
    if not p.exists():
        return False
    try:
        with open(p, "a+") as f:
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        return False
    except OSError:
        return True


def status(db=None) -> dict:
    own = db is None
    if own:
        if not DB_PATH.exists():
            return {"state": "never-run"}
        db = connect(readonly=True)
    try:
        st = get_meta(db, "status", {"state": "never-run"})
    finally:
        if own:
            db.close()
    return st


def main(argv: list[str]) -> int:
    if argv[:1] == ["init"]:                       # used by the installer: folder, permissions, default config
        ensure_dir()
        load_conf()
        connect().close()
        print(str(INDEX_DIR))
    elif argv[:1] == ["scan"]:
        print(json.dumps(scan()))
    elif argv[:1] == ["search"] and len(argv) > 1:
        db = connect(readonly=True)
        for r in search(db, argv[1:])[:20]:
            print(f"{r['path']}  [{r['snip'][:100]}]")
    else:
        print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
