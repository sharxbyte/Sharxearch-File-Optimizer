"""Dependency checks and redirection for the file optimizer's moves.

Before a move:  what else points at this path, and would moving it break something?
  * shortcuts (.lnk) on the desktop, Start menu, taskbar, Send To, and anywhere in the My PC index
  * path values in the user's registry (HKCU\\Software, HKCU\\Environment: PATH, file associations, app settings)
  * program config files under AppData (ini/json/xml/cfg/...), and project / playlist / VM files on any drive
    that store absolute paths (Kdenlive, Shotcut, Reaper, OpenShot, Premiere, FCPXML, m3u/xspf, VirtualBox, VMware,
    VS Code workspaces, ...)
  * risks nothing can rewrite: the file belongs to a project (other files use relative paths), to an installed or
    portable program, or is a virtual machine disk
After the move: rewrite those references (old -> new), each one journalled so undo restores it, and optionally
leave a link at the old path (symlink for a file, junction for a folder) so any program still finds it.
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import re
import subprocess
import time
import winreg

log = logging.getLogger("sharxearch-files")
CREATE_NO_WINDOW = 0x08000000

PROJECT_MARKERS = {".git", ".hg", ".svn", "package.json", "pyproject.toml", "setup.py", "cargo.toml", "go.mod",
                   "pom.xml", "build.gradle", "build.gradle.kts", "cmakelists.txt", "meson.build", ".vscode", ".idea",
                   ".vs", "composer.json", "gemfile", "pubspec.yaml", "platformio.ini", "project.godot", "deno.json",
                   "angular.json", "tsconfig.json", "requirements.txt"}
PROJECT_EXT = {"sln", "csproj", "vcxproj", "fsproj", "vbproj", "uproject", "kicad_pro", "code-workspace", "pro",
               "prproj", "aep", "kdenlive", "mlt", "rpp", "als", "flp", "cpr", "logicx", "ptx", "aup", "aup3", "osp",
               "drp", "veg", "fcpxml", "sublime-project", "unity", "blend", "xcf", "psd"}
# files on data drives that store absolute paths we can rewrite as text (prproj: gzip-compressed XML)
REF_EXT = {"kdenlive", "mlt", "rpp", "osp", "fcpxml", "m3u", "m3u8", "pls", "xspf", "wpl", "cue", "code-workspace",
           "sublime-project", "vbox", "vmx", "prproj", "aup"}
APPDATA_EXT = {"ini", "cfg", "conf", "config", "json", "xml", "toml", "yaml", "yml", "vdf", "properties", "txt",
               "settings", "prefs", "plist", "lst"}
APPDATA_SKIP = {"cache", "code cache", "gpucache", "cachestorage", "service worker", "indexeddb", "blob_storage",
                "node_modules", "crashpad", "crash reports", "logs", "temp", "tmp", "packages", "local storage",
                "session storage", "webcache", "inetcache", "history", "dawncache", "grshadercache", "shadercache",
                "component_crx_cache", "extensions", "site-packages", "__pycache__", "microsoft"}
VM_EXT = {"vhd", "vhdx", "vmdk", "vdi", "qcow2", "avhdx"}
CLOUD_ONLY = 0x1000 | 0x40000 | 0x400000


def path_forms(p: str) -> list[str]:
    """How one Windows path can appear in a file: C:\\a\\b, C:/a/b, C:\\\\a\\\\b (JSON), file:///C:/a%20b."""
    fwd = p.replace("\\", "/")
    return [p, fwd, p.replace("\\", "\\\\"), "file:///" + fwd.replace(" ", "%20")]


def _pattern(old: str) -> re.Pattern:
    """Matches any form of `old` as a whole path or path prefix (not 'C:\\foo' inside 'C:\\foobar')."""
    alts = "|".join(re.escape(f) for f in sorted(set(path_forms(old)), key=len, reverse=True))
    return re.compile(f"(?:{alts})(?=$|[\\\\/\"'\\s,;:)\\]<>&|]|%5C|%2F)", re.I)


def rewrite_text(text: str, old: str, new: str) -> tuple[str, int]:
    olds, news = path_forms(old), path_forms(new)
    lut = {o.lower(): n for o, n in zip(olds, news)}
    n = 0

    def sub(m):
        nonlocal n
        n += 1
        return lut.get(m.group(0).lower(), new)
    return _pattern(old).sub(sub, text), n


def _contains(text_l: str, old: str) -> bool:
    return any(f.lower() in text_l for f in path_forms(old)) and bool(_pattern(old).search(text_l))


# ------------------------------------------------------------------ shortcuts

def _shell_link():
    import pythoncom
    from win32com.shell import shell
    link = pythoncom.CoCreateInstance(shell.CLSID_ShellLink, None, pythoncom.CLSCTX_INPROC_SERVER, shell.IID_IShellLink)
    return link, link.QueryInterface(pythoncom.IID_IPersistFile)


def read_lnk(path: str) -> dict | None:
    try:
        link, pf = _shell_link()
        pf.Load(path)
        icon = link.GetIconLocation()
        return {"target": link.GetPath(0)[0] or "", "args": link.GetArguments() or "",
                "workdir": link.GetWorkingDirectory() or "", "icon": icon[0] or "", "icon_idx": icon[1]}
    except Exception:
        return None


def write_lnk(path: str, fields: dict) -> None:
    """IShellLink + IPersistFile keeps everything else in the shortcut (app id, run-as-admin flag, hotkey)."""
    link, pf = _shell_link()
    pf.Load(path)
    link.SetPath(fields["target"])
    link.SetArguments(fields["args"])
    link.SetWorkingDirectory(fields["workdir"])
    link.SetIconLocation(fields["icon"], int(fields.get("icon_idx") or 0))
    pf.Save(path, 0)


def shortcut_roots() -> list[str]:
    env = os.environ
    roots = [os.path.join(env.get("APPDATA", ""), r"Microsoft\Windows\Start Menu"),
             os.path.join(env.get("APPDATA", ""), r"Microsoft\Internet Explorer\Quick Launch"),
             os.path.join(env.get("APPDATA", ""), r"Microsoft\Windows\SendTo"),
             os.path.join(env.get("PUBLIC", r"C:\Users\Public"), "Desktop"),
             os.path.join(env.get("PROGRAMDATA", r"C:\ProgramData"), r"Microsoft\Windows\Start Menu")]
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
            roots.insert(0, os.path.expandvars(winreg.QueryValueEx(k, "Desktop")[0]))
    except OSError:
        roots.insert(0, os.path.join(env.get("USERPROFILE", ""), "Desktop"))
    return [r for r in roots if r and os.path.isdir(r)]


# ------------------------------------------------------------------ registry

_REG_SKIP = ("software\\classes\\local settings", "software\\microsoft\\windows\\shell\\bags",
             "software\\microsoft\\windows\\shell\\bagmru", "software\\microsoft\\windows\\currentversion\\cloudstore",
             "software\\microsoft\\windows\\currentversion\\explorer\\recentdocs",
             "software\\microsoft\\windows\\currentversion\\explorer\\userassist",
             "software\\microsoft\\windows nt\\currentversion\\appcompatflags\\compatibility assistant",
             "software\\microsoft\\windows\\currentversion\\explorer\\featureusage")


def registry_paths(budget_s: float = 60) -> list[tuple]:
    """(subkey, value name, type, data) for every HKCU string value that contains a drive path."""
    out, t0 = [], time.time()

    def walk(sub: str) -> None:
        if time.time() - t0 > budget_s or sub.lower().startswith(_REG_SKIP):
            return
        try:
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_READ)
        except OSError:
            return
        with k:
            i = 0
            while True:
                try:
                    name, val, typ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                if typ in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) and isinstance(val, str) and ":" in val:
                    if re.search(r"[a-zA-Z]:[\\/]", val):
                        out.append((sub, name, typ, val))
                elif typ == winreg.REG_MULTI_SZ and val and any(re.search(r"[a-zA-Z]:[\\/]", v or "") for v in val):
                    out.append((sub, name, typ, val))
            j = 0
            while True:
                try:
                    child = winreg.EnumKey(k, j)
                except OSError:
                    break
                j += 1
                walk(f"{sub}\\{child}")
    walk("Software")
    walk("Environment")
    return out


def reg_get(sub: str, name: str):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_READ) as k:
        return winreg.QueryValueEx(k, name)


def reg_set(sub: str, name: str, typ: int, val) -> None:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, typ, val)


# ------------------------------------------------------------------ programs

_progs_cache: tuple[float, list] | None = None


def installed_programs() -> list[dict]:
    """Uninstall entries from HKLM (64/32-bit) and HKCU."""
    global _progs_cache
    if _progs_cache and time.time() - _progs_cache[0] < 600:
        return _progs_cache[1]
    out, seen = [], set()
    for hive, base in ((winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                       (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                       (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall")):
        try:
            root = winreg.OpenKey(hive, base)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub) as k:
                        def v(n):
                            try:
                                return winreg.QueryValueEx(k, n)[0]
                            except OSError:
                                return None
                        name = v("DisplayName")
                        if not name or v("SystemComponent") == 1 or v("ParentKeyName") or v("ReleaseType"):
                            continue
                        key = (str(name).lower(), str(v("DisplayVersion") or ""))
                        if key in seen:
                            continue
                        seen.add(key)
                        loc = str(v("InstallLocation") or "").strip().strip('"').rstrip("\\")
                        out.append({"name": str(name), "version": str(v("DisplayVersion") or ""),
                                    "publisher": str(v("Publisher") or ""), "location": loc, "key": sub,
                                    "uninstall": str(v("UninstallString") or ""),
                                    "installed": str(v("InstallDate") or "")})
                except OSError:
                    continue
    _progs_cache = (time.time(), out)
    return out


# ------------------------------------------------------------------ reference cache

_PATH_RE = re.compile(r"(?:file:///)?[A-Za-z]:(?:\\\\|\\|/)[^\"'<>|*?\r\n\t]*", re.I)
_DELIM = set(" ,;\"')]}&|<>")


def _read_text(p: str) -> str:
    raw = open(p, "rb").read()
    if p.lower().endswith(".prproj"):
        raw = gzip.decompress(raw)
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "ignore")
    return raw.decode("utf-8", "ignore")


def extract_paths(text: str) -> list[str]:
    """Every drive path mentioned in a file, normalised (lower case, single backslashes)."""
    from urllib.parse import unquote
    out = set()
    for m in _PATH_RE.finditer(text):
        p = m.group(0)
        if p[:8].lower() == "file:///":
            p = unquote(p[8:])
        out.add(p.replace("\\\\", "\\").replace("/", "\\").lower().rstrip(" ,;)]}"))
        if len(out) >= 2000:
            break
    return sorted(out)


class RefCache:
    """Drive paths mentioned by settings/project files, kept in SQLite and refreshed only for files whose
    size or date changed, so finding what points at a path doesn't mean re-reading thousands of files."""

    def __init__(self, path: str):
        import sqlite3
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path, timeout=30, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS refs (file TEXT PRIMARY KEY, mtime REAL, size INTEGER, paths TEXT)")
        self.buckets: dict[str, list[tuple[str, str]]] = {}

    @staticmethod
    def _key(p: str) -> str:
        parts = p.split("\\", 2)
        return parts[0] + "\\" + (parts[1] if len(parts) > 1 else "")

    def refresh(self, files: list[tuple[str, float, int]], msg=lambda m: None) -> None:
        known = {r[0]: (r[1], r[2]) for r in self.db.execute("SELECT file, mtime, size FROM refs")}
        todo = [(p, m, s) for p, m, s in files if known.get(p) != (m, s)]
        for i, (p, m, s) in enumerate(todo):
            if i % 500 == 0:
                msg(f"reading program settings ({i:,} of {len(todo):,} new or changed files; later runs are quick)")
            try:
                paths = extract_paths(_read_text(p))
            except Exception:
                paths = []
            self.db.execute("INSERT OR REPLACE INTO refs VALUES (?,?,?,?)", (p, m, s, "\n".join(paths)))
            if i % 2000 == 1999:
                self.db.commit()
        current = {p for p, _, _ in files}
        self.db.executemany("DELETE FROM refs WHERE file = ?", [(f,) for f in known if f not in current])
        self.db.commit()
        self.buckets = {}
        for f, paths in self.db.execute("SELECT file, paths FROM refs WHERE paths != ''"):
            for p in paths.split("\n"):
                self.buckets.setdefault(self._key(p), []).append((f, p))

    def update_one(self, f: str) -> None:
        try:
            st = os.stat(f)
            paths = extract_paths(_read_text(f))
        except Exception:
            return
        self.db.execute("INSERT OR REPLACE INTO refs VALUES (?,?,?,?)", (f, st.st_mtime, st.st_size, "\n".join(paths)))
        self.db.commit()
        for k in list(self.buckets):
            self.buckets[k] = [(ff, p) for ff, p in self.buckets[k] if ff != f]
        for p in paths:
            self.buckets.setdefault(self._key(p), []).append((f, p))

    def find(self, old: str) -> list[str]:
        low = old.lower().rstrip("\\")
        hits = []
        for f, p in self.buckets.get(self._key(low), []):
            if p == low or (p.startswith(low) and (p[len(low)] == "\\" or p[len(low)] in _DELIM)):
                hits.append(f)
        return list(dict.fromkeys(hits))


# ------------------------------------------------------------------ scanner

class Scanner:
    """Built once per job: gathers everything that could reference the paths being moved, in one pass."""

    def __init__(self, ix=None, message=lambda m: None):
        self.ix, self.msg = ix, message
        self.lnks: list[tuple[str, dict]] | None = None
        self.reg: list[tuple] | None = None
        self.cache: RefCache | None = None
        self._dir_cache: dict[str, set] = {}

    # --- gathering (lazy, once per job)
    def _gather(self) -> None:
        if self.lnks is not None:
            return
        import pythoncom
        pythoncom.CoInitialize()
        self.msg("reading shortcuts")
        paths, files = [], []
        for root in shortcut_roots():
            for a, dirs, names in os.walk(root):
                paths += [os.path.join(a, n) for n in names if n.lower().endswith(".lnk")]
        if self.ix is not None:
            try:
                db = self.ix.connect(readonly=True)
                paths += [r[0] for r in db.execute("SELECT path FROM files WHERE ext = 'lnk' LIMIT 20000")]
                files = [(r[0], r[1], r[2]) for r in db.execute(
                    f"SELECT path, mtime, size FROM files WHERE ext IN ({','.join('?' * len(REF_EXT))}) "
                    "AND size < 50000000", sorted(REF_EXT))]
                db.close()
            except Exception as e:
                log.warning("deps: index unavailable: %s", e)
        self.lnks = [(p, d) for p in dict.fromkeys(paths) for d in [read_lnk(p)] if d]
        self.msg("reading registry paths")
        self.reg = registry_paths()
        self.msg("listing program settings in AppData")
        for base in (os.environ.get("APPDATA"), os.environ.get("LOCALAPPDATA")):
            if not base:
                continue
            for a, dirs, names in os.walk(base):
                dirs[:] = [d for d in dirs if d.lower() not in APPDATA_SKIP]
                for n in names:
                    if n.rsplit(".", 1)[-1].lower() in APPDATA_EXT:
                        p = os.path.join(a, n)
                        try:
                            st = os.stat(p)
                        except OSError:
                            continue
                        if st.st_size < 2_000_000 and not st.st_file_attributes & CLOUD_ONLY:
                            files.append((p, st.st_mtime, st.st_size))
        db_dir = (os.path.join(str(self.ix.INDEX_DIR), "optimizer") if self.ix is not None
                  else os.path.join(os.environ.get("TEMP", "."), "sharxearch-deps"))
        self.cache = RefCache(os.path.join(db_dir, "refs.sqlite3"))
        self.cache.refresh(files, self.msg)

    def add_files(self, paths: list[str]) -> None:
        """Also consider these files (tests, or callers that know of extra config files)."""
        self._gather()
        for p in paths:
            self.cache.update_one(p)

    # --- queries
    def refs(self, old: str) -> dict:
        """Everything that points at `old` (a file, or a folder and anything under it)."""
        self._gather()
        pat = _pattern(old)
        lnks = [p for p, d in self.lnks if any(pat.search(d[k] or "") for k in ("target", "args", "workdir", "icon"))]
        reg = [(s, n) for s, n, t, v in self.reg
               if any(pat.search(x or "") for x in (v if isinstance(v, list) else [v]))]
        files = [p for p in self.cache.find(old) if not p.lower().startswith(old.lower() + "\\")]
        return {"shortcuts": lnks, "registry": [f"HKCU\\{s} : {n or '(default)'}" for s, n in reg],
                "files": files, "_reg": reg}

    def _listdir(self, d: str) -> set:
        if d not in self._dir_cache:
            try:
                self._dir_cache[d] = {n.lower() for n in os.listdir(d)}
            except OSError:
                self._dir_cache[d] = set()
        return self._dir_cache[d]

    def project_root(self, path: str) -> str | None:
        d = os.path.dirname(path)
        for _ in range(8):
            if len(d) <= 3:
                return None
            names = self._listdir(d)
            if names & PROJECT_MARKERS or any(n.rsplit(".", 1)[-1] in PROJECT_EXT for n in names if "." in n
                                              and os.path.join(d, n).lower() != path.lower()):
                return d
            d = os.path.dirname(d)
        return None

    def program_of(self, path: str) -> str | None:
        low = path.lower()
        for p in installed_programs():
            loc = p["location"].lower()
            if len(loc) > 3 and low.startswith(loc + "\\"):
                return f"{p['name']} (installed at {p['location']})"
        d = os.path.dirname(path)
        names = self._listdir(d)
        exes = [n for n in names if n.endswith(".exe")]
        dlls = sum(n.endswith(".dll") for n in names)
        if exes and dlls >= 3:
            return f"a program folder ({exes[0]} with {dlls} DLLs)"
        return None

    def assess(self, path: str, is_dir: bool = False, dest_root: str | None = None) -> dict:
        """Risks + references for moving `path`. `link` = leave a link at the old path by default."""
        r = self.refs(path)
        risks = []
        proj = None if is_dir else self.project_root(path)
        if proj and not (dest_root and dest_root.lower().startswith(proj.lower() + "\\")):
            risks.append(f"part of the project in {proj}: its files refer to each other by relative path")
        prog = self.program_of(path if not is_dir else os.path.join(path, "x"))
        if prog:
            risks.append(f"belongs to {prog}: the program expects it here")
        ext = path.rsplit(".", 1)[-1].lower() if "." in os.path.basename(path) else ""
        if ext in VM_EXT:
            risks.append("virtual machine disk: shut the VM down first; its settings are updated if they're text "
                         "(VirtualBox, VMware) but Hyper-V/WSL keep their own records")
        n_refs = len(r["shortcuts"]) + len(r["registry"]) + len(r["files"])
        return {"risks": risks, "shortcuts": r["shortcuts"][:20], "registry": r["registry"][:20],
                "files": r["files"][:20], "refs": n_refs, "link": bool(risks),
                "safe": not risks}

    # --- redirect after a move
    def redirect(self, old: str, new: str, journal, backup_dir: str) -> dict:
        """Rewrite every reference old -> new. journal(op, src, dst, note_dict) records each for undo."""
        r = self.refs(old)
        done = {"shortcuts": 0, "registry": 0, "files": 0, "failed": []}
        for p in r["shortcuts"]:
            try:
                before = read_lnk(p)
                after = {k: (rewrite_text(v, old, new)[0] if isinstance(v, str) else v) for k, v in before.items()}
                if after != before:
                    write_lnk(p, after)
                    journal("lnkset", p, "", {"before": before})
                    done["shortcuts"] += 1
                    for i, (lp, d) in enumerate(self.lnks):
                        if lp == p:
                            self.lnks[i] = (lp, after)
            except Exception as e:
                done["failed"].append(f"shortcut {p}: {e}")
        for sub, name in r["_reg"]:
            try:
                val, typ = reg_get(sub, name)
                if isinstance(val, list):
                    newval = [rewrite_text(x, old, new)[0] for x in val]
                else:
                    newval = rewrite_text(val, old, new)[0]
                if newval != val:
                    reg_set(sub, name, typ, newval)
                    journal("regset", f"HKCU\\{sub}", name, {"sub": sub, "name": name, "type": typ, "before": val})
                    done["registry"] += 1
                    self.reg = [(s, n, t, newval if (s, n) == (sub, name) else v) for s, n, t, v in self.reg]
            except OSError as e:
                done["failed"].append(f"registry HKCU\\{sub}\\{name}: {e}")
        for p in r["files"]:
            try:
                raw = open(p, "rb").read()
                gz = p.lower().endswith(".prproj")
                data = gzip.decompress(raw) if gz else raw
                enc = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
                text = data.decode(enc, "surrogateescape" if enc == "utf-8" else "strict")
                newtext, n = rewrite_text(text, old, new)
                if n:
                    os.makedirs(backup_dir, exist_ok=True)
                    bak = os.path.join(backup_dir, f"{int(time.time() * 1000)}-{os.path.basename(p)}")
                    with open(bak, "wb") as f:
                        f.write(raw)
                    out = newtext.encode(enc, "surrogateescape" if enc == "utf-8" else "strict")
                    with open(p, "wb") as f:
                        f.write(gzip.compress(out) if gz else out)
                    journal("fileedit", p, bak, {"mtime": os.path.getmtime(p), "count": n})
                    done["files"] += 1
                    self.cache.update_one(p)
            except Exception as e:
                done["failed"].append(f"file {p}: {e}")
        return done


def make_link(old: str, new: str, is_dir: bool) -> str:
    """Leave a pointer at the old location. Folder: junction (no admin needed). File: symlink (Developer Mode),
    or a hard link when it's still on the same volume."""
    if is_dir:
        r = subprocess.run(["cmd", "/c", "mklink", "/J", old, new], capture_output=True, text=True,
                           creationflags=CREATE_NO_WINDOW)
        if r.returncode:
            raise OSError(r.stdout.strip() or r.stderr.strip())
        return "junction"
    try:
        os.symlink(new, old)
        return "symlink"
    except OSError:
        if old[:2].upper() == new[:2].upper():
            os.link(new, old)
            return "hardlink"
        raise


def remove_link(path: str) -> None:
    if not os.path.lexists(path):
        return
    st = os.lstat(path)
    if st.st_file_attributes & 0x400:                    # reparse point: symlink or junction
        if os.path.isdir(path):
            os.rmdir(path)
        else:
            os.unlink(path)
    elif st.st_nlink > 1:                                # hard link: the other name still holds the data
        os.unlink(path)
    else:
        raise OSError(f"{path} is a real file now, not our link; left alone")


def undo_entry(op: str, src: str, dst: str, note: dict) -> None:
    """Reverse one redirect journal entry."""
    if op == "lnkset":
        write_lnk(src, note["before"])
    elif op == "regset":
        if note["before"] is None:                       # the value didn't exist before: remove it again
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, note["sub"], 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, note["name"])
        else:
            reg_set(note["sub"], note["name"], note["type"], note["before"])
    elif op == "fileedit":
        if abs(os.path.getmtime(src) - note.get("mtime", 0)) > 2:
            raise RuntimeError(f"{src} changed since it was edited; restore it by hand from {dst}")
        with open(dst, "rb") as f:
            data = f.read()
        with open(src, "wb") as f:
            f.write(data)
    elif op == "link":
        remove_link(src)
