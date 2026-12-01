"""File Optimizer: installers, installed programs, old Windows installs, user-profile merges, and keeping the
known folders (Desktop, Documents, ...) local instead of in OneDrive.

Mixed into optimizer.Optimizer, so every change uses the same journal and undo, except deleting old
Windows system folders, which is final. That step needs ownership plus admin rights and always goes through a
UAC prompt you approve at the PC. Nothing runs elevated in the background.
"""
from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import shutil
import subprocess
import time
import winreg
import zipfile
from collections import defaultdict

import move_dependencies as deps

log = logging.getLogger("sharxearch-files")
CREATE_NO_WINDOW = 0x08000000

INSTALLER_EXT = {"exe", "msi", "msix", "msixbundle", "appx", "appxbundle"}
# what an installer's name, product or description says (arch tags, "update", "runtime" don't: those are programs)
INSTALLER_WORDS = re.compile(r"setup|install|redist|bootstrapper|package launcher|whql|\bdch\b|\bsfx\b|"
                             r"self[- ]extract|driver", re.I)
UNINSTALLER = re.compile(r"^unins\d*\.|uninstall|^uninst\.", re.I)
# installers built with a generic packer report the packer's name as their product: group these by file name
GENERIC_PRODUCT = re.compile(r"^(7-?zip|winrar|setup/uninstall|setup|installer|store installer|nsis|nullsoft|inno setup|"
                             r"installshield|self[- ]extract\w*|bootstrapper|wix|advanced installer|install application|"
                             r"sfx|google installer|google update|bravesoftware update|microsoft edge update|"
                             r"\w+ update setup)\b", re.I)
GENERIC_COMPANY = re.compile(r"igor pavlov|win\.rar|alexander roshal|nullsoft|jordan russell|flexera|caphyon", re.I)
INSTALLER_DIRS = re.compile(r"\\(downloads?|installers?|setups?|drivers?|software|programs to install|isos?)\\", re.I)
STOPWORDS = {"setup", "installer", "install", "x64", "x86", "win64", "win32", "amd64", "arm64", "bit", "web", "offline",
             "full", "release", "final", "windows", "win", "online", "stable", "latest", "update", "msi", "exe", "en",
             "us", "enu", "multi", "lang", "the", "for", "and", "version", "edition", "package", "pkg", "free", "desktop",
             "international", "whql", "dch", "beta", "rc", "build", "client", "app", "application", "inc", "corp",
             "corporation", "ltd", "llc", "gmbh", "co", "company", "limited", "software", "technologies", "tm", "of"}


def _norm(s: str) -> str:
    s = (s or "").lower()
    # years name different products ("Visual C++ 2005" vs "2015-2022", "Office 2019"): keep them as words
    years = re.findall(r"\b(?:19|20)\d{2}(?:-(?:19|20)\d{2})?\b", re.sub(r"\d+(?:\.\d+){1,}", " ", s))
    s = re.sub(r"\(.*?\)|\[.*?\]", " ", s)
    s = re.sub(r"v?\d+([._-]\d+)*[a-z]?\b", " ", s)
    words = [w for w in re.findall(r"[a-z][a-z+#]*", s) if w not in STOPWORDS and len(w) > 1]
    return " ".join(words + ["y" + y for y in years])


def _words(s: str) -> set:
    return set(_norm(s).split())


def _similar(a: str, b: str) -> float:
    wa, wb = _words(a), _words(b)
    return len(wa & wb) / len(wa | wb) if wa and wb else 0.0


def vtuple(s) -> tuple:
    if isinstance(s, tuple):
        return s
    nums = re.findall(r"\d+", str(s or ""))
    return tuple(int(n) for n in nums[:4]) if nums else ()


def vcmp(a, b) -> int:
    a, b = vtuple(a), vtuple(b)
    if not a or not b:
        return 0
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


# ------------------------------------------------------------------ installer metadata

def exe_meta(path: str) -> dict:
    try:
        import win32api
        out = {}
        try:
            langs = win32api.GetFileVersionInfo(path, r"\VarFileInfo\Translation") or [(0x409, 1200)]
        except Exception:
            langs = [(0x409, 1200), (0x409, 1252)]
        for lang, cp in langs[:2]:
            for k in ("ProductName", "CompanyName", "FileDescription", "ProductVersion", "FileVersion", "Comments"):
                if k in out:
                    continue
                try:
                    v = win32api.GetFileVersionInfo(path, f"\\StringFileInfo\\{lang:04X}{cp:04X}\\{k}")
                except Exception:
                    v = None
                if v and str(v).strip():
                    out[k] = str(v).strip()
        try:
            fi = win32api.GetFileVersionInfo(path, "\\")
            ms, ls = fi["ProductVersionMS"], fi["ProductVersionLS"]
            if ms or ls:
                out["fixed"] = f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
        except Exception:
            pass
        return out
    except Exception:
        return {}


def msi_meta(path: str) -> dict:
    """Product name / maker / version from an .msi. Uses Windows Installer's own COM object (works on every
    Python version; msilib was removed in Python 3.13), falling back to msilib where it still exists."""
    props = {}
    try:
        import pythoncom
        import win32com.client
        pythoncom.CoInitialize()
        db = win32com.client.Dispatch("WindowsInstaller.Installer").OpenDatabase(path, 0)   # 0 = read-only
        view = db.OpenView("SELECT `Property`, `Value` FROM `Property`")
        view.Execute(None)
        while True:
            rec = view.Fetch()
            if rec is None:
                break
            o = rec._oleobj_                                    # StringData is a parameterised property
            dispid = o.GetIDsOfNames("StringData")
            get = lambda n: o.Invoke(dispid, 0, pythoncom.DISPATCH_PROPERTYGET, True, n)
            props[get(1)] = get(2)
        view.Close()
    except Exception:
        try:
            import msilib
            db = msilib.OpenDatabase(path, msilib.MSIDBOPEN_READONLY)
            v = db.OpenView("SELECT `Property`, `Value` FROM `Property`")
            v.Execute(None)
            while True:
                try:
                    rec = v.Fetch()
                except Exception:
                    break
                if rec is None:
                    break
                props[rec.GetString(1)] = rec.GetString(2)
            v.Close()
        except Exception:
            return {}
    return {"ProductName": props.get("ProductName", ""), "CompanyName": props.get("Manufacturer", ""),
            "ProductVersion": props.get("ProductVersion", "")}


def msix_meta(path: str) -> dict:
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            m = "AppxManifest.xml" if "AppxManifest.xml" in names else "AppxMetadata/AppxBundleManifest.xml"
            xml = z.read(m).decode("utf-8", "ignore")
        ident = re.search(r"<Identity[^>]*>", xml)
        get = lambda a, s: (re.search(fr'{a}="([^"]*)"', s or "") or [None, ""])[1]
        disp = re.search(r"<DisplayName>([^<]+)</DisplayName>", xml)
        pub = re.search(r"<PublisherDisplayName>([^<]+)</PublisherDisplayName>", xml)
        return {"ProductName": disp.group(1) if disp else get("Name", ident.group(0) if ident else ""),
                "CompanyName": pub.group(1) if pub else "", "ProductVersion": get("Version", ident.group(0) if ident else "")}
    except Exception:
        return {}


def installer_meta(path: str, ext: str) -> dict:
    return msi_meta(path) if ext == "msi" else msix_meta(path) if ext in ("msix", "msixbundle", "appx", "appxbundle") \
        else exe_meta(path)


# ------------------------------------------------------------------ hardware

_hw_cache = None


def hardware() -> dict:
    global _hw_cache
    if _hw_cache:
        return _hw_cache
    ps = ("Get-CimInstance Win32_VideoController | % { 'GPU|' + $_.AdapterCompatibility + '|' + $_.Name }; "
          "Get-CimInstance Win32_Processor | % { 'CPU|' + $_.Manufacturer + '|' + $_.Name }")
    gpus, cpu = [], ""
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60,
                             creationflags=CREATE_NO_WINDOW).stdout
        for line in out.splitlines():
            kind, _, rest = line.partition("|")
            if kind == "GPU" and not re.search(r"virtual|basic display|remote|parsec|meta inc|indirect|dummy", rest, re.I):
                gpus.append(rest.replace("|", " "))
            elif kind == "CPU":
                cpu = rest.replace("|", " ")
    except Exception as e:
        log.warning("hardware query failed: %s", e)
    _hw_cache = {"gpus": gpus, "cpu": cpu, "gpu_vendors": sorted({v for g in gpus for v in [vendor_of(g)] if v}),
                 "cpu_vendor": vendor_of(cpu)}
    return _hw_cache


def vendor_of(text: str) -> str | None:
    t = (text or "").lower()
    if "nvidia" in t or "geforce" in t:
        return "nvidia"
    if re.search(r"advanced micro devices|authenticamd|\bamd\b|radeon|ati technologies|ryzen|adrenalin", t):
        return "amd"
    if re.search(r"\bintel\b|genuineintel", t):
        return "intel"
    return None


def hardware_bound(text: str, company: str) -> tuple[str, str] | None:
    """(vendor, 'gpu'|'cpu') for driver/utility installers that only make sense with that vendor's hardware."""
    v = vendor_of(company) or vendor_of(text)
    t = text.lower()
    if v == "nvidia":
        return v, "gpu"                                  # drivers, GeForce Experience, NVIDIA App, Broadcast, CUDA
    if v == "amd":
        if re.search(r"chipset|ryzen", t):
            return v, "cpu"
        if re.search(r"radeon|adrenalin|graphics|amd software|whql|display|driver", t):
            return v, "gpu"
    if v == "intel":
        if re.search(r"graphics|\barc\b|iris|uhd|display", t):
            return v, "gpu"
        if re.search(r"chipset|management engine|rapid storage", t):
            return v, "cpu"
    return None


# ------------------------------------------------------------------ winget

def winget_exe() -> str | None:
    return shutil.which("winget") or next((p for p in [os.path.expandvars(
        r"%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe")] if os.path.exists(p)), None)


def winget_rows(args: list[str], timeout: int = 240) -> list[dict]:
    exe = winget_exe()
    if not exe:
        raise RuntimeError("winget isn't installed (App Installer from the Microsoft Store)")
    r = subprocess.run([exe, *args, "--accept-source-agreements", "--disable-interactivity"], capture_output=True,
                       timeout=timeout, creationflags=CREATE_NO_WINDOW)
    lines = re.split(r"\r\n|\n|\r", r.stdout.decode("utf-8", "replace"))
    rows, starts, names = [], None, None
    for line in lines:
        if re.match(r"^\s*Name\s+Id\s+Version", line):
            starts = [m.start() for m in re.finditer(r"\S+", line)]
            names = line.split()
            continue
        if not starts or not line.strip() or set(line.strip()) <= set("-"):
            continue
        vals = [line[starts[i]:(starts[i + 1] if i + 1 < len(starts) else None)].strip() for i in range(len(starts))]
        row = dict(zip(names, vals))
        if row.get("Name") and row.get("Id") and " " not in row["Id"] and row.get("Version"):
            rows.append(row)
    return rows


# ------------------------------------------------------------------ known folders / OneDrive

USF = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
SF = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"
KNOWN = {  # name -> (User Shell Folders value, extra GUID values that mirror it)
    "Desktop": ("Desktop", ["{754AC886-DF64-4CBA-86B5-F7FBF4FBCEF5}"]),
    "Documents": ("Personal", ["{F42EE2D3-909F-4907-8871-4C22FC0BF756}"]),
    "Downloads": ("{374DE290-123F-4565-9164-39C4925E467B}", ["{7D83EE9B-2244-4E70-B1F5-5393042AF1E4}"]),
    "Pictures": ("My Pictures", ["{0DDD015D-B06C-45D5-8C4C-F59713854639}"]),
    "Music": ("My Music", ["{A0C69A99-21C8-4671-8703-7934162FCF1D}"]),
    "Videos": ("My Video", ["{35286A68-3C57-41A1-BBB1-0EAE73D76C95}"]),
}


def onedrive_roots() -> list[str]:
    roots = {os.environ[k].rstrip("\\") for k in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial")
             if os.environ.get(k)}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\OneDrive\Accounts") as acc:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(acc, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(acc, sub) as k:
                        roots.add(str(winreg.QueryValueEx(k, "UserFolder")[0]).rstrip("\\"))
                except OSError:
                    pass
    except OSError:
        pass
    prof = os.environ.get("USERPROFILE", "")
    try:
        roots |= {os.path.join(prof, n) for n in os.listdir(prof)
                  if n.lower().startswith("onedrive") and os.path.isdir(os.path.join(prof, n))}
    except OSError:
        pass
    return sorted(r for r in roots if r)


def in_onedrive(path: str, roots: list[str] | None = None) -> bool:
    low = path.lower().rstrip("\\")
    return any(low == r.lower() or low.startswith(r.lower() + "\\") for r in (roots or onedrive_roots()))


def onedrive_state() -> dict:
    installed = any(os.path.exists(os.path.expandvars(p)) for p in (
        r"%LOCALAPPDATA%\Microsoft\OneDrive\OneDrive.exe", r"%ProgramFiles%\Microsoft OneDrive\OneDrive.exe",
        r"%ProgramFiles(x86)%\Microsoft OneDrive\OneDrive.exe"))
    running = b"OneDrive.exe" in subprocess.run(["tasklist", "/FI", "IMAGENAME eq OneDrive.exe"], capture_output=True,
                                                creationflags=CREATE_NO_WINDOW).stdout
    blocked = False
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\OneDrive") as k:
            blocked = winreg.QueryValueEx(k, "KFMBlockOptIn")[0] == 1
    except OSError:
        pass
    return {"installed": installed, "running": running, "kfm_blocked": blocked, "roots": onedrive_roots()}


def is_cloud_dir(path: str) -> bool:
    """A OneDrive-style cloud placeholder folder (reparse tag IO_REPARSE_TAG_CLOUD_*). os.lstat follows these
    (they aren't name surrogates), so read the tag from the directory listing instead."""
    try:
        import win32file
        found = win32file.FindFilesW(path.rstrip("\\"))
        if not found:
            return False
        attrs, tag = found[0][0], found[0][6]
        return bool(attrs & 0x400) and (tag & 0xFFFF0FFF) == 0x9000001A
    except Exception:
        return False


def known_folder(name: str) -> str:
    val, _ = deps.reg_get(USF, KNOWN[name][0])
    return os.path.expandvars(val).rstrip("\\")


def local_default(name: str) -> str:
    return os.path.join(os.environ["USERPROFILE"], name)


def tree_stats(path: str, skip_dirs: set | None = None, limit_s: float = 120) -> dict:
    files = size = cloud = unreadable = 0
    t0 = time.time()
    cloud_dir, unreachable = is_cloud_dir(path), False
    stack = [path]
    while stack and time.time() - t0 < limit_s:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError as e:
            unreadable += 1
            if d == path:
                unreachable = True                       # e.g. 362: cloud provider (OneDrive) not running
            continue
        with it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                    if e.is_dir(follow_symlinks=False):
                        if st.st_file_attributes & 0x400 and not is_cloud_dir(e.path):
                            continue                         # junction / symlink: not ours to count
                        if skip_dirs and e.name.lower() in skip_dirs:
                            continue
                        stack.append(e.path)
                    elif st.st_file_attributes & deps.CLOUD_ONLY:
                        cloud += 1
                    else:
                        files += 1
                        size += st.st_size
                except OSError:
                    unreadable += 1
    return {"files": files, "size": size, "cloud_only": cloud, "unreadable": unreadable, "cloud_dir": cloud_dir,
            "unreachable": unreachable, "partial": bool(stack)}


# ------------------------------------------------------------------ old Windows

SETUP_LEFTOVERS = ["$Windows.~BT", "$Windows.~WS", "$WINDOWS.~Q", "$Windows.~LS", "$GetCurrent", "$SysReset",
                   "$WinREAgent", "Windows10Upgrade", "ESD"]
OS_PARTS = ["Windows", "Program Files", "Program Files (x86)", "ProgramData", "PerfLogs", "Intel", "AMD", "NVIDIA",
            "Drivers", "MSOCache", "OneDriveTemp"]
ROOT_FILES = ["pagefile.sys", "hiberfil.sys", "swapfile.sys"]
STD_PROFILE = {"desktop": "Desktop", "documents": "Documents", "my documents": "Documents", "downloads": "Downloads",
               "pictures": "Pictures", "my pictures": "Pictures", "music": "Music", "my music": "Music",
               "videos": "Videos", "my videos": "Videos"}
EXTRA_PROFILE = {"favorites", "contacts", "links", "saved games", "3d objects", "searches"}
SKIP_PROFILES = {"default", "default user", "all users", "defaultapppool", "wdagutilityaccount"}


def _in_use(path: str) -> bool:
    try:
        with open(path, "rb"):
            return False
    except PermissionError:
        return True
    except OSError:
        return True


class CleanupMixin:
    """Methods mixed into optimizer.Optimizer (self._move, self._journal, ... come from there)."""

    # -------------------------------------------------------------- installers

    def find_installers(self, job, drives_=(), online: bool = False, show_all: bool = False, ai: bool = True, **_):
        import optimizer as so
        import file_index as ix
        pdb = ix.connect(readonly=True)
        where = [f"ext IN ({','.join('?' * len(INSTALLER_EXT))})", "size >= 200000"]
        args = sorted(INSTALLER_EXT)
        if drives_:
            where.append("(" + " OR ".join("path LIKE ?" for _ in drives_) + ")")
            args += [d[:2] + "\\%" for d in drives_]
        rows = [dict(r) for r in pdb.execute(f"SELECT id, path, name, dir, ext, size, mtime, problem FROM files "
                                             f"WHERE {' AND '.join(where)}", args)]
        dll_dirs = {r[0].lower() for r in pdb.execute("SELECT dir FROM files WHERE ext = 'dll' GROUP BY dir "
                                                      "HAVING COUNT(*) >= 3")}
        uninst_dirs = {r[0].lower() for r in pdb.execute(
            "SELECT DISTINCT dir FROM files WHERE lower(name) LIKE 'unins%.exe' OR lower(name) IN "
            "('uninstall.exe', 'uninst.exe', 'uninstaller.exe')")}
        prog_locs = {p["location"].lower() for p in deps.installed_programs() if len(p["location"]) > 3}
        kit_dirs = {r[0].lower() for r in pdb.execute("SELECT dir FROM files GROUP BY dir HAVING COUNT(*) >= 6")}

        def in_program(d: str) -> bool:
            """Inside an installed program or game: its setup/redist/updater files belong to it."""
            d = d.lower()
            for _ in range(7):
                base = os.path.basename(d)
                if len(d) <= 3 or re.fullmatch(r"downloads?|desktop|documents", base):
                    return False
                if d in prog_locs or d in uninst_dirs or d in dll_dirs:
                    return True
                d = os.path.dirname(d)
            return False
        pats = so.protected_patterns()
        conf = so.settings()
        hw = hardware()
        progs = deps.installed_programs()
        items = []
        for i, r in enumerate(rows):
            job.progress = 0.6 * i / max(1, len(rows))
            p = r["path"]
            if (so.in_special(p) or so.is_protected(p, pats) or (r["problem"] or "").startswith("offline")
                    or so.excluded("installers", p, conf) or not os.path.exists(p)):
                continue
            if UNINSTALLER.search(r["name"]) or in_program(r["dir"]):
                continue                                     # part of something installed: not a spare installer
            meta = installer_meta(p, r["ext"])
            text = " ".join([r["name"], meta.get("ProductName", ""), meta.get("FileDescription", ""),
                             meta.get("Comments", "")])
            if r["ext"] == "exe":
                in_dl_root = bool(re.search(r"\\downloads?$", r["dir"], re.I))   # downloaded straight into Downloads
                looks = (INSTALLER_WORDS.search(text) or in_dl_root
                         or re.search(r"inno setup|nullsoft|installshield", meta.get("Comments", ""), re.I))
                if not looks:
                    continue                                 # a portable tool, not an installer
            job.message = f"reading {r['name']}"
            company = meta.get("CompanyName", "")
            product = meta.get("ProductName") or meta.get("FileDescription") or ""
            fver = re.search(r"(\d+(?:[._]\d+)+)", r["name"])
            fversion = fver.group(1).replace("_", ".") if fver else ""
            if GENERIC_PRODUCT.search(product) or GENERIC_COMPANY.search(company):
                # self-extracting archive or generic bootstrapper: the packer's name says nothing about the product
                product, company = os.path.splitext(r["name"])[0], ""
                version = fversion
            else:
                version = meta.get("ProductVersion") or meta.get("fixed") or fversion
            pnorm = _norm(product) or _norm(os.path.splitext(r["name"])[0])
            if not pnorm:
                continue
            items.append({**r, "company": company, "product": product or os.path.splitext(r["name"])[0],
                          "key": (_norm(company), pnorm), "version": version, "text": text})
        groups = defaultdict(list)
        for it in items:
            groups[it["key"]].append(it)
        wl = {}
        if online:
            job.message = "asking winget what's installed and what's newer"
            try:
                for row in winget_rows(["list"]):
                    wl[row["Name"]] = row
            except Exception as e:
                log.warning("winget list failed: %s", e)
        out, n_search = [], 0
        for gi, (key, fs) in enumerate(groups.items()):
            job.progress = 0.6 + 0.4 * gi / max(1, len(groups))
            fs.sort(key=lambda f: (vtuple(f["version"]), f["mtime"]), reverse=True)
            head = fs[0]
            bound = hardware_bound(head["text"], head["company"])
            absent = None
            if bound:
                v, kind = bound
                have = hw["gpu_vendors"] if kind == "gpu" else {hw["cpu_vendor"]}
                if v not in have:
                    this = ", ".join(hw["gpus"]) if kind == "gpu" else hw["cpu"]
                    absent = f"for {v.upper()} {'graphics' if kind == 'gpu' else 'processor'} hardware this PC doesn't have (this PC: {this})"
            inst, best = None, 0.0
            for pr in progs:
                s = _similar(head["product"], pr["name"])
                if s > best and (not head["company"] or not pr["publisher"] or
                                 _similar(head["company"], pr["publisher"]) > 0 or s >= 0.8):
                    inst, best = pr, s
            if best < 0.5:
                inst = None
            latest = None
            if online:
                if inst:
                    w = max(wl.values(), key=lambda w: _similar(w["Name"], inst["name"]), default=None)
                    if w and _similar(w["Name"], inst["name"]) >= 0.6 and not w["Id"].startswith(("ARP\\", "MSIX\\")):
                        latest = {"version": w.get("Available") or w.get("Version"), "id": w["Id"]}
                elif n_search < 25 and not absent:
                    n_search += 1
                    job.message = f"winget search: {head['product']}"
                    try:
                        cands = winget_rows(["search", "--name", " ".join(key[1].split()[:3]), "--source", "winget"], 40)
                        c = max(cands, key=lambda c: _similar(c["Name"], head["product"]), default=None)
                        if c and _similar(c["Name"], head["product"]) >= 0.5:
                            latest = {"version": c["Version"], "id": c["Id"]}
                    except Exception as e:
                        log.warning("winget search failed: %s", e)
            files, kept_sizes = [], set()
            versions_known = all(vtuple(f["version"]) for f in fs)
            for i, f in enumerate(fs):
                action, why = "keep", ""
                newest = vtuple(f["version"]) == vtuple(head["version"]) if versions_known else i == 0
                if absent:
                    action, why = "remove", absent
                elif newest:
                    if f["size"] in kept_sizes:
                        action, why = "remove", "identical copy of a kept installer"
                    elif inst and vcmp(f["version"], inst["version"]) < 0:
                        action = "maybe"
                        why = (f"older than the version installed ({inst['version']}): not needed unless you want "
                               "to go back to this version")
                    kept_sizes.add(f["size"])                # same version, other build (x86/x64/arm): kept
                elif versions_known:
                    action, why = "remove", f"older version than the kept installer ({head['version']})"
                else:
                    action, why = "maybe", "probably older (no version number: judged by date); check before removing"
                fdir = os.path.dirname(f["path"])
                if (action == "remove" and not absent and fdir.lower() in kit_dirs
                        and not re.search(r"\\downloads?$", fdir, re.I)):
                    action = "maybe"
                    why += f"; but it's part of a bundle folder ({os.path.basename(fdir)}) that may need it"
                files.append({"path": f["path"], "name": f["name"], "size": f["size"], "mtime": f["mtime"],
                              "version": f["version"], "drive": f["path"][:2].upper(), "action": action, "why": why})
            note = []
            if latest and head["version"] and vcmp(latest["version"], head["version"]) > 0:
                note.append(f"A newer version ({latest['version']}) is available: winget install --id {latest['id']} -e")
            if inst:
                note.append(f"Installed: {inst['name']} {inst['version']}")
            if not show_all and not any(f["action"] in ("remove", "maybe") for f in files) and not (
                    latest and head["version"] and vcmp(latest["version"], head["version"]) > 0):
                continue
            out.append({"product": head["product"], "company": head["company"], "installed": inst and
                        {"name": inst["name"], "version": inst["version"]}, "latest": latest, "hardware": absent,
                        "files": files, "notes": note,
                        "reclaim": sum(f["size"] for f in files if f["action"] == "remove")})
        out.sort(key=lambda g: g["reclaim"], reverse=True)
        return {"groups": out, "reclaim": sum(g["reclaim"] for g in out), "hardware": hw,
                "scanned": len(items), "downloads": sorted({f["dir"] for f in items if INSTALLER_DIRS.search(f["dir"] + "\\")})[:20]}

    def find_programs(self, job, online: bool = True, **_):
        """Installed programs, and with `online` whether winget knows a newer version."""
        progs = deps.installed_programs()
        rows = []
        if online:
            job.message = "asking winget for available updates"
            try:
                rows = winget_rows(["list"])
            except Exception as e:
                return {"programs": [], "error": str(e)}
        import optimizer as so
        conf = so.settings()
        rows = [w for w in rows if not so.excluded("programs", w["Id"], conf) and not so.excluded("programs", w["Name"], conf)]
        out, matched = [], set()
        for w in rows:
            st = ("update" if w.get("Available") else "current" if w.get("Source") else "unknown")
            out.append({"name": w["Name"], "id": w["Id"], "version": w["Version"], "available": w.get("Available", ""),
                        "source": w.get("Source", ""), "status": st,
                        "command": f"winget upgrade --id {w['Id']} -e" if st == "update" else ""})
            matched.add(_norm(w["Name"]))
        if not online:
            for p in progs:
                out.append({"name": p["name"], "id": "", "version": p["version"], "available": "", "source": "",
                            "status": "not checked", "publisher": p["publisher"], "command": ""})
        order = {"update": 0, "current": 1, "unknown": 2, "not checked": 3}
        out.sort(key=lambda r: (order.get(r["status"], 9), r["name"].lower()))
        return {"programs": out, "updates": sum(r["status"] == "update" for r in out)}

    # -------------------------------------------------------------- old Windows + old profiles

    def find_oldos(self, job, sizes: bool = True, **_):
        import optimizer as so
        active = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
        sysdrive = os.environ.get("SystemDrive", "C:").upper()
        installs, leftovers, profiles = [], [], []
        for d in so.drives():
            root = d["drive"] + "\\"
            bases = [root, os.path.join(root, "Windows.old")]
            old_roots = []
            for base in bases:
                win = os.path.join(base, "Windows")
                if os.path.isfile(os.path.join(win, "System32", "ntoskrnl.exe")) and os.path.normcase(win) != active:
                    old_roots.append(base)
            for base in old_roots:
                hive = os.path.join(base, "Windows", "System32", "config", "SOFTWARE")
                last = os.path.getmtime(hive) if os.path.exists(hive) else 0
                parts = []
                for n in OS_PARTS:
                    p = os.path.join(base, n)
                    if os.path.isdir(p):
                        parts.append({"path": p, "kind": "system" if n in ("Windows", "Program Files",
                                                                            "Program Files (x86)", "ProgramData")
                                      else "driver/setup files"})
                if base == root:
                    for n in ROOT_FILES:
                        p = os.path.join(root, n)
                        if os.path.isfile(p) and not _in_use(p):
                            parts.append({"path": p, "kind": "old swap/hibernation file"})
                recent = time.time() - last < 30 * 86400
                installs.append({"root": base, "label": "Windows.old (previous Windows)" if base.lower().endswith(
                    "windows.old") else f"old Windows install on {d['drive']}", "last_used": last, "recent": recent,
                                 "parts": parts,
                                 "warning": ("This Windows was started within the last 30 days: it may be a "
                                             "dual-boot system still in use. Not pre-selected.") if recent else ""})
                profiles += self._old_profiles(os.path.join(base, "Users"), f"from {base}")
            for n in SETUP_LEFTOVERS:
                p = os.path.join(root, n)
                if os.path.isdir(p) and (n != "ESD" or not os.listdir(p) or
                                         any(x.lower() in ("windows", "download") for x in os.listdir(p))):
                    leftovers.append({"path": p, "kind": "Windows setup/upgrade leftovers"})
            if d["drive"] != sysdrive and not old_roots:
                profiles += self._old_profiles(os.path.join(root, "Users"), f"copied profile on {d['drive']}")
        if sizes:
            items = [p for i in installs for p in i["parts"]] + leftovers
            for n, p in enumerate(items):
                job.message = f"measuring {p['path']}"
                job.progress = n / max(1, len(items) + len(profiles))
                if os.path.isdir(p["path"]):
                    s = tree_stats(p["path"], limit_s=90)
                    p.update(size=s["size"], files=s["files"], partial=s["partial"] or bool(s["unreadable"]))
                else:
                    p.update(size=os.path.getsize(p["path"]), files=1, partial=False)
            for pr in profiles:
                for f in pr["folders"]:
                    s = tree_stats(f["src"], limit_s=60)
                    f.update(size=s["size"], files=s["files"])
                ad = os.path.join(pr["path"], "AppData")
                if os.path.isdir(ad):
                    pr["appdata"] = tree_stats(ad, limit_s=30)["size"]
        conf = so.settings()
        for i in installs:
            i["parts"] = [p for p in i["parts"] if not so.excluded("oldos", p["path"], conf)]
        leftovers = [p for p in leftovers if not so.excluded("oldos", p["path"], conf)]
        for pr in profiles:
            pr["folders"] = [f for f in pr["folders"] if not so.excluded("oldos", f["src"], conf)]
        return {"installs": installs, "leftovers": leftovers, "profiles": profiles, "active": active,
                "keep_local": so.settings()["keep_local"]}

    def _old_profiles(self, users_dir: str, origin: str) -> list[dict]:
        import optimizer as so
        out = []
        if not os.path.isdir(users_dir):
            return out
        keep_local = so.settings()["keep_local"]
        targets = {}
        for name in KNOWN:
            try:
                cur = known_folder(name)
            except OSError:
                cur = local_default(name)
            if (keep_local and in_onedrive(cur)) or is_cloud_dir(cur):
                cur = local_default(name)
            targets[name] = cur
        docs = targets["Documents"]
        for prof in sorted(os.listdir(users_dir)):
            ppath = os.path.join(users_dir, prof)
            if prof.lower() in SKIP_PROFILES or not os.path.isdir(ppath) or os.path.islink(ppath):
                continue
            try:
                if os.lstat(ppath).st_file_attributes & 0x400:
                    continue
                entries = os.listdir(ppath)
            except OSError:
                continue
            folders = []
            for e in entries:
                src = os.path.join(ppath, e)
                low = e.lower()
                try:
                    a = os.lstat(src).st_file_attributes
                except OSError:
                    continue
                if not os.path.isdir(src) or a & 0x400 or a & 0x2 or low in ("appdata", "application data",
                                                                               "local settings", "nethood", "printhood",
                                                                               "recent", "sendto", "start menu",
                                                                               "templates", "cookies"):
                    continue
                if low in STD_PROFILE:
                    dst = targets[STD_PROFILE[low]]
                elif low in EXTRA_PROFILE:
                    dst = os.path.join(os.environ["USERPROFILE"], e)
                elif low.startswith("onedrive"):
                    dst = os.path.join(docs, f"From old {e}")
                else:
                    dst = os.path.join(docs, "From old Windows", e)
                folders.append({"src": src, "dst": dst, "name": e})
            if folders:
                out.append({"path": ppath, "user": prof, "origin": origin, "folders": folders})
        return out

    def merge(self, job, pairs=(), link: bool = False, label: str = "Merge old user folders", **_):
        """Move the contents of old-profile folders into the current ones. Identical files are skipped,
        name clashes get ' (from old PC)'. One undoable run."""
        import optimizer as so
        allowed = {f["src"].lower() for p in self.find_oldos(job, sizes=False)["profiles"] for f in p["folders"]}
        run = self._new_run(label, "merge")
        res = {"moved": 0, "identical": 0, "renamed": 0, "failed": 0, "bytes": 0}
        scanner = deps.Scanner(so.ix, lambda m: setattr(job, "message", m))
        for n, pr in enumerate(pairs):
            src, dst = os.path.abspath(pr["src"]), os.path.abspath(pr["dst"])
            if src.lower() not in allowed:
                raise ValueError(f"not a detected old-profile folder: {src}")
            so.check_dest(dst)
            need = tree_stats(src)["size"]
            free = shutil.disk_usage(dst[:3]).free
            if dst[:2].upper() != src[:2].upper() and need > free - (5 << 30):
                raise RuntimeError(f"not enough free space on {dst[:2]} for {src} ({need >> 30} GB needed, "
                                   f"{free >> 30} GB free, 5 GB kept spare)")
            r = self._move_tree(run, src, dst, job, (n, len(pairs)))
            for k in res:
                res[k] += r.get(k, 0)
            self._redirect(run, scanner, src, dst, link=link, is_dir=True, job=job)
        self._finish_run(run)
        return res | {"run": run}

    def _move_tree(self, run: str, src: str, dst: str, job, frac=(0, 1), identical: str = "skip",
                   clash: str = "from old PC") -> dict:
        """Move every file under src to the same place under dst. Files already at dst with identical content:
        'skip' leaves the old copy where it is; 'quarantine' moves it to quarantine (undoable) so src empties.
        Afterwards empty folders under src are removed."""
        res = {"moved": 0, "identical": 0, "renamed": 0, "failed": 0, "bytes": 0, "cloud_only": []}
        all_files = []
        for a, dirs, names in os.walk(src):
            dirs[:] = [d for d in dirs if not os.lstat(os.path.join(a, d)).st_file_attributes & 0x400]
            all_files += [os.path.join(a, n) for n in names if n.lower() != "desktop.ini"]
        for i, f in enumerate(all_files):
            if job.cancel:
                break
            job.progress = (frac[0] + i / max(1, len(all_files))) / max(1, frac[1])
            rel = os.path.relpath(f, src)
            target = os.path.join(dst, rel)
            try:
                st = os.stat(f)
                if st.st_file_attributes & deps.CLOUD_ONLY:
                    res["cloud_only"].append(f)
                    continue
                if os.path.exists(target):
                    if os.path.getsize(target) == st.st_size and self.full_hash(target) == self.full_hash(f):
                        res["identical"] += 1
                        if identical == "quarantine":
                            self._do(run, {"op": "quarantine", "src": f, "reason": f"identical copy already in {dst}"})
                        continue
                    stem, ext = os.path.splitext(target)
                    target = self._free_name(f"{stem} ({clash}){ext}")
                    res["renamed"] += 1
                job.message = f"moving {rel}"
                h = self._move(f, target, job)
                self._reindex(f, target)
                self._journal(run, "move", f, target, st.st_size, st.st_mtime, "done", h, "merge")
                res["moved"] += 1
                res["bytes"] += st.st_size
            except Exception as e:
                res["failed"] += 1
                self._journal(run, "move", f, target, 0, 0, "failed", note=str(e)[:300])
        for a, dirs, names in os.walk(src, topdown=False):      # tidy now-empty folders (undo recreates them)
            if a != src and not os.listdir(a):
                try:
                    os.rmdir(a)
                except OSError:
                    pass
        return res

    def _redirect(self, run: str, scanner, old: str, new: str, link: bool, is_dir: bool, job=None) -> dict:
        """Point shortcuts/registry/config at the new place; optionally leave a link at the old one."""
        import optimizer as so

        def journal(op, src, dst, note):
            self._journal(run, op, src, dst, 0, 0, "done", note=json.dumps(note))
        if job:
            job.message = f"updating references to {os.path.basename(old)}"
        done = scanner.redirect(old, new, journal, os.path.join(str(so.OPT_DIR), "backups", run))
        if link:
            try:
                if is_dir and os.path.isdir(old) and not os.path.islink(old):
                    rest = [n for n in os.listdir(old) if n.lower() != "desktop.ini"]
                    if not rest:
                        if os.path.exists(os.path.join(old, "desktop.ini")):
                            os.remove(os.path.join(old, "desktop.ini"))
                        os.rmdir(old)
                if not os.path.lexists(old):
                    kind = deps.make_link(old, new, is_dir)
                    journal("link", old, new, {"kind": kind})
                    done["link"] = kind
                else:
                    done["failed"].append(f"left no link at {old}: the folder still holds files")
            except OSError as e:
                done["failed"].append(f"link at {old}: {e}")
        return done

    # -------------------------------------------------------------- known folders (keep local / leave OneDrive)

    def find_folders(self, job, **_):
        import optimizer as so
        state = onedrive_state()
        out = []
        for name in KNOWN:
            try:
                cur = known_folder(name)
            except OSError:
                cur = local_default(name)
            s = tree_stats(cur, limit_s=60) if os.path.exists(cur) else {"files": 0, "size": 0, "cloud_only": 0,
                                                                           "cloud_dir": False, "unreadable": 0,
                                                                           "unreachable": True}
            od = in_onedrive(cur, state["roots"]) or s["cloud_dir"]
            out.append({"name": name, "path": cur, "default": local_default(name), "onedrive": od, **s,
                        "local_default_exists": os.path.isdir(local_default(name)),
                        "suggest": od and so.settings()["keep_local"]})
        return {"folders": out, "onedrive": state, "keep_local": so.settings()["keep_local"]}

    def relocate(self, job, name: str = "", target: str = "", link: bool = True, **_):
        """Move a known folder (e.g. Desktop) out of OneDrive to a local folder, update Windows' record of it,
        repoint shortcuts/settings, and leave a junction at the old place. One undoable run."""
        import optimizer as so
        if name not in KNOWN:
            raise ValueError("unknown folder")
        old = known_folder(name)
        target = os.path.abspath(target or local_default(name))
        if os.path.normcase(old) == os.path.normcase(target):
            return {"skipped": "already there"}
        if so.settings()["keep_local"] and in_onedrive(target):
            raise ValueError("'Keep everything local' is on: pick a folder outside OneDrive")
        so.check_dest(target)
        os.makedirs(target, exist_ok=True)
        run = self._new_run(f"Move {name} out of OneDrive" if in_onedrive(old) else f"Move {name}", "relocate")
        scanner = deps.Scanner(so.ix, lambda m: setattr(job, "message", m))
        res = {"cloud_only": []}
        if os.path.isdir(old):
            if tree_stats(old, limit_s=5)["unreachable"]:
                res["note"] = (f"{old} only exists in the OneDrive cloud and OneDrive isn't running here, so its "
                               "contents can't be downloaded from this PC. Download them at onedrive.live.com "
                               f"(or reinstall OneDrive, let it sync, then run this again) and put them in {target}.")
            else:
                res.update(self._move_tree(run, old, target, job, identical="quarantine", clash="from OneDrive"))
        # tell Windows where the folder lives now (all mirrored values), journalled for undo
        prof = os.environ["USERPROFILE"]
        stored = ("%USERPROFILE%" + target[len(prof):]) if target.lower().startswith(prof.lower() + "\\") else target
        main, extra = KNOWN[name]
        for sub, val_name, typ, val in [(USF, n, winreg.REG_EXPAND_SZ, stored) for n in [main] + extra] + \
                                       [(SF, main, winreg.REG_SZ, target)]:
            try:
                before, btyp = deps.reg_get(sub, val_name)
            except OSError:
                if val_name != main:
                    continue
                before, btyp = None, typ
            if before is not None and os.path.normcase(os.path.expandvars(str(before)).rstrip("\\")) != os.path.normcase(old):
                continue                                   # mirrors another location: leave it
            deps.reg_set(sub, val_name, typ, val)
            self._journal(run, "regset", f"HKCU\\{sub}", val_name, 0, 0, "done",
                          note=json.dumps({"sub": sub, "name": val_name, "type": btyp, "before": before}))
        res["redirect"] = self._redirect(run, scanner, old, target, link=link and not res["cloud_only"]
                                         and "note" not in res, is_dir=True, job=job)
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)   # SHCNE_ASSOCCHANGED: refresh shell
        self._finish_run(run)
        res["cloud_only"] = res["cloud_only"][:50]
        return res | {"run": run, "restart_explorer": True}

    def restart_explorer(self, job, **_):
        subprocess.run(["taskkill", "/f", "/im", "explorer.exe"], capture_output=True, creationflags=CREATE_NO_WINDOW)
        time.sleep(1.5)
        subprocess.Popen(["explorer.exe"], creationflags=0x00000008)   # DETACHED_PROCESS
        return {"ok": True}

    # -------------------------------------------------------------- elevated (UAC) actions

    def _elevated(self, job, script: str, label: str, progress=None) -> str:
        """Run a PowerShell script elevated via a UAC prompt on this PC's screen; returns its log."""
        import optimizer as so
        d = os.path.join(str(so.OPT_DIR), "elevated")       # inside the index folder: only this account can write
        os.makedirs(d, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        ps1, logf = os.path.join(d, f"{stamp}.ps1"), os.path.join(d, f"{stamp}.log")
        with open(ps1, "w", encoding="utf-8-sig") as f:
            f.write(f"$log = '{logf}'\n" + script)
        job.message = f"waiting for you to approve the Windows admin (UAC) prompt: {label}"
        cmd = (f"Start-Process powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList "
               f"'-NoProfile','-ExecutionPolicy','Bypass','-File','\"{ps1}\"'")
        proc = subprocess.Popen(["powershell", "-NoProfile", "-Command", cmd], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW)
        t0 = time.time()
        while proc.poll() is None and time.time() - t0 < 6 * 3600:
            time.sleep(1)
            if progress and os.path.exists(logf):
                try:
                    progress(open(logf, encoding="utf-8-sig", errors="replace").read().splitlines())
                except OSError:
                    pass
        r = proc
        if r.returncode and not os.path.exists(logf):
            raise RuntimeError("the admin prompt was declined or failed: nothing was changed")
        return open(logf, encoding="utf-8-sig", errors="replace").read() if os.path.exists(logf) else ""

    def delete_oldos(self, job, paths=(), **_):
        """Take ownership of and delete selected old-Windows folders (never Users, never the running Windows).
        Final: this can't be undone."""
        import optimizer as so
        found = self.find_oldos(job, sizes=False)
        allowed = {p["path"].lower(): p for i in found["installs"] for p in i["parts"]}
        allowed |= {p["path"].lower(): p for p in found["leftovers"]}
        chosen = [p for p in (os.path.abspath(x) for x in paths) if p.lower() in allowed]
        if not chosen:
            raise ValueError("nothing selected that is an old-Windows folder")
        sizes = {p: (tree_stats(p, limit_s=30)["size"] if os.path.isdir(p) else
                     os.path.getsize(p) if os.path.exists(p) else 0) for p in chosen}
        quoted = ",".join("'" + p.replace("'", "''") + "'" for p in chosen)
        script = r"""
$ErrorActionPreference = 'Continue'
$paths = @(__PATHS__)
$sys = $env:SystemRoot.TrimEnd('\')
$protect = @($sys, "$env:SystemDrive\Program Files", "$env:SystemDrive\Program Files (x86)",
             "$env:SystemDrive\ProgramData", "$env:SystemDrive\Users", $env:USERPROFILE)
foreach ($p in $paths) {
  $full = [IO.Path]::GetFullPath($p).TrimEnd('\')
  $bad = $full.Length -le 3 -or $full -match '\\Users(\\|$)'
  foreach ($q in $protect) { if ($full -ieq $q -or $full -ilike "$q\*" -or $q -ilike "$full\*") { $bad = $true } }
  if ($bad) { "REFUSED`t$full" | Add-Content $log; continue }
  if (-not (Test-Path -LiteralPath $full)) { "MISSING`t$full" | Add-Content $log; continue }
  if ((Get-Item -LiteralPath $full -Force).PSIsContainer) {
    takeown /F "$full" /R /D Y /SKIPSL *> $null
    icacls "$full" /grant "*S-1-5-32-544:(OI)(CI)F" /T /C /Q /L *> $null
    attrib -R -S -H "$full\*" /S /D /L *> $null
    cmd /c rd /s /q "\\?\$full" *> $null
  } else {
    takeown /F "$full" /A *> $null; icacls "$full" /grant "*S-1-5-32-544:F" /Q *> $null
    attrib -R -S -H "$full" *> $null; Remove-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
  }
  if (Test-Path -LiteralPath $full) { "PARTIAL`t$full" | Add-Content $log } else { "DELETED`t$full" | Add-Content $log }
}
""".replace("__PATHS__", quoted)
        logtxt = self._elevated(job, script, "delete old Windows files")
        run = self._new_run(f"Deleted old Windows files ({len(chosen)} folders)", "delete")
        res = {"deleted": [], "partial": [], "refused": [], "missing": []}
        for line in logtxt.splitlines():
            st, _, p = line.partition("\t")
            key = {"DELETED": "deleted", "PARTIAL": "partial", "REFUSED": "refused", "MISSING": "missing"}.get(st)
            if key:
                res[key].append(p)
                self._journal(run, "delete", p, "", sizes.get(p, 0) if key == "deleted" else 0, 0,
                              "done" if key == "deleted" else "failed", note=key + " (not undoable)")
        self._finish_run(run)
        so._drive_cache = None
        res["freed"] = sum(sizes.get(p, 0) for p in res["deleted"])
        return res

    # -------------------------------------------------------------- batch program updates (winget)

    WINGET_NO_UPDATE = {-1978335189, 2316632107}       # APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE

    def winget_update(self, job, ids=(), elevated: bool = True, **_):
        """Upgrade the chosen programs one after another. elevated: a single UAC prompt for the whole batch
        (installers that need admin don't each ask again)."""
        ids = [i for i in ids if isinstance(i, str) and re.fullmatch(r"[A-Za-z0-9][\w.+\-]{1,120}", i)]
        if not ids:
            raise ValueError("no valid winget package ids")
        exe = winget_exe()
        if not exe:
            raise RuntimeError("winget isn't installed")
        results = {}
        args = "upgrade --id {} -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity"

        def label(code: int) -> str:
            return ("updated" if code == 0 else "already up to date" if code in self.WINGET_NO_UPDATE
                    else f"failed (winget code {code})")
        if elevated:
            lines = [f"$w = '{exe}'"]
            for i in ids:
                lines.append(f"& $w {args.format(i)} *> $null; \"{i}`t$LASTEXITCODE\" | Add-Content $log")

            def progress(done_lines):
                job.progress = len(done_lines) / len(ids)
                job.message = f"updating in an admin window: {len(done_lines)} of {len(ids)} done"
            logtxt = self._elevated(job, "\n".join(lines) + "\n", f"update {len(ids)} programs", progress)
            for line in logtxt.splitlines():
                pid, _, code = line.partition("\t")
                try:
                    results[pid] = label(int(code))
                except ValueError:
                    results[pid] = "failed"
        else:
            for n, i in enumerate(ids):
                job.progress, job.message = n / len(ids), f"updating {i}"
                r = subprocess.run([exe, *args.format(i).split()], capture_output=True, timeout=3600,
                                   creationflags=CREATE_NO_WINDOW)
                code = r.returncode if r.returncode < 2 ** 31 else r.returncode - 2 ** 32
                results[i] = label(code)
                if job.cancel:
                    break
        return {"results": results, "updated": sum(v == "updated" for v in results.values()),
                "failed": sum(v.startswith("failed") for v in results.values())}

    def batch(self, job, ops=(), label: str = "Installers", updates=(), elevated: bool = True, **_):
        """Quarantine installers and update programs in one go (one after the other)."""
        out = {}
        if ops:
            job.message = f"quarantining {len(ops)} installers"
            out["apply"] = self.apply(job, ops=ops, label=label)
        if updates:
            job.progress = 0
            out["update"] = self.winget_update(job, ids=updates, elevated=elevated)
        return out

    def block_kfm(self, job, **_):
        """Policy that stops OneDrive from moving Desktop/Documents/Pictures into itself again (admin)."""
        script = r"""
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\OneDrive' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\OneDrive' -Name 'KFMBlockOptIn' -Value 1 -Type DWord
"OK" | Add-Content $log
"""
        logtxt = self._elevated(job, script, "stop OneDrive moving your folders")
        return {"ok": "OK" in logtxt, "state": onedrive_state()}
