"""Sharxearch File Optimizer: local file search + File Optimizer, served on 127.0.0.1 only.

    pythonw server.py            # normally started at logon by the scheduled task the installer creates
    python  server.py --port 38472 --open

Routes
    /            File Optimizer          /search      file search (+ "Ask about these files" with a local AI)
    /opt/*       optimizer API           /pc/*        search API
Every request must come from this PC with Host 127.0.0.1/localhost (stops DNS rebinding) and, for POSTs, no
foreign Origin (stops other web pages driving it). Nothing is reachable from the network.
"""
from __future__ import annotations

import argparse
import http.client
import json
import logging
import logging.handlers
import os
import re
import stat
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import file_index as ix  # noqa: E402

log = logging.getLogger("sharxearch-files")
CREATE_NO_WINDOW = 0x08000000
DEFAULT_PORT = 38472
WEB = os.path.join(HERE, "web")
STATIC = {"/": ("optimizer.html", "text/html; charset=utf-8"),
          "/search": ("search.html", "text/html; charset=utf-8"),
          "/favicon.ico": ("file-optimizer.ico", "image/x-icon"),
          "/icon.png": ("file-optimizer-256.png", "image/png")}
OPT_KINDS = {"dupes", "large", "backups", "apply", "undo", "compress", "purge", "auto", "broken", "installers",
             "programs", "oldos", "merge", "delete_oldos", "folders", "relocate", "restart_explorer", "block_kfm",
             "assess", "winget_update", "batch"}
SETTABLE = {"keep_local": bool, "index_hours": float, "ai_enabled": bool, "ai_url": str, "ai_model": str,
            "weekly_summary": bool, "quarantine_expiry_days": int, "downloads_watch": bool, "redundancy": int,
            "protect": list}


# ------------------------------------------------------------------ local AI (optional)

class LocalAI:
    """Any OpenAI-compatible server on this PC (LM Studio by default). Every feature works without it."""

    def __init__(self, so):
        self.so = so
        self._model: tuple[str, str] | None = None

    def _conf(self):
        s = self.so.settings()
        if not s.get("ai_enabled", True):
            raise RuntimeError("AI assistance is turned off in Settings")
        u = urlsplit(s.get("ai_url") or "http://127.0.0.1:1234")
        if u.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise RuntimeError("the AI server must run on this PC")   # file contents never leave the machine
        return u, s.get("ai_model") or ""

    def model(self) -> str:
        u, m = self._conf()
        if m:
            return m
        if self._model and self._model[0] == u.geturl():
            return self._model[1]
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=10)
        try:
            conn.request("GET", "/v1/models")
            data = json.loads(conn.getresponse().read())
        finally:
            conn.close()
        ids = [m["id"] for m in data.get("data", []) if "embed" not in m["id"].lower()]
        if not ids:
            raise RuntimeError("no model is loaded in the AI server")
        self._model = (u.geturl(), ids[0])
        return ids[0]

    def chat(self, messages: list, max_tokens: int, schema: dict | None = None, stream: bool = False):
        u, _ = self._conf()
        body = {"model": self.model(), "temperature": 0.2, "max_tokens": max_tokens, "messages": messages,
                "stream": stream}
        if schema:
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": "out", "strict": True,
                                                                              "schema": schema}}
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=180)
        conn.request("POST", "/v1/chat/completions", json.dumps(body), {"Content-Type": "application/json"})
        return conn, conn.getresponse()

    def json(self, messages: list, max_tokens: int, schema: dict) -> dict:
        conn, r = self.chat(messages, max(max_tokens, 1500), schema)   # reasoning models think before answering
        try:
            raw = json.loads(r.read())["choices"][0]["message"]["content"]
        finally:
            conn.close()
        raw = raw.split("</think>")[-1]
        return json.loads(raw[raw.find("{"): raw.rfind("}") + 1])

    def stream(self, messages: list, max_tokens: int):
        conn, r = self.chat(messages, max_tokens, stream=True)
        try:
            for line in r:
                line = line.decode("utf-8", "ignore").strip()
                if not line.startswith("data:") or line == "data: [DONE]":
                    continue
                try:
                    delta = json.loads(line[5:])["choices"][0].get("delta", {}).get("content")
                except (ValueError, KeyError, IndexError):
                    continue
                if delta:
                    yield delta
        finally:
            conn.close()


def memory_info() -> dict:
    """System RAM and the largest graphics card's dedicated memory (bytes)."""
    import ctypes
    import winreg

    class MEMSTAT(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong), ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong), ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    m = MEMSTAT()
    m.dwLength = ctypes.sizeof(m)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    vram = 0
    base = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    for i in range(16):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{base}\\{i:04d}") as k:
                for name in ("HardwareInformation.qwMemorySize", "HardwareInformation.MemorySize"):
                    try:
                        v, _ = winreg.QueryValueEx(k, name)
                        v = int.from_bytes(v, "little") if isinstance(v, bytes) else int(v)
                        vram = max(vram, v)
                        break
                    except OSError:
                        continue
        except OSError:
            continue
    return {"ram": m.ullTotalPhys, "vram": vram}


def ai_suggestion() -> dict:
    """Which size of local model fits this PC. Small (3-4B, ~2.5 GB) models handle every AI feature here."""
    mem = memory_info()
    ram, vram = mem["ram"] / 2 ** 30, mem["vram"] / 2 ** 30
    if vram >= 12 or (vram < 2 and ram >= 32):
        tip = ("This PC has room for a 7-9B instruct model (about 5-6 GB at 4-bit). A small 3-4B model works too "
               "and leaves more memory for everything else.")
    elif vram >= 6 or ram >= 16:
        tip = ("Suggested: a small 3-4B instruct model at 4-bit (about 2.5-4 GB), for example Qwen3 4B, Phi-4 mini or "
               "Gemma 3 4B. A 7-8B model also fits if you want better answers.")
    else:
        tip = ("Suggested: a small 3-4B instruct model at 4-bit (about 2.5 GB), such as Qwen3 4B or Phi-4 mini, or leave "
               "AI off: every feature works without it.")
    return {"ram_gb": round(ram, 1), "vram_gb": round(vram, 1),
            "text": f"This PC: {ram:.0f} GB RAM, {vram:.0f} GB graphics memory. {tip} In LM Studio, download one, load "
                    "it, and start the local server (Developer tab)."}


# ------------------------------------------------------------------ search service

class Service:
    def __init__(self):
        import optimizer as so
        self.so = so
        self.ai = LocalAI(so)
        self.opt = so.Optimizer(ai=self.ai.json)
        self.lock = threading.Lock()
        self.plans: dict[str, dict] = {}

    # -- indexer
    def trigger(self) -> bool:
        with self.lock:
            if ix.scan_running():
                return False
            script = os.path.join(HERE, "file_index.py")
            exe = sys.executable
            if exe.lower().endswith("python.exe") and os.path.exists(exe[:-10] + "pythonw.exe"):
                exe = exe[:-10] + "pythonw.exe"
            kw = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
            # detached and outside this process's job object: restarting the app doesn't stop a long scan
            for flags in (CREATE_NO_WINDOW | 0x00004000 | 0x00000008 | 0x01000000, CREATE_NO_WINDOW | 0x00004000 | 0x00000008):
                try:
                    subprocess.Popen([exe, script, "scan"], creationflags=flags, **kw)
                    break
                except OSError:
                    continue
            log.info("index scan started")
            return True

    def status(self) -> dict:
        st = ix.status()
        st["running"] = ix.scan_running()
        if st.get("state") == "scanning" and not st["running"]:
            st["state"] = "interrupted"
        return st

    # -- search
    @staticmethod
    def _date(s: str) -> float | None:
        try:
            return time.mktime(time.strptime(s.strip(), "%Y-%m-%d")) if s and s.strip() else None
        except ValueError:
            return None

    def plan(self, q: str) -> dict:
        if q in self.plans:
            return self.plans[q]
        schema = {"type": "object", "additionalProperties": False,
                  "required": ["keywords", "extensions", "modified_after", "modified_before", "path_contains"],
                  "properties": {"keywords": {"type": "array", "items": {"type": "string"}},
                                 "extensions": {"type": "array", "items": {"type": "string"}},
                                 "modified_after": {"type": "string"}, "modified_before": {"type": "string"},
                                 "path_contains": {"type": "string"}}}
        plan = self.ai.json([
            {"role": "system", "content": "Turn a request to find files on the user's Windows PC into search parameters. "
             "keywords: separate array items, each ONE word likely to appear in the file's name or text (subject words "
             "and obvious synonyms), at most 8; leave it empty if the request only describes a file type, date or "
             "folder; never use generic words like file, document, spreadsheet. extensions: only if the request "
             "implies a type (photos -> jpg, jpeg, png, heic; spreadsheet -> xlsx, xls, csv; document -> pdf, docx, "
             "doc, txt; video -> mp4, mkv, mov), else empty. modified_after/modified_before: YYYY-MM-DD only if the "
             f"request states a time (today is {time.strftime('%Y-%m-%d')}), else empty. path_contains: a folder "
             "name only if the user names one, else empty."},
            {"role": "user", "content": q}], 1500, schema)
        self.plans[q] = plan
        return plan

    def search(self, q: str, ai: bool = False) -> dict:
        q = q.strip()
        if not q:
            return {"results": [], "status": self.status()}
        db = ix.connect(readonly=True)
        try:
            plan, notice, rows = None, None, []
            if ai:
                try:
                    plan = self.plan(q)
                except Exception as e:
                    notice = f"AI assist unavailable ({e}); plain search used."
            if plan:
                exts = plan.get("extensions") or None
                after, before = self._date(plan.get("modified_after", "")), self._date(plan.get("modified_before", ""))
                where = plan.get("path_contains", "")
                if plan.get("keywords"):
                    rows = ix.search(db, plan["keywords"], exts, after, before, where)
                if len(rows) < 15 and (exts or after or before or where):
                    seen = {r["id"] for r in rows}
                    rows += [r for r in ix.filtered(db, exts, after, before, where) if r["id"] not in seen]
            if not rows:
                rows = ix.search(db, [q])
        finally:
            db.close()
        out = [{k: r[k] for k in ("id", "name", "dir", "path", "ext", "size", "mtime", "has_text", "problem")}
               | {"snip": (r["snip"] or "").replace("\n", " ")[:300]} for r in rows]
        res = {"results": out, "plan": plan or {}, "status": self.status()}
        if notice:
            res["notice"] = notice
        return res

    def answer(self, q: str, hits: list[dict], words: list[str]):
        db = ix.connect(readonly=True)
        try:
            parts, deep = [], 0
            for i, h in enumerate(hits):
                if (h.get("problem") or "").split("|")[0] in ("broken", "encrypted", "offline"):
                    continue
                text = ""
                if h.get("ext") == "pdf" and deep < 3:      # the index holds a PDF's first pages; read further now
                    deep += 1
                    full = ix.extract_pdf(h["path"], limit=60000, pages=40, timeout=25)
                    low = full.lower()
                    pos = min((p for w in words for p in [low.find(w.lower())] if p >= 0), default=0)
                    text = full[max(0, pos - 500): max(0, pos - 500) + 2500]
                text = text or ix.body_excerpt(db, h["id"], words)
                parts.append(f"[{i + 1}] {h['path']} (modified {time.strftime('%Y-%m-%d', time.localtime(h['mtime']))})\n{text}")
        finally:
            db.close()
        yield from self.ai.stream([
            {"role": "system", "content": "You help the user find and understand files on their own PC. Answer from the "
             "file excerpts below, citing them as [n]. If they don't contain the answer, say which files look most "
             "relevant and why. Be concise.\n\n" + "\n\n".join(parts)},
            {"role": "user", "content": q}], 3000)


# ------------------------------------------------------------------ scheduler (index refresh + optional extras)

class Scheduler:
    """Index refresh (on by default, 'index_hours' = 0 turns it off) and the optional extras, all off by default:
    weekly read-only summary, quarantine expiry, Downloads watch. None of them changes files on its own except
    quarantine expiry, which only empties quarantine runs older than the number of days you set."""

    def __init__(self, svc: Service):
        self.svc, self.so = svc, svc.so
        self.state_path = os.path.join(str(self.so.OPT_DIR), "scheduler.json")
        threading.Thread(target=self.loop, name="scheduler", daemon=True).start()

    def _state(self) -> dict:
        try:
            return json.load(open(self.state_path, encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _save(self, st: dict) -> None:
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        json.dump(st, open(self.state_path, "w", encoding="utf-8"), indent=1)

    def loop(self):
        time.sleep(60 if ix.status().get("state") == "never-run" else 180)
        while True:
            try:
                self.tick()
            except Exception:
                log.exception("scheduler tick failed")
            time.sleep(300)

    def tick(self):
        s, st, now = self.so.settings(), self._state(), time.time()
        hours = float(s.get("index_hours") or 0)
        if hours > 0 and now - st.get("index", 0) > hours * 3600:
            self.svc.trigger()
            st["index"] = now
        days = int(s.get("quarantine_expiry_days") or 0)
        if days > 0 and now - st.get("expiry", 0) > 86400:
            self.svc.opt.submit("purge", {"days": days})
            st["expiry"] = now
        if s.get("weekly_summary") and now - st.get("summary", 0) > 7 * 86400 and not ix.scan_running():
            st["summary"] = now
            threading.Thread(target=self.weekly, daemon=True).start()
        if s.get("downloads_watch") and now - st.get("downloads", 0) > 900:
            st["downloads"] = now
            threading.Thread(target=self.downloads, daemon=True).start()
        self._save(st)

    def _wait(self, kind: str, params: dict) -> dict:
        j = self.svc.opt.submit(kind, params)
        while j.state in ("queued", "running"):
            time.sleep(2)
        return j.result or {}

    def weekly(self):
        """Read-only: runs the analyses so their tabs show fresh results, and records a short summary."""
        common = ["images", "videos", "audio", "documents", "archives", "disk images"]
        b = self._wait("broken", {"check": True})
        d = self._wait("dupes", {"groups": common, "ai": False})
        i = self._wait("installers", {"online": False, "ai": False})
        q = sum(x["size"] for x in self.svc.opt.quarantine_usage())
        summary = {"when": time.time(), "broken": b.get("broken", 0), "suspect": b.get("suspect", 0),
                   "dupe_sets": len(d.get("groups", [])), "dupe_reclaim": d.get("reclaim", 0),
                   "installer_reclaim": i.get("reclaim", 0), "quarantine_bytes": q}
        json.dump(summary, open(os.path.join(str(self.so.OPT_DIR), "summary.json"), "w", encoding="utf-8"))
        log.info("weekly summary: %s", summary)

    def downloads(self):
        """Suggest (never apply) removing older installers when a newer one of the same product is in Downloads."""
        import system_cleanup as cl
        try:
            folder = cl.known_folder("Downloads")
        except OSError:
            folder = os.path.join(os.environ.get("USERPROFILE", ""), "Downloads")
        groups: dict[str, list[dict]] = {}
        try:
            entries = list(os.scandir(folder))
        except OSError:
            return
        for e in entries:
            ext = e.name.rsplit(".", 1)[-1].lower() if "." in e.name else ""
            if not e.is_file() or ext not in cl.INSTALLER_EXT or cl.UNINSTALLER.search(e.name):
                continue
            meta = cl.installer_meta(e.path, ext)
            product = meta.get("ProductName") or os.path.splitext(e.name)[0]
            if cl.GENERIC_PRODUCT.search(product) or cl.GENERIC_COMPANY.search(meta.get("CompanyName", "")):
                product = os.path.splitext(e.name)[0]
            key = cl._norm(product)
            fver = re.search(r"(\d+(?:[._]\d+)+)", e.name)
            st = e.stat()
            groups.setdefault(key, []).append({"path": e.path, "name": e.name, "size": st.st_size, "mtime": st.st_mtime,
                                               "version": meta.get("ProductVersion") or (fver.group(1) if fver else ""),
                                               "product": product})
        out = []
        for key, fs in groups.items():
            if len(fs) < 2 or not key:
                continue
            fs.sort(key=lambda f: (cl.vtuple(f["version"]), f["mtime"]), reverse=True)
            out.append({"product": fs[0]["product"], "keep": fs[0], "older": fs[1:]})
        json.dump({"when": time.time(), "folder": folder, "suggestions": out},
                  open(os.path.join(str(self.so.OPT_DIR), "downloads.json"), "w", encoding="utf-8"))


# ------------------------------------------------------------------ HTTP

class Handler(BaseHTTPRequestHandler):
    server_version = "sharxearch-files"
    sys_version = ""
    protocol_version = "HTTP/1.0"
    svc: Service = None
    port = DEFAULT_PORT

    def log_message(self, fmt, *args):      # search terms are in URLs: don't log requests
        pass

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200):
        self._send(code, json.dumps(obj).encode(), "application/json")

    def _handle(self):
        ok_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        if self.headers.get("Host", "") not in ok_hosts or self.client_address[0] != "127.0.0.1":
            return self._send(403, b"forbidden", "text/plain")
        origin = self.headers.get("Origin")
        if self.command != "GET" and origin not in (None, *(f"http://{h}" for h in ok_hosts)):
            return self._send(403, b"forbidden", "text/plain")
        u = urlsplit(self.path)
        qs = parse_qs(u.query)
        arg = lambda k, d="": (qs.get(k) or [d])[0]
        body = {}
        if self.command == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(min(n, 8 << 20)) or b"{}")
            except ValueError:
                return self._json({"error": "bad json"}, 400)
        try:
            if u.path in STATIC and self.command == "GET":
                name, ctype = STATIC[u.path]
                with open(os.path.join(WEB, name), "rb") as f:
                    return self._send(200, f.read(), ctype)
            if u.path.startswith("/opt/"):
                return self._opt(u.path[5:], arg, body)
            if u.path.startswith("/pc/"):
                return self._pc(u.path[4:], arg, body)
        except Exception as e:
            log.exception("%s failed", u.path)
            return self._json({"error": f"{type(e).__name__}: {e}"}, 500)
        return self._send(404, b"not found", "text/plain")

    do_GET = do_POST = _handle

    # -- search API
    def _pc(self, what: str, arg, body):
        svc = self.svc
        if what == "status":
            return self._json(svc.status())
        if what == "rescan" and self.command == "POST":
            return self._json({"started": svc.trigger()})
        if what == "search":
            return self._json(svc.search(arg("q")[:300], ai=arg("ai") == "1"))
        if what == "ask" and self.command == "POST":
            q = str(body.get("q", ""))[:500]
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()

            def ev(name, data):
                self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())
                self.wfile.flush()
            res = svc.search(q, ai=True)
            hits = [r for r in res["results"] if r["has_text"]][:8] or res["results"][:8]
            ev("sources", [{"id": r["id"], "name": r["name"], "path": r["path"]} for r in hits])
            try:
                for piece in svc.answer(q, hits, res.get("plan", {}).get("keywords") or [q]):
                    ev("delta", piece)
            except Exception as e:
                ev("error", f"The local AI isn't available ({e}). Start LM Studio's server or turn AI off in Settings.")
            ev("done", "")
            return None
        return self._send(404, b"not found", "text/plain")

    # -- optimizer API
    def _opt(self, what: str, arg, body):
        so, opt = self.svc.so, self.svc.opt
        if what == "drives":
            return self._json({"drives": so.drives(), "quarantine": opt.quarantine_usage(), "groups": list(so.GROUPS),
                               "settings": so.settings(), "seven_zip": bool(so.SEVEN_ZIP), "index": self.svc.status(),
                               "protected": so.protected_patterns(), "stats": opt.stats()})
        if what == "settings":
            if self.command == "POST":
                clean = {}
                for k, v in body.items():
                    if k in SETTABLE:
                        typ = SETTABLE[k]
                        clean[k] = [str(x) for x in v] if typ is list else typ(v)
                return self._json(so.save_settings(**clean))
            return self._json(so.settings())
        if what == "index_conf":
            conf = ix.load_conf()
            if self.command == "POST":
                if isinstance(body.get("exclude"), list):
                    conf["exclude"] = [str(x) for x in body["exclude"]]
                if body.get("unknown_ext") in ("name-only", "skip"):
                    conf["unknown_ext"] = body["unknown_ext"]
                ix.CONF_PATH.write_text(json.dumps(conf, indent=2), encoding="utf-8")
            return self._json({"exclude": conf["exclude"], "unknown_ext": conf.get("unknown_ext", "name-only"),
                               "index_dir": str(ix.INDEX_DIR)})
        if what == "exclude" and self.command == "POST":
            return self._json({"items": so.set_excluded(body.get("category", ""), str(body.get("path", "")),
                                                        bool(body.get("on", True)))})
        if what == "excludes":
            return self._json({"items": so.settings().get("exclude", {}).get(arg("category"), [])})
        if what == "last":
            return self._json(opt.last.get(arg("kind")) or {})
        if what == "stats":
            return self._json(opt.stats())
        if what == "ai_test":
            try:
                return self._json({"model": self.svc.ai.model()})
            except Exception as e:
                return self._json({"error": str(e) or type(e).__name__})
        if what == "ai_suggest":
            return self._json(ai_suggestion())
        if what == "jobs":
            return self._json({"jobs": opt.jobs_view()})
        if what in ("summary", "downloads"):
            try:
                return self._json(json.load(open(os.path.join(str(so.OPT_DIR), what + ".json"), encoding="utf-8")))
            except (OSError, ValueError):
                return self._json({})
        if what == "reveal" and self.command == "POST":
            p = os.path.abspath(str(body.get("path", "")))
            if not os.path.exists(p):
                return self._json({"error": "not found"}, 404)
            subprocess.Popen(["explorer.exe", "/select,", p])
            return self._json({"ok": True})
        if what == "job" and self.command == "POST":
            kind = body.get("kind")
            if kind not in OPT_KINDS:
                return self._json({"error": "unknown job"}, 400)
            fix = lambda d: {("drives_" if k == "drives" else k): v for k, v in d.items() if k not in ("job", "self")}
            params = fix(body.get("params") or {})
            for sub in ("dupes", "large"):
                if isinstance(params.get(sub), dict):
                    params[sub] = fix(params[sub])
            return self._json({"id": opt.submit(kind, params).id})
        if what == "job":
            j = opt.jobs.get(arg("id"))
            return self._json(j.view() if j else {"error": "no such job"}, 200 if j else 404)
        if what == "cancel" and self.command == "POST":
            j = opt.jobs.get(body.get("id", ""))
            if j:
                j.cancel = True
            return self._json({"ok": bool(j)})
        if what == "runs":
            return self._json({"runs": opt.runs()})
        if what == "run":
            db = so.odb()
            return self._json({"ops": [dict(r) for r in db.execute("SELECT * FROM journal WHERE run=? ORDER BY seq",
                                                                    (arg("id"),))]})
        return self._send(404, b"not found", "text/plain")


def setup_logging() -> None:
    d = os.path.join(str(ix.APP_DIR), "logs")
    os.makedirs(d, exist_ok=True)
    h = logging.handlers.RotatingFileHandler(os.path.join(d, "app.log"), maxBytes=2 << 20, backupCount=3, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)
    log.setLevel(logging.INFO)


def main() -> int:
    ap = argparse.ArgumentParser(description="Sharxearch File Optimizer (local only)")
    ap.add_argument("--port", type=int, default=int(os.environ.get("SHARXEARCH_FILES_PORT", DEFAULT_PORT)))
    ap.add_argument("--open", action="store_true", help="open the optimizer in the browser")
    ap.add_argument("--no-scheduler", action="store_true", help="no automatic index refresh or extras")
    a = ap.parse_args()
    setup_logging()
    svc = Service()
    handler = type("BoundHandler", (Handler,), {"svc": svc, "port": a.port})
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", a.port), handler)
    except OSError as e:
        log.error("port %s busy (already running?): %s", a.port, e)
        if a.open:
            webbrowser.open(f"http://127.0.0.1:{a.port}/")
        return 1
    srv.daemon_threads = True
    if not a.no_scheduler:
        Scheduler(svc)
    log.info("Sharxearch File Optimizer on http://127.0.0.1:%s/", a.port)
    if a.open:
        webbrowser.open(f"http://127.0.0.1:{a.port}/")
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
