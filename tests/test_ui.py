"""Headless click-through of both pages against a sandbox server (own home, index of a sample folder, spare port).
Needs Playwright (pip install playwright) and Edge or Chrome; skipped otherwise. Read-only: no move/delete buttons."""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

import _common as T

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    print("SKIP: playwright is not installed (pip install playwright)")
    sys.exit(0)

if __name__ == "__main__":
    APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app")
    ROOTS = T.test_roots(1)                         # not under AppData: the optimizer never touches AppData
    sample = os.path.join(ROOTS[0], "sample")
    os.makedirs(os.path.join(sample, "Reports"))
    open(os.path.join(sample, "Reports", "quarterly budget 2025.txt"), "w").write("budget forecast for the garden project\n" * 20)
    open(os.path.join(sample, "Reports", "budget copy.txt"), "w").write("budget forecast for the garden project\n" * 20)
    open(os.path.join(sample, "broken.pdf"), "wb").write(b"\0" * 100000)
    import file_index as ix  # noqa: E402  (after _common set the sandbox paths)
    ix.ensure_dir()
    ix.CONF_PATH.write_text(json.dumps({"roots": [sample], "exclude": []}), encoding="utf-8")
    subprocess.run([sys.executable, os.path.join(APP, "file_index.py"), "scan"], capture_output=True, env=os.environ, timeout=300)

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = subprocess.Popen([sys.executable, os.path.join(APP, "server.py"), "--port", str(port), "--no-scheduler"], env=os.environ)
    base = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            urllib.request.urlopen(base + "/opt/settings", timeout=2)
            break
        except OSError:
            time.sleep(0.5)

    errors = []
    try:
        with sync_playwright() as p:
            b = None
            for ch in ("msedge", "chrome"):
                try:
                    b = p.chromium.launch(channel=ch, headless=True)
                    break
                except Exception:
                    continue
            if b is None:
                print("SKIP: neither Edge nor Chrome is installed")
                sys.exit(0)
            pg = b.new_page(viewport={"width": 1300, "height": 900})
            pg.on("pageerror", lambda e: errors.append(str(e)))
            # search page
            pg.goto(base + "/search")
            pg.fill("#q", "garden budget")
            pg.click("form button")
            pg.wait_for_selector("#out li", timeout=20000)
            T.check("search finds the sample files by their text", pg.locator("#out li").count() >= 2)
            # optimizer page
            pg.goto(base + "/")
            pg.wait_for_selector("#drives .card")
            T.check("Drives tab: drive cards, space-saved counters", pg.locator("#drives .card").count() >= 1 and pg.locator("#stats .card").count() == 4)
            T.check("'All' toggles on the filter rows", pg.locator("label.all").count() >= 6)
            pg.click('#tabs button[data-s="broken"]')
            pg.click("#k-run")
            pg.wait_for_selector("#k-out table.rt tbody tr", timeout=60000)
            T.check("Broken files: the all-zeros PDF is listed", "broken.pdf" in pg.inner_text("#k-out tbody"))
            T.check("sticky table header", pg.evaluate("getComputedStyle(document.querySelector('#k-out thead th')).position") == "sticky")
            pg.locator("#k-out tbody tr").first.click(button="right")
            items = pg.locator("#ctx button").all_inner_texts()
            T.check("right-click menu: open location, quarantine, recycle, not-broken", any("Open file location" in i for i in items)
                    and any("Quarantine" in i for i in items) and any("Recycle" in i for i in items) and any("hide" in i for i in items))
            pg.keyboard.press("Escape")
            pg.click('#tabs button[data-s="settings"]')
            pg.wait_for_function("document.querySelector('#s-hours').value !== ''")
            T.check("Settings: automatic extras are off by default", not pg.is_checked("#s-weekly") and not pg.is_checked("#s-dl")
                    and pg.input_value("#s-expiry") == "0")
            T.check("Settings: model suggestion for this PC", "GB RAM" in pg.inner_text("#s-aisuggest"))
            pg.check("#s-weekly")
            pg.click("#s-save")
            pg.wait_for_timeout(500)
            T.check("Settings are saved", json.load(urllib.request.urlopen(base + "/opt/settings"))["weekly_summary"] is True)
            pg.click("#jobsbtn")
            pg.wait_for_selector("#jobspop .ex", timeout=10000)
            T.check("Jobs panel lists the broken-files job", "broken" in pg.inner_text("#jobspop"))
            b.close()
        T.check("no script errors on either page", not errors)
        for e in errors:
            print("  page error:", e)
        # the server refuses requests that don't look local (DNS rebinding / other web pages)
        req = urllib.request.Request(base + "/opt/settings", headers={"Host": "evil.example"})
        try:
            urllib.request.urlopen(req, timeout=5)
            T.check("foreign Host header refused", False)
        except urllib.error.HTTPError as e:
            T.check("foreign Host header refused", e.code == 403)
        req = urllib.request.Request(base + "/opt/settings", data=b"{}", headers={"Origin": "https://evil.example",
                                                                                  "Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5)
            T.check("cross-site POST refused", False)
        except urllib.error.HTTPError as e:
            T.check("cross-site POST refused", e.code == 403)
    finally:
        srv.terminate()
        srv.wait(timeout=10)
        T.cleanup(ROOTS)
    T.finish()
