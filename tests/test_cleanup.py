"""Sandbox: move a known folder out of a fake OneDrive (registry under a test key), merge a fake old user profile,
and run the old-Windows delete script (without elevation) against sandbox folders, including its refusals."""
import os
import subprocess
import time
import winreg

import _common as T
import move_dependencies as deps
import optimizer as so
import system_cleanup as c

if __name__ == "__main__":
    base = T.test_roots(1)[0]
    od, local = base + r"\OneDrive docs", base + r"\local"
    os.makedirs(od + r"\Desktop\sub")
    os.makedirs(local + r"\Desktop")
    open(od + r"\Desktop\note.txt", "w").write("hello")
    open(od + r"\Desktop\sub\pic.png", "wb").write(os.urandom(2000))
    open(local + r"\Desktop\note.txt", "w").write("hello")          # identical: quarantined, not duplicated

    KEY = r"Software\SharxearchFilesKFTest"                          # stands in for the real User Shell Folders key
    c.USF, c.SF = KEY + r"\USF", KEY + r"\SF"
    for k in (c.USF, c.SF):
        winreg.CreateKey(winreg.HKEY_CURRENT_USER, k).Close()
    deps.reg_set(c.USF, "Desktop", winreg.REG_EXPAND_SZ, od + r"\Desktop")
    deps.reg_set(c.SF, "Desktop", winreg.REG_SZ, od + r"\Desktop")
    c.local_default = lambda name: os.path.join(local, name)
    c.onedrive_roots = lambda: [od]
    _in_od = c.in_onedrive
    so.in_onedrive = c.in_onedrive = (lambda p, roots=None: _in_od(p, [od]))
    opt = so.Optimizer(ai=None)


    def run(kind, **p):
        j = opt.submit(kind, p)
        while j.state in ("queued", "running"):
            time.sleep(0.2)
        assert j.state == "done", (kind, j.state, j.error)
        return j.result


    try:
        desk = next(x for x in run("folders")["folders"] if x["name"] == "Desktop")
        T.check("Desktop detected as being in OneDrive", desk["onedrive"] and desk["suggest"])
        r = run("relocate", name="Desktop", target=local + r"\Desktop", link=True)
        T.check("files moved, identical one not duplicated", os.path.exists(local + r"\Desktop\sub\pic.png") and r["identical"] == 1)
        T.check("Windows' record of the folder updated", os.path.expandvars(deps.reg_get(c.USF, "Desktop")[0]) == local + r"\Desktop")
        T.check("junction left at the old place", os.lstat(od + r"\Desktop").st_file_attributes & 0x400)
        run("undo", run=r["run"])
        T.check("undo: files and registry back", os.path.isfile(od + r"\Desktop\sub\pic.png") and
                deps.reg_get(c.USF, "Desktop")[0] == od + r"\Desktop" and not (os.lstat(od + r"\Desktop").st_file_attributes & 0x400))

        old = base + r"\OldDrive\Users\olduser"
        os.makedirs(old + r"\Documents\taxes")
        os.makedirs(old + r"\AppData\Roaming\x")
        open(old + r"\Documents\taxes\2019.pdf", "wb").write(b"%PDF-1.4 old")
        fake = {"installs": [], "leftovers": [], "profiles": [{"path": old, "user": "olduser", "origin": "test", "folders": [
            {"src": old + r"\Documents", "dst": local + r"\Documents", "name": "Documents"}]}]}
        opt.find_oldos = lambda job, **k: fake
        m = run("merge", pairs=[{"src": old + r"\Documents", "dst": local + r"\Documents"}])
        T.check("old profile merged", os.path.isfile(local + r"\Documents\taxes\2019.pdf") and m["moved"] == 1)
        run("undo", run=m["run"])
        T.check("undo merge", os.path.isfile(old + r"\Documents\taxes\2019.pdf"))

        victim = base + r"\Windows.old\Program Files"
        os.makedirs(victim + r"\App")
        open(victim + r"\App\x.dll", "wb").write(b"x")
        subprocess.run(["attrib", "+r", "+h", victim + r"\App\x.dll"])
        fake["installs"] = [{"root": base + r"\Windows.old", "parts": [
            {"path": victim, "kind": "system"}, {"path": r"C:\Windows", "kind": "system"},
            {"path": base + r"\Windows.old\Users", "kind": "system"}]}]

        def not_elevated(job, script, label, progress=None):   # the real one asks for UAC; the script is the same
            ps1, log = os.path.join(T.HOME, "t.ps1"), os.path.join(T.HOME, "t.log")
            open(ps1, "w", encoding="utf-8-sig").write(f"$log = '{log}'\n" + script)
            subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1], capture_output=True)
            return open(log, encoding="utf-8-sig").read()
        opt._elevated = not_elevated
        d = run("delete_oldos", paths=[victim, r"C:\Windows", base + r"\Windows.old\Users"])
        T.check("old system folder deleted (ownership taken, read-only/hidden files too)", d["deleted"] == [victim] and not os.path.exists(victim))
        T.check("refuses the running Windows and any Users folder", r"C:\Windows" in d["refused"] and
                any("Users" in x for x in d["refused"]) and os.path.isdir(r"C:\Windows"))
    finally:
        for k in (c.USF, c.SF, KEY):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, k)
            except OSError:
                pass
        T.cleanup([base])
    T.finish()
