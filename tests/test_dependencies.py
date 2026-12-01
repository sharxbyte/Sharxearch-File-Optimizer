"""Moving a file that a shortcut, a registry value, a JSON setting and a video project point at: every reference
is updated, a link is left at the old path, and undo puts everything back. Look-alike paths are left alone."""
import json
import os
import time
import winreg

import _common as T
import pythoncom
import move_dependencies as deps
import optimizer as so

if __name__ == "__main__":
    base = T.test_roots(1)[0]
    root = os.path.join(base, "deps")
    os.makedirs(root + r"\proj media")
    os.makedirs(root + r"\archive")
    src = root + r"\proj media\clip 01.mp4"
    open(src, "wb").write(os.urandom(4096))
    lnk, cfg, kd = root + r"\clip.lnk", root + r"\app-settings.json", root + r"\edit.kdenlive"
    pythoncom.CoInitialize()
    link, pf = deps._shell_link()
    link.SetPath(src)
    link.SetWorkingDirectory(root + r"\proj media")
    pf.Save(lnk, 0)
    json.dump({"last": src, "dir": root + r"\proj media"}, open(cfg, "w"))
    open(kd, "w", encoding="utf-8").write(f'<mlt><producer><property name="resource">{src.replace(chr(92), "/")}</property></producer></mlt>')
    K = r"Software\SharxearchFilesDepsTest"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, K) as k:
        winreg.SetValueEx(k, "Recent", 0, winreg.REG_SZ, f'"{src}" --open')
        winreg.SetValueEx(k, "Other", 0, winreg.REG_SZ, root + r"\proj media\clip 011.mp4")   # must NOT change

    orig = deps.Scanner._gather


    def gather(self):                     # the test's shortcut and files live outside the usual places: add them
        orig(self)
        self.lnks.append((lnk, deps.read_lnk(lnk)))
        for f in (cfg, kd):
            self.cache.update_one(f)


    deps.Scanner._gather = gather
    opt = so.Optimizer(ai=None)


    def run(kind, **p):
        j = opt.submit(kind, p)
        while j.state in ("queued", "running"):
            time.sleep(0.2)
        assert j.state == "done", (j.state, j.error)
        return j.result


    try:
        t0 = time.time()
        a = run("assess", paths=[src])["deps"][src]
        print(f"dependency scan took {time.time() - t0:.1f}s")
        T.check("finds the shortcut, registry value, settings file and project", a["refs"] >= 4)
        T.check("warns that the file is part of a project", any("project" in r for r in a["risks"]))
        st = os.stat(src)
        res = run("apply", ops=[{"op": "move", "src": src, "dst_dir": root + r"\archive", "size": st.st_size,
                                 "mtime": st.st_mtime, "link": True}], label="deps test")
        new = root + r"\archive\clip 01.mp4"
        T.check("file moved", os.path.exists(new))
        T.check("shortcut repointed", deps.read_lnk(lnk)["target"].lower() == new.lower())
        T.check("registry value repointed", new in deps.reg_get(K, "Recent")[0])
        T.check("look-alike registry path untouched", deps.reg_get(K, "Other")[0].endswith(r"proj media\clip 011.mp4"))
        T.check("JSON setting repointed (folder setting untouched)", json.load(open(cfg))["last"] == new and
                json.load(open(cfg))["dir"] == root + r"\proj media")
        T.check("project file repointed", new.replace("\\", "/") in open(kd, encoding="utf-8").read())
        T.check("link left at the old path", os.path.islink(src) and open(src, "rb").read() == open(new, "rb").read())
        run("undo", run=res["run"])
        T.check("undo: file back, link gone", os.path.isfile(src) and not os.path.islink(src) and not os.path.exists(new))
        T.check("undo: shortcut and registry restored", deps.read_lnk(lnk)["target"].lower() == src.lower()
                and deps.reg_get(K, "Recent")[0] == f'"{src}" --open')
        T.check("undo: settings and project restored", json.load(open(cfg))["last"] == src and
                src.replace("\\", "/") in open(kd, encoding="utf-8").read())
    finally:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, K)
        T.cleanup([base])
    T.finish()
