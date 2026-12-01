"""End-to-end: index a throwaway folder tree, then duplicates (redundancy rules), quarantine + undo, protected paths,
moves with verification, backups (7z + description, if 7-Zip is installed), broken files + repair notes."""
import json
import os

import _common as T
import file_index as ix
import optimizer as so

if __name__ == "__main__":
    roots = T.test_roots(3)
    A, B, C = (roots + roots[-1:] * 3)[:3]           # fewer drives: some roots are the same folder
    multi_disk = len({so.disk_of(r) for r in roots}) > 1
    print("test folders:", roots, "| separate physical disks:", multi_disk)
    data, big = os.urandom(2 << 20), os.urandom(3 << 20)
    files = {
        rf"{A}\Photos\Trip\beach.jpg": data, rf"{A}\Downloads\beach (1).jpg": data,
        rf"{B}\Photos Backup\beach.jpg": data, rf"{C}\Old Laptop Backup\beach.jpg": data,
        rf"{A}\MultiInstallGame\LIVE\Data.pak": big, rf"{A}\MultiInstallGame\TEST\Data.pak": big,
        rf"{A}\Downloads\movie-render.mp4": os.urandom(4 << 20),
        rf"{B}\Videos\Renders\older-render.mp4": os.urandom(1 << 20),
        rf"{C}\Old Laptop Backup\notes\todo.txt": b"backup notes 2019\n" * 100,
        rf"{A}\Docs\zeros.pdf": b"\0" * 200000,
        rf"{A}\Docs\copy-of-zeros\zeros.pdf": b"%PDF-1.4\n" + os.urandom(5000) + b"\n%%EOF",
    }
    for p, b in files.items():
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(b)
    ix.ensure_dir()
    ix.CONF_PATH.write_text(json.dumps({"roots": sorted(set(roots)), "exclude": []}), encoding="utf-8")
    st = ix.scan()
    T.check(f"index scan listed the test files ({st.get('total')})", st.get("total", 0) >= len(files))
    so.save_settings(protect=["\\multiinstallgame"])
    opt = so.Optimizer(ai=None)
    J = lambda: so.Job("t", {})
    drv = sorted({r[:2] for r in roots})

    # ---- duplicates
    res = opt.find_dupes(J(), drives_=drv, min_size=1 << 20, ai=False, redundancy=2)
    T.check("protected paths are never grouped", not any("multiinstallgame" in f["path"].lower() for g in res["groups"] for f in g["files"]))
    grp = [g for g in res["groups"] if g["name"].startswith("beach")]
    T.check("one set of 4 identical beach.jpg", len(grp) == 1 and len(grp[0]["files"]) == 4)
    g = grp[0]
    T.check("keeps the organised Photos copy", rf"{A}\Photos\Trip\beach.jpg" in g["keep"])
    T.check("removes the Downloads '(1)' copy", rf"{A}\Downloads\beach (1).jpg" in [r["path"] for r in g["remove"]])
    if multi_disk:
        T.check("keeps copies on separate disks", len({so.disk_of(p) for p in g["keep"]}) == len(g["keep"]) >= 2)

    # ---- quarantine + undo + index
    ops = [{"op": "quarantine", "src": r["path"], "size": g["size"],
            "mtime": next(f["mtime"] for f in g["files"] if f["path"] == r["path"])} for r in g["remove"]]
    ap = opt.apply(J(), ops=ops, label="test dupes")
    T.check(f"quarantined {len(ops)} copies", ap["done"] == len(ops) and all(not os.path.exists(r["path"]) for r in g["remove"]))
    db = ix.connect(readonly=True)
    T.check("index drops quarantined files", not db.execute("SELECT 1 FROM files WHERE path=?", (g["remove"][0]["path"],)).fetchone())
    db.close()
    try:
        opt.apply(J(), ops=[{"op": "quarantine", "src": rf"{A}\MultiInstallGame\TEST\Data.pak"}])
        T.check("protected file refused", False)
    except ValueError:
        T.check("protected file refused", True)
    un = opt.undo(J(), run=ap["run"])
    T.check("undo restores every copy", un["restored"] == len(ops) and all(os.path.exists(r["path"]) for r in g["remove"]))

    # ---- exclusions ("doesn't belong in this list")
    so.set_excluded("dupes", rf"{A}\Downloads" + "\\")
    res2 = opt.find_dupes(J(), drives_=drv, min_size=1 << 20, ai=False)
    T.check("excluded folder no longer appears in duplicates",
            not any(f["path"].startswith(rf"{A}\Downloads") for gg in res2["groups"] for f in gg["files"]))

    # ---- large files: move with verification + undo
    lg = opt.find_large(J(), drives_=drv, min_size=3 << 20, ai=False, days=0, check_deps=False)
    mv = [f for f in lg["files"] if f["name"] == "movie-render.mp4"]
    T.check("large file found (0 days = all time), protected excluded",
            len(mv) == 1 and not any("multiinstallgame" in f["path"].lower() for f in lg["files"]))
    dest = rf"{B}\Videos\Renders"
    ap2 = opt.apply(J(), ops=[{"op": "move", "src": mv[0]["path"], "dst_dir": dest, "size": mv[0]["size"],
                               "mtime": mv[0]["mtime"], "redirect": False}], label="test move")
    T.check("moved (verified when crossing drives)", ap2["done"] == 1 and os.path.exists(dest + r"\movie-render.mp4"))
    T.check("undo move", opt.undo(J(), run=ap2["run"])["restored"] == 1 and os.path.exists(mv[0]["path"]))
    for bad in (r"C:\Windows\Temp", r"C:\Program Files\X", os.path.expandvars(r"%LOCALAPPDATA%\x")):
        try:
            so.check_dest(bad)
            T.check("refuses destination " + bad, False)
        except ValueError:
            T.check("refuses destination " + bad, True)

    # ---- backups
    bk = [b["path"] for b in opt.find_backups(J(), drives_=drv)["backups"]]
    T.check("finds backup-labelled folders", rf"{C}\Old Laptop Backup" in bk)
    if so.SEVEN_ZIP:
        a = opt.compress(J(), folders=[rf"{C}\Old Laptop Backup"], ai=False)["archives"][0]
        T.check("verified .7z + description written", os.path.exists(a["archive"]) and os.path.exists(a["description"]))
    else:
        print("SKIP backup compression (7-Zip not installed)")

    # ---- broken files: detect, move aside with a repair note, undo
    br = opt.find_broken(J(), drives_=drv)
    z = [f for f in br["files"] if f["path"] == rf"{A}\Docs\zeros.pdf"]
    T.check("all-zeros PDF flagged as damaged, with its other copy listed", z and z[0]["severity"] == "broken" and z[0]["copies"])
    apb = opt.apply(J(), ops=[{"op": "broken", "src": z[0]["path"], "size": z[0]["size"], "mtime": z[0]["mtime"],
                               "why": z[0]["why"], "severity": "broken", "copies": z[0]["copies"], "note": True, "ai": False}])
    moved = os.path.join(A[:3], so.BROKEN, z[0]["path"][3:])
    note = os.path.join(os.path.dirname(moved), "fixing zeros.pdf suggested utilities.txt")
    T.check("moved to the Broken folder with a repair note", os.path.exists(moved) and os.path.exists(note))
    T.check("undo returns it and removes the note", opt.undo(J(), run=apb["run"])["restored"] == 2 and os.path.exists(z[0]["path"]) and not os.path.exists(note))

    st = opt.stats()
    T.check("space-saved counter leaves out undone runs", st["removed_files"] == 0 and st["moved_files"] == 0)
    T.cleanup(roots, runs=[ap["run"], ap2["run"]])
    T.finish()
