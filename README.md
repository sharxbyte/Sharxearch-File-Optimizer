<p align="center"><img src="docs/file-optimizer-icon-1024.png" width="160" alt=""></p>

# Sharxearch File Optimizer

A private search engine for the files on your Windows PC, and a careful cleanup tool built on top of it. It finds
duplicates, space hogs, damaged files, outdated installers and leftovers of old Windows installs, and helps you tidy them
without breaking anything. It all runs on your PC; nothing is uploaded.

These were programmed using Visual Studio Code, with the assistance of Claude Code.

## Install

Open PowerShell (no need to run it as administrator) and paste:

```powershell
irm https://raw.githubusercontent.com/sharxbyte/Sharxearch-File-Optimizer/main/install.ps1 | iex
```

The installer works like this:
- **Questions first.** It asks a few questions, such as where to keep the index, so it never stops to ask later.
- **One admin prompt at most, and only if something needs it.** That prompt covers:
  - installing Python and 7-Zip with winget, if they're missing;
  - turning on Developer Mode, so the optimizer can leave links behind without admin rights;
  - turning on long paths;
  - reserving the app's port;
  - the optional OneDrive policy and Defender exclusion.
- **Everything else as you:**
  - a hash-checked Python environment;
  - the index folder, readable only by your account;
  - a logon task that runs hidden, as you, never as SYSTEM;
  - desktop and Start-menu shortcuts.

Other ways to run it:

```powershell
# unattended, with your own index location
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/sharxbyte/Sharxearch-File-Optimizer/main/install.ps1))) -Yes -IndexDir 'D:\Sharxearch-Files-Index'

# from a clone: preview every change without making it, then install
powershell -ExecutionPolicy Bypass -File .\install.ps1 -WhatIf
powershell -ExecutionPolicy Bypass -File .\install.ps1

# remove (keeps your index unless you add -DeleteIndex; reverts the admin settings it changed)
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

Requirements: Windows 10 or 11. winget (App Installer) is only needed if Python 3.10+ or 7-Zip are missing.

## Use it

Open **Sharxearch File Search** or **Sharxearch File Optimizer** from the Start menu. Both run locally at
`http://127.0.0.1:38472/` and can't be reached from other devices.

The first scan starts within a minute and runs in the background at low priority. The Drives tab shows its progress.

### Search
- Searches file names, folders and the text inside documents: text and code, PDF, Office, OpenDocument, EPUB and RTF.
- With **AI** on, a request like "tax PDFs from last spring" becomes keywords, file types and dates. **Ask about these files** answers from the matching files' contents, with citations.

### File Optimizer

| Tab | What it does |
|---|---|
| **Duplicates** | Groups identical files by content. It keeps one copy per physical disk, plus a set number of copies on separate disks (backups are preferred). |
| **Large files** | Filters by drive, type, and "not opened / not modified / new within N days" (0 = all time). It suggests folders that already hold similar files. |
| **Backups** | Packs folders named like backups into verified `.7z` archives with a dated description file beside each one. |
| **Broken files** | Finds damaged files: cut-off downloads, archives or Office files missing their directory, videos missing their index, all-zero files, error pages saved under a file's name. It can move them aside with a `fixing <name> suggested utilities.txt` note. Password-protected files are skipped, not reported. |
| **Installers & updates** | Keeps the newest installer of each product and removes older versions and copies, including driver installers for hardware you no longer have. It lists installed programs with available updates and updates the ones you pick, in one batch with one admin prompt. |
| **Old Windows** | Deletes `Windows.old` and old Windows installs on other drives by taking ownership (one admin prompt; this can't be undone). User folders are never deleted. They can be merged into your current profile instead. |
| **Local folders** | With **Keep everything local** on (the default), moves Desktop, Documents and Pictures back out of OneDrive, and can stop OneDrive from taking them over again. |
| **Auto-mode** | Applies only the confident suggestions, as one undoable run. |
| **History & undo** | Every run, and an Undo button for each. |
| **Settings** | The AI server, index schedule and exclusions, protected paths, and the optional automatic tasks. |

Every results table has:
- select-all, a sticky header, and sortable, hideable columns (the layout is remembered);
- a filter box and CSV export;
- a right-click menu: open file location, copy path, quarantine, delete to Recycle Bin, or **"doesn't belong here"**, which keeps that file or folder out of future results in that tab (for example a project's snapshot folder that isn't a backup).

### Safety
- **Quarantine, not deletion:** removing a file moves it to `<drive>:\Sharxearch-Quarantine\<run>` on the same drive. Space is freed only when you empty the quarantine, which sends it to the Recycle Bin.
- **Undo:** every change is logged, and Undo puts files back.
- **Dependency checks before a move:** it finds shortcuts, registry settings, program settings and project files that point at a file. After the move it updates them and can leave a link at the old place, so programs still find the file.
- **Safe cross-drive moves:** files are copied, verified, then removed from the source.
- **Never touched:** Windows and program folders, AppData, game libraries, anything you add under **Settings → Never touch**, and OneDrive cloud-only files.

### AI (optional)
AI works with any OpenAI-compatible server running on this PC, such as [LM Studio](https://lmstudio.ai). Small models are enough. The installer and the Settings tab suggest a size for your hardware:
- typically a 3–4B instruct model at 4-bit (about 2.5–4 GB), such as Qwen3 4B, Phi-4 mini or Gemma 3 4B;
- a 7–9B model if you have the memory to spare.

Every feature also works with AI turned off. File contents are only ever sent to a server on `127.0.0.1`.

### Automatic tasks
The index refreshes every 6 hours (set 0 in Settings to scan only when you press Rescan). The rest are **off by
default**; turn them on in Settings:
- **Weekly check:** runs the read-only analyses and shows a summary on the Drives tab.
- **Quarantine expiry:** empties quarantine runs older than N days into the Recycle Bin.
- **Downloads watch:** when a newer installer of a program lands in Downloads, suggests removing the older ones. You confirm.

## Privacy
- The index, settings and logs stay on your PC.
- The index folder is readable only by your account, SYSTEM and Administrators.
- The only network use is the Installers tab's optional update check through winget, and only when you ask for it.

## Development

```powershell
python tests\run_tests.py      # sandbox tests: their own index, test folders on your drives, all cleaned up afterwards
```

`test_ui.py` also needs `pip install playwright` and Edge or Chrome.

The code lives in `app/`:

| File | Role |
|---|---|
| `server.py` | Web server, scheduler, local AI client |
| `file_index.py` | The index |
| `integrity_checks.py` | Damaged-file detection |
| `move_dependencies.py` | Reference checks and rewrites |
| `system_cleanup.py` | Installers, old Windows, OneDrive folders |
| `optimizer.py` | Duplicates, large files, backups, journal and undo |
| `web/` | The two pages |

## License
GNU General Public License v3.0 (GPL-3.0). See [LICENSE](LICENSE).
