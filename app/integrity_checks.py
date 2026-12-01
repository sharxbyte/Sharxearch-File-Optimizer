"""Cheap corruption checks, run before Sharxearch tries to read a file.

Only the first and last 64 KB (plus a few header fields) are read, so a check costs about the same as
opening the file. Each check looks for what a damaged file typically lacks: the right signature, an
end marker, a complete archive directory, an MP4 index, or any data at all (all zeros).

    check(path, ext, size) -> None                          # looks fine (or the type isn't checked)
                           -> ("broken" | "suspect", why)    # broken = certain, suspect = probably
                           -> ("encrypted", why)             # password-protected / scrambled: never read
    raises Unchecked                                         # locked / no permission: try again later
"""
from __future__ import annotations

import os
import struct

HEAD = 65536
TAIL = 66000                        # ZIP end record + up to 64 KB of comment

ZIP_EXT = {"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp", "epub", "jar", "apk", "3mf",
           "xps", "oxps", "cbz", "vsix", "nupkg", "kmz", "aab", "ipa", "appx", "msix"}
OFFICE_ZIP = {"docx", "xlsx", "pptx", "docm", "xlsm", "pptm"}
OLE_EXT = {"doc", "xls", "ppt", "msi", "msg", "pub", "vsd"}
ISO_BMFF = {"mp4", "m4v", "mov", "m4a", "3gp", "3g2", "heic", "heif", "avif", "mp4v"}
NEEDS_MOOV = {"mp4", "m4v", "mov", "m4a", "3gp", "3g2", "mp4v"}
SIGS = {                            # ext -> accepted leading bytes
    "pdf": None,                    # handled separately (header may sit after a little junk)
    "7z": [b"7z\xbc\xaf\x27\x1c"],
    "rar": [b"Rar!\x1a\x07"],
    "gz": [b"\x1f\x8b"], "tgz": [b"\x1f\x8b"],
    "bz2": [b"BZh"], "xz": [b"\xfd7zXZ\x00"], "zst": [b"\x28\xb5\x2f\xfd"],
    "jpg": [b"\xff\xd8\xff"], "jpeg": [b"\xff\xd8\xff"], "jfif": [b"\xff\xd8\xff"],
    "png": [b"\x89PNG\r\n\x1a\n"],
    "gif": [b"GIF87a", b"GIF89a"],
    "bmp": [b"BM"],
    "tif": [b"II*\x00", b"MM\x00*"], "tiff": [b"II*\x00", b"MM\x00*"],
    "psd": [b"8BPS"],
    "webp": [b"RIFF"], "wav": [b"RIFF", b"RF64"], "avi": [b"RIFF"],
    "mkv": [b"\x1a\x45\xdf\xa3"], "webm": [b"\x1a\x45\xdf\xa3"],
    "flac": [b"fLaC", b"ID3"],
    "ogg": [b"OggS"], "opus": [b"OggS"], "oga": [b"OggS"],
    "exe": [b"MZ"], "dll": [b"MZ"],
    "sqlite": [b"SQLite format 3\x00"], "sqlite3": [b"SQLite format 3\x00"],
}
CHECK_EXT = set(SIGS) | ZIP_EXT | OLE_EXT | ISO_BMFF | {"mp3"}
OLE_SIG = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
BAD_IO = {23, 1117, 483, 1392}      # CRC error, I/O device error, device hardware error, corrupt structure
TRUNC = "probably an incomplete download, copy or recording"


class Unchecked(Exception):
    """The file couldn't be opened right now (in use or no permission): not a sign of damage."""


def _webpage(head: bytes) -> bool:
    h = head[:512].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    return h.startswith((b"<!doctype html", b"<html", b"<head", b"<?xml version")) and b"<svg" not in h[:400]


def _entropy(b: bytes) -> float:
    """Bits per byte: ~8 for encrypted or random data, far lower for any real file format's header."""
    from math import log2
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    return -sum(c / n * log2(c / n) for c in counts if c)


def _scrambled(head: bytes) -> bool:
    return len(head) >= 1024 and _entropy(head[:4096]) > 7.6


ENCRYPTED_WHY = ("no recognisable format: the contents look random. Usually an unfinished download (space reserved "
                 "but never filled), garbled recovered data, or a file scrambled by some encryption tool")


def _texty(head: bytes) -> bool:
    sample = head[:4096]
    return bool(sample) and sum(32 <= b < 127 or b in (9, 10, 13) for b in sample) / len(sample) > 0.95


def check(path: str, ext: str, size: int | None = None) -> tuple[str, str] | None:
    ext = ext.lower()
    if ext not in CHECK_EXT:
        return None
    try:
        if size is None:
            size = os.path.getsize(path)
        if size == 0:
            return "broken", "empty file (0 bytes): the data never got written"
        with open(path, "rb") as f:
            head = f.read(HEAD)
            if size > HEAD:
                f.seek(max(HEAD, size - TAIL))
                tail = f.read()
            else:
                tail = head
            return _inspect(f, ext, size, head, tail)
    except PermissionError as e:
        raise Unchecked(str(e)) from e
    except OSError as e:
        if getattr(e, "winerror", None) in BAD_IO:
            return "broken", f"disk read error ({e.strerror}): the drive may have bad sectors"
        if getattr(e, "winerror", None) in (32, 33):       # sharing / lock violation: someone has it open
            raise Unchecked(str(e)) from e
        raise Unchecked(str(e)) from e


def _inspect(f, ext: str, size: int, head: bytes, tail: bytes) -> tuple[str, str] | None:
    if not head.strip(b"\x00") and not tail.strip(b"\x00"):
        where = "the contents are" if size <= HEAD + TAIL else "the start and end are"
        return "broken", f"{where} all zeros (failed copy, interrupted download or disk error)"
    if _webpage(head) and ext not in OLE_EXT:
        return "broken", "it is actually a web page (an error or login page was saved instead of the real file)"

    if ext == "pdf":
        if b"%PDF-" not in head[:1024]:
            if _scrambled(head):
                return "suspect", ENCRYPTED_WHY
            return "broken", "not a PDF: the %PDF header is missing"
        if b"/Encrypt" in head or b"/Encrypt" in tail:
            return "encrypted", "password-protected PDF"
        if b"%%EOF" not in tail:
            return "suspect", f"the PDF's end marker is missing: it was cut off ({TRUNC})"
        return None

    if ext in ZIP_EXT:
        if head[:4] not in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
            if ext in OFFICE_ZIP and head[:8] == OLE_SIG:
                return "encrypted", "password-protected Office file"
            if _scrambled(head):
                return "suspect", ENCRYPTED_WHY
            return "broken", f"not a valid {ext.upper()} (ZIP) file: wrong signature"
        if head[:4] == b"PK\x03\x04" and struct.unpack_from("<H", head, 6)[0] & 1:
            return "encrypted", "password-protected archive"
        at = tail.rfind(b"PK\x05\x06")
        if at < 0 or len(tail) - at < 22:
            return "broken", f"the archive's directory at the end is missing: it was cut off ({TRUNC})"
        cd_size, cd_off = struct.unpack_from("<II", tail, at + 12)
        if cd_off != 0xFFFFFFFF and cd_off + cd_size > size:
            return "broken", f"the archive points past the end of the file: it was cut off ({TRUNC})"
        return None

    if ext in OLE_EXT:
        if head[:8] == OLE_SIG:
            return None
        if _texty(head) or head[:4] in (b"PK\x03\x04",) or head[:5] == b"{\\rtf":
            return None                                    # HTML/CSV/RTF/XML exports saved as .xls/.doc open fine
        if _scrambled(head):
            return "suspect", ENCRYPTED_WHY
        return "broken", f"not a valid {ext.upper()} file: wrong signature"

    if ext in ISO_BMFF:
        if head[4:8] not in _BMFF_TOP and _scrambled(head):
            return "suspect", ENCRYPTED_WHY
        return _bmff(f, ext, size, head)

    if ext == "mp3":
        if head[:3] == b"ID3" or (head[0] == 0xFF and head[1] & 0xE0 == 0xE0):
            return None
        if _scrambled(head):
            return "suspect", ENCRYPTED_WHY
        return "suspect", "doesn't start like MP3 audio"

    sigs = SIGS.get(ext)
    if sigs and not any(head.startswith(s) for s in sigs):
        if any(head.startswith(s) for other in SIGS.values() if other for s in other) or head[4:8] in _BMFF_TOP:
            return None                                    # a valid file of another type, just misnamed: opens fine
        if _scrambled(head):
            return "suspect", ENCRYPTED_WHY
        return "broken", f"not a valid {ext.upper()} file: wrong signature"

    if ext == "rar" and head[:8] == b"Rar!\x1a\x07\x01\x00":      # RAR5: is the first block an encryption header?
        pos = 12                                           # skip signature + header CRC32
        for _ in range(2):                                 # header size, then header type (vints)
            val, shift = 0, 0
            while pos < len(head):
                byte = head[pos]; pos += 1
                val |= (byte & 0x7F) << shift; shift += 7
                if not byte & 0x80:
                    break
        if val == 4:
            return "encrypted", "password-protected archive (encrypted file names)"

    if ext == "7z":
        if size < 32:
            return "broken", f"truncated: only {size} bytes ({TRUNC})"
        off, sz = struct.unpack_from("<QQ", head, 12)
        if off == 0 and sz == 0:
            return "broken", "7-Zip never finished writing this archive (its index is empty)"
        if 32 + off + sz > size:
            return "broken", f"truncated: the archive's index lies past the end of the file ({TRUNC})"
    elif ext in ("jpg", "jpeg", "jfif"):
        motion = any(m in head for m in (b"MotionPhoto", b"MicroVideo", b"GCamera:Motion"))
        if b"\xff\xd9" not in tail and not motion and b"SEFT" not in tail[-64:]:
            return "suspect", f"the end-of-image marker is missing: the picture is probably cut off ({TRUNC})"
    elif ext == "png":
        if b"IEND" not in tail[-4096:]:
            return "suspect", f"the end chunk (IEND) is missing: the image is cut off ({TRUNC})"
    elif ext == "gif":
        if tail.rstrip(b"\x00")[-1:] != b";":
            return "suspect", f"the GIF's end marker is missing ({TRUNC})"
    elif ext in ("webp", "wav", "avi") and head[:4] == b"RIFF":
        declared = struct.unpack_from("<I", head, 4)[0] + 8
        if declared > size:
            sev = "broken" if ext == "webp" else "suspect"
            return sev, f"shorter than its header says ({size:,} of {declared:,} bytes): {TRUNC}"
        if ext != "webp" and declared <= 8:
            return "suspect", "the recording was never finalised (header length is zero)"
    elif ext == "bmp" and len(head) >= 6:
        declared = struct.unpack_from("<I", head, 2)[0]
        if declared > size:
            return "broken", f"shorter than its header says ({size:,} of {declared:,} bytes): {TRUNC}"
    return None


_BMFF_TOP = {b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"pnot", b"uuid", b"meta", b"moof", b"mfra",
             b"sidx", b"styp", b"pdin", b"junk", b"PICT"}


def _bmff(f, ext: str, size: int, head: bytes) -> tuple[str, str] | None:
    """Walk the top-level boxes of an MP4/MOV/HEIC: cheap seeks, no decoding."""
    if head[4:8] not in _BMFF_TOP:
        return "broken", f"not a valid {ext.upper()} file: wrong signature"
    pos, seen, n = 0, set(), 0
    truncated = None
    while pos < size and n < 2000:
        n += 1
        f.seek(pos)
        hdr = f.read(16)
        if len(hdr) < 8:
            truncated = "a few stray bytes at the end"
            break
        sz, typ = struct.unpack(">I4s", hdr[:8])
        if sz == 1:
            if len(hdr) < 16:
                truncated = "a box header is cut off"
                break
            sz = struct.unpack(">Q", hdr[8:16])[0]
        elif sz == 0:
            sz = size - pos
        if sz < 8 or not all(32 <= c < 127 for c in typ):
            if typ == b"\x00\x00\x00\x00" and not hdr.strip(b"\x00"):
                truncated = "zero-filled data at the end"     # preallocated by a recorder that then stopped
            else:
                return "broken", "the file's internal structure is damaged"
            break
        seen.add(typ)
        if pos + sz > size:
            truncated = f"the '{typ.decode()}' section runs past the end"
            break
        pos += sz
    if ext in NEEDS_MOOV and b"moov" not in seen:
        return "broken", ("the playback index (moov) is missing, so it won't play: the recording or download was "
                          "interrupted" + (f" ({truncated})" if truncated else ""))
    if truncated:
        return "suspect", f"cut off: {truncated} ({TRUNC}); it may play up to the cut"
    return None


# ------------------------------------------------------------------ repair advice (works without the AI)

_NO_DATA = ("The data isn't in this file, so no tool can rebuild it from here. Look for another copy (listed above), "
            "your backups, cloud version history (OneDrive / Google Drive keep old versions), or right-click the "
            "original folder > Properties > Previous Versions.")
_DISK = ("If several files on the same drive show this, check the drive: CrystalDiskInfo (free) shows its health, "
         "and `chkdsk X: /scan` (admin prompt) checks the file system without taking the drive offline.")


def advice(ext: str, problem: str) -> list[str]:
    """Plain-language repair suggestions for a flagged file, by type and problem."""
    ext, p = ext.lower(), problem.lower()
    out: list[str] = []
    if "all zeros" in p or "empty file" in p:
        return [_NO_DATA, _DISK]
    if "disk read error" in p:
        return ["Copy it off with a tool that retries bad sectors: GNU ddrescue (in WSL: `sudo apt install gddrescue`, "
                "then `ddrescue -r3 /mnt/x/file /mnt/y/file.rescued map.log`), or Roadkil's Unstoppable Copier.",
                "Back up the rest of that drive soon.", _DISK]
    if "web page" in p:
        return ["Open it in a text editor or browser to see the error it contains (expired link, login page, "
                "quota exceeded), then download the real file again from the original source.", _NO_DATA]
    if ext == "pdf":
        out += ["qpdf (free, https://qpdf.sourceforge.io): `qpdf broken.pdf fixed.pdf` rebuilds the cross-reference "
                "table, which fixes most 'damaged' PDFs.",
                "MuPDF: `mutool clean -gg broken.pdf fixed.pdf` repairs and garbage-collects the structure.",
                "Ghostscript: `gswin64c -o fixed.pdf -sDEVICE=pdfwrite broken.pdf` re-creates the PDF from every "
                "page it can still read.",
                "Quick try: open it in Chrome, Edge or Firefox (their viewers tolerate damage) and Print > Save as PDF."]
        if "cut off" in p:
            out.append("Pages after the cut are gone; the tools above recover the pages before it. " + _NO_DATA)
    elif ext in OFFICE_ZIP or ext in ("odt", "ods", "odp"):
        out += ["Word / Excel / PowerPoint: File > Open > Browse, select the file, click the arrow next to Open > "
                "Open and Repair.",
                "LibreOffice (free) often opens damaged Office files that Office refuses; then Save As a new file.",
                "The file is a ZIP inside: 7-Zip can open it (right-click > 7-Zip > Open archive) and extract "
                "word/document.xml (or xl/, ppt/) to rescue the text.",
                "Info-ZIP repair (Git Bash / WSL): `zip -FF broken.docx --out fixed.docx`."]
    elif ext in ZIP_EXT:
        out += ["Info-ZIP repair (Git Bash / WSL): `zip -FF broken.zip --out fixed.zip` rebuilds a missing directory "
                "from the entries that are present.",
                "7-Zip: open it and extract; it recovers every entry before the damage point.",
                "WinRAR: Tools > Repair archive also handles ZIP files."]
        if ext == "epub":
            out.append("Calibre can often open and convert a repaired EPUB.")
    elif ext == "7z":
        out += ["7-Zip can sometimes extract the files stored before the cut: `7z x -y broken.7z` and ignore the errors.",
                "A 7z archive keeps its index at the end, so a truncated one is hard to repair. " + _NO_DATA]
    elif ext == "rar":
        out += ["WinRAR: Tools > Repair archive (works best if the archive was created with a recovery record).",
                "7-Zip: `7z x -y broken.rar` extracts whatever is readable."]
    elif ext in ("gz", "tgz", "bz2", "xz", "zst"):
        out += ["Decompress as far as it goes (`7z x -y file` or `gzip -dc file > out`); data before the damage is "
                "usually recoverable.", _NO_DATA]
    elif ext in NEEDS_MOOV:
        if "moov" in p:
            out += ["untrunc (free, https://github.com/anthwlock/untrunc, Windows builds available): rebuilds the "
                    "missing index using a good reference video recorded by the same camera/app with the same "
                    "settings: `untrunc reference.mp4 broken.mp4`.",
                    "Commercial alternatives that use the same reference-file method: Grau GmbH Video Repair, "
                    "Stellar Repair for Video."]
        else:
            out += ["FFmpeg: `ffmpeg -err_detect ignore_err -i broken.mp4 -c copy fixed.mp4` re-wraps everything up to "
                    "the cut into a clean file.",
                    "VLC usually plays a cut-off file up to the damage."]
    elif ext in ("mkv", "webm"):
        out += ["MKVToolNix (free): remux with mkvmerge, which skips damaged clusters.",
                "FFmpeg: `ffmpeg -err_detect ignore_err -i broken.mkv -c copy fixed.mkv`."]
    elif ext in ("jpg", "jpeg", "jfif"):
        out += ["A cut-off JPEG still opens: the bottom shows grey. GIMP, Paint.NET or IrfanView can open it and save "
                "the readable part (crop the grey band).",
                "JPEGsnoop (free) shows exactly where the damage starts; JPEG-Repair Toolkit can fix header damage "
                "using a reference photo from the same camera."]
    elif ext in ("png", "gif", "webp", "bmp", "tif", "tiff", "psd"):
        out += ["GIMP or IrfanView often load the readable part of a damaged image; save it as a new file.",
                "pngcheck (for PNG) reports which chunk is damaged." if ext == "png" else
                "Photopea (in the browser) opens many partly damaged PSD/TIFF files." if ext in ("psd", "tif", "tiff")
                else "XnView MP is another tolerant viewer to try."]
    elif ext in ("wav", "avi", "mp3", "flac", "ogg", "opus", "oga", "m4a"):
        out += ["Audacity: File > Import > Raw Data reads audio with a damaged header (match the sample rate).",
                "FFmpeg: `ffmpeg -err_detect ignore_err -i broken.ext -c copy fixed.ext` (or re-encode if copy fails).",
                "For a WAV/AVI 'never finalised' by a recorder: FFmpeg re-wrapping as above writes the correct length."]
    elif ext in ("exe", "dll", "msi"):
        out += ["Installers and programs can't be repaired safely: download a fresh copy from the publisher."]
    elif ext in ("sqlite", "sqlite3"):
        out += ["SQLite (3.29+): `sqlite3 broken.sqlite \".recover\" | sqlite3 fixed.sqlite` salvages readable rows."]
    elif ext in OLE_EXT:
        out += ["Word / Excel / PowerPoint: File > Open > Browse, select the file, arrow next to Open > Open and Repair.",
                "LibreOffice often opens damaged old-format Office files."]
    if not out:
        out.append(_NO_DATA)
    elif "cut off" in p or "truncated" in p or "past the end" in p:
        out.append("For the missing part: " + _NO_DATA)
    return out
