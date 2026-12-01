"""Corruption / encryption checks on hand-made good and damaged files."""
import io
import os
import struct
import zipfile
import zlib

import _common as T
import integrity_checks as I

if __name__ == "__main__":
    D = os.path.join(T.HOME, "integrity")
    os.makedirs(D)


    def w(name, data):
        open(os.path.join(D, name), "wb").write(data)
        return name


    def png(w_=8, h=8):
        raw = b"".join(b"\x00" + b"\x80\x40\x20" * w_ for _ in range(h))
        chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w_, h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


    jpg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + bytes(range(256)) * 40 + b"\xff\xd9"
    cases = {}
    good_pdf = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
    cases[w("good.pdf", good_pdf)] = None
    cases[w("trunc.pdf", good_pdf[:20] + bytes(range(256)) * 800)] = "suspect"
    cases[w("html.pdf", b"<!DOCTYPE html><html><body>Access denied</body></html>")] = "broken"
    cases[w("zero.pdf", b"\0" * 300000)] = "broken"
    cases[w("empty.jpg", b"")] = "broken"
    cases[w("good.jpg", jpg)] = None
    cases[w("trunc.jpg", jpg[:len(jpg) // 2])] = "suspect"
    cases[w("good.png", png())] = None
    cases[w("trunc.png", png()[:-30])] = "suspect"
    cases[w("renamed.png", jpg)] = None                     # a valid JPEG with the wrong extension opens fine
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("[Content_Types].xml", "x" * 5000)
        z.writestr("word/document.xml", os.urandom(80000).hex())
    dx = b.getvalue()
    cases[w("good.docx", dx)] = None
    cases[w("trunc.docx", dx[:len(dx) // 2])] = "broken"
    cases[w("encrypted.docx", I.OLE_SIG + os.urandom(5000))] = "encrypted"
    cases[w("export.xls", b"<html><table><tr><td>1</td></tr></table></html>")] = None
    cases[w("garbage.doc", b"\x13\x37junk\x00\x01" * 600)] = "broken"
    h = b"7z\xbc\xaf\x27\x1c\x00\x04" + b"\0" * 4 + struct.pack("<QQ", 1_000_000, 100) + b"\0" * 4
    cases[w("trunc.7z", h + os.urandom(5000))] = "broken"
    cases[w("good.7z", b"7z\xbc\xaf\x27\x1c\x00\x04" + b"\0" * 4 + struct.pack("<QQ", 100, 20) + b"\0" * 4 + os.urandom(120))] = None
    box = lambda t, payload: struct.pack(">I", 8 + len(payload)) + t + payload
    ftyp = box(b"ftyp", b"isom\0\0\x02\0isomiso2mp41")
    mdat, moov = box(b"mdat", os.urandom(100000)), box(b"moov", os.urandom(2000))
    cases[w("good.mp4", ftyp + mdat + moov)] = None
    cases[w("nomoov.mp4", ftyp + mdat[:60000])] = "broken"
    cases[w("cut_faststart.mp4", ftyp + moov + mdat[:60000])] = "suspect"
    cases[w("trunc.webp", b"RIFF" + struct.pack("<I", 100000) + b"WEBPVP8 " + os.urandom(500))] = "broken"
    cases[w("unfinished.wav", b"RIFF" + struct.pack("<I", 0) + b"WAVEfmt " + os.urandom(5000))] = "suspect"
    cases[w("notes.txt", b"")] = None                       # text types are not checked
    cases[w("scrambled.png", os.urandom(20000))] = "suspect"
    cases[w("scrambled.pdf", os.urandom(20000))] = "suspect"
    cases[w("locked.pdf", b"%PDF-1.7\n<</Encrypt 5 0 R>>" + os.urandom(3000) + b"\n%%EOF")] = "encrypted"
    b2 = io.BytesIO()
    with zipfile.ZipFile(b2, "w") as z:
        z.writestr("a.txt", "hi")
    zz = bytearray(b2.getvalue())
    zz[6] |= 1
    cases[w("pw.zip", bytes(zz))] = "encrypted"
    cases[w("rar5enc.rar", b"Rar!\x1a\x07\x01\x00" + b"\0\0\0\0" + bytes([12, 4]) + os.urandom(200))] = "encrypted"

    for name, want in cases.items():
        got = I.check(os.path.join(D, name), name.rsplit(".", 1)[-1])
        T.check(f"{name}: expected {want}, got {got and got[0]}", (got is None and want is None) or (got and got[0] == want))
    T.check("repair advice exists for a missing MP4 index", "untrunc" in I.advice("mp4", "the playback index (moov) is missing")[0])
    T.cleanup([])
    T.finish()
