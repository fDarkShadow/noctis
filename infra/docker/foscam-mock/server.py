#!/usr/bin/env python3
# Mock for CVE-2013-2560 — Foscam (Netwave) IP camera web interface path
# traversal.
#
# The camera's embedded web server ("Server: Netwave IP Camera") resolves
# request paths without confining them to its web root: firmware up to
# 11.37.2.48 answers GET //../proc/kcore with the kernel's /proc/kcore, an ELF
# core-file image (ELF32, little-endian ARM, PT_NOTE with "CORE" notes,
# followed by memory). Fixed in 11.37.2.49.
#
# FOSCAM_MODE
#   vuln    : "/.." segments are resolved against "/": /proc/kcore is served as
#             an ELF core image; any other path outside the web root is 404.
#   patched : paths are confined to the web root; a traversal gives 404.
#   blanket : a tarpit that returns the ELF core image for every request
#             outside the web root — the feed's absent-file control must keep
#             it from being reported.
# FOSCAM_SPLIT=1 : the HTTP headers and the body are sent 1 s apart, so the
#             feed's late re-read must pick up the ELF header.
# FOSCAM_DELAY=1 : nothing is sent for 1 s after the request (slow first
#             byte), so the feed's late re-read must pick up the whole reply.
#
# Routes on the raw request line: http.server collapses a leading "//" in
# self.path.
import os
import posixpath
import struct
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FOSCAM_MODE", "patched")
SPLIT = os.environ.get("FOSCAM_SPLIT", "") == "1"
DELAY = os.environ.get("FOSCAM_DELAY", "") == "1"
SERVER = "Netwave IP Camera"

INDEX = (
    "<html><head><title>IP Camera</title></head><body>\r\n"
    "<script src=\"public.js\"></script>\r\n"
    "<a href=\"index1.htm\">Login</a>\r\n"
    "</body></html>\r\n"
)


def kcore_image():
    """First 16 KiB of an ARM /proc/kcore: ELF32 LSB core header, a PT_NOTE
    with CORE notes and a PT_LOAD, then (zeroed) memory."""
    phnum = 2
    ehdr = b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8)
    ehdr += struct.pack("<HHIIIIIHHHHHH", 4, 40, 1, 0, 52, 0, 0, 52, 32, phnum, 0, 0, 0)
    notes = b""
    for ntype, dsz in ((1, 148), (3, 124), (4, 0x80)):  # PRSTATUS, PRPSINFO, TASKSTRUCT
        notes += struct.pack("<III", 5, dsz, ntype) + b"CORE\x00\x00\x00\x00" + bytes(dsz)
    note_off = 52 + 32 * phnum
    phdrs = struct.pack("<IIIIIIII", 4, note_off, 0, 0, len(notes), 0, 0, 0)
    phdrs += struct.pack("<IIIIIIII", 1, 0x1000, 0xC0000000, 0, 0x2000000, 0x2000000, 7, 0x1000)
    img = ehdr + phdrs + notes
    img += bytes(0x1000 - len(img))
    img += bytes(0x3000)
    return img


KCORE = kcore_image()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if SPLIT:
            self.wfile.flush()
            time.sleep(1.0)
        self.wfile.write(body)

    def do_GET(self):
        if DELAY:
            time.sleep(1.0)
        parts = self.requestline.split(" ")
        raw = parts[1] if len(parts) > 1 else "/"
        raw = raw.split("?", 1)[0]
        if raw in ("/", "/index.htm"):
            self._send(200, INDEX)
            return
        resolved = posixpath.normpath("/" + raw.lstrip("/"))
        escapes = "/.." in raw
        if MODE == "blanket" and escapes:
            self._send(200, KCORE, "application/octet-stream")
        elif MODE == "vuln" and escapes and resolved == "/proc/kcore":
            self._send(200, KCORE, "application/octet-stream")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>\r\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
