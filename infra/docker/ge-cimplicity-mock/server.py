#!/usr/bin/env python3
# Mock for CVE-2013-0653 — GE Proficy CIMPLICITY WebView (CimWeb)
# substitute.bcl directory traversal.
#
# The real /CimWeb/gefebt.exe runs the BCL script named first in the query
# string; substitute.bcl returns the file passed as FILE=. Before the GEIP12-13
# fix the FILE path is not confined to the WebView directory, so "../"
# sequences read any file on the server.
#
# CIMPLICITY_MODE
#   vuln    : FILE is resolved relative to the WebView directory, "../" allowed;
#             an existing file is returned, a missing one gives an error line.
#   patched : FILE must stay inside the WebView directory; a traversal gives
#             the same error line as a missing file.
#   blanket : a tarpit that returns win.ini for every gefebt.exe request —
#             the feed's absent-file control must keep it from being reported.
# CIMPLICITY_OS
#   windows (default) : only c:/windows/win.ini exists.
#   winnt             : only c:/winnt/win.ini exists (Windows 2000).
#   bootini           : only c:/boot.ini exists — the feed's last fallback.
# CIMPLICITY_DIR
#   WebView URL prefix, default "/CimWeb"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("CIMPLICITY_MODE", "patched")
OS = os.environ.get("CIMPLICITY_OS", "windows")
DIR = os.environ.get("CIMPLICITY_DIR", "/CimWeb")
WEBDIR = "/program files/proficy/proficy cimplicity/webpages/cimweb"

WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\n"
    "timeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
if OS == "winnt":
    FILES = {"/winnt/win.ini": WIN_INI}
elif OS == "bootini":
    FILES = {"/boot.ini": BOOT_INI}
else:
    FILES = {"/windows/win.ini": WIN_INI}
FILES[WEBDIR + "/header.htm"] = "<html><body>CIMPLICITY WebView</body></html>\r\n"

INDEX = (
    "<html><head><title>CIMPLICITY WebView</title></head><body>\r\n"
    "<a href=\"gefebt.exe?substitute.bcl+FILE=header.htm\">WebView</a>\r\n"
    "</body></html>\r\n"
)
USAGE = "Usage: gefebt.exe <script.bcl> [arguments]\r\n"


def resolve(name):
    """Resolve FILE= against the WebView directory (Windows-style paths)."""
    p = name.replace("\\", "/").lower()
    if p.startswith("c:"):
        p = p[2:]
    elif not p.startswith("/"):
        p = WEBDIR + "/" + p
    return posixpath.normpath("/" + p.lstrip("/"))


class Handler(BaseHTTPRequestHandler):
    server_version = "CIMPLICITY-HttpSvr/1.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path in (DIR + "/", DIR + "/index.html"):
            self._send(200, INDEX)
            return
        if parts.path != DIR + "/gefebt.exe":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            self._send(200, WIN_INI, "text/plain")
            return
        args = parts.query.split("+")
        if not args or not args[0]:
            self._send(200, USAGE, "text/plain")
            return
        if args[0].lower() != "substitute.bcl":
            self._send(200, "Error: cannot open script %s\r\n" % args[0], "text/plain")
            return
        name = ""
        for a in args[1:]:
            if a.upper().startswith("FILE="):
                name = unquote_plus(a[5:])
        target = resolve(name)
        if MODE != "vuln" and not target.startswith(WEBDIR + "/"):
            content = None  # fixed: FILE confined to the WebView directory
        else:
            content = FILES.get(target)
        if content is None:
            self._send(200, "Error: unable to open file %s\r\n" % name, "text/plain")
        else:
            self._send(200, content, "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
