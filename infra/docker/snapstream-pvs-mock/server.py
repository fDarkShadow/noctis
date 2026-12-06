#!/usr/bin/env python3
# Mock for CVE-2001-1108 — SnapStream PVS (Personal Video Station) web
# interface directory traversal.
#
# The real PVS HTTP server (TCP 8129 by default) maps the URL path onto its
# web root without removing "../", so /../../../../autoexec.bat reads any file
# on the drive; Windows clamps extra "../" at the drive root.
#
# SNAPSTREAM_MODE
#   vuln    : "../" resolved against the web root, any file on c: is served.
#   patched : a path that leaves the web root gets 404.
#   blanket : a tarpit returning win.ini for every path except "/" — the
#             feed's absent-file control must keep it from being reported.
# SNAPSTREAM_OS
#   windows (default) : only c:/windows/win.ini exists.
#   winnt             : only c:/winnt/win.ini exists (Windows 2000).
#   bootini           : only c:/boot.ini exists — the feed's last fallback.
# SNAPSTREAM_BRAND
#   body (default) : the home page names SnapStream PVS.
#   header         : only the Server header names SnapStream.
#   none           : neither does (a generic traversable web server).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SNAPSTREAM_MODE", "patched")
OS = os.environ.get("SNAPSTREAM_OS", "windows")
BRAND = os.environ.get("SNAPSTREAM_BRAND", "body")
WEBROOT = "/program files/snapstream/pvs/webroot"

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
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINNT=\"Microsoft Windows 2000 Professional\" /fastdetect\r\n"
)
if OS == "winnt":
    FILES = {"/winnt/win.ini": WIN_INI}
elif OS == "bootini":
    FILES = {"/boot.ini": BOOT_INI}
else:
    FILES = {"/windows/win.ini": WIN_INI}

TITLE = "SnapStream PVS - Personal Video Station" if BRAND == "body" else "Video Recorder"
INDEX = (
    "<html><head><title>%s</title></head><body>\r\n"
    "<a href=\"/guide.html\">TV Guide</a> <a href=\"/shows.html\">Recorded Shows</a>\r\n"
    "</body></html>\r\n" % TITLE
)
FILES[WEBROOT + "/index.html"] = INDEX


def resolve(raw):
    """Map a URL path onto c: the way the vulnerable server does."""
    p = unquote(raw).replace("\\", "/").lower()
    full = posixpath.normpath(WEBROOT + "/" + p.lstrip("/"))
    # normpath keeps leading ".." past "/": Windows clamps them at the drive root.
    while full.startswith("/.."):
        full = full[3:] or "/"
    return full


class Handler(BaseHTTPRequestHandler):
    server_version = "SnapStream-PVS/1.2a" if BRAND == "header" else "WebServer/1.0"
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
        # Route on the raw request target: http.server leaves self.path as sent.
        path = urlsplit(self.path).path
        if path in ("/", "/index.html"):
            self._send(200, INDEX)
            return
        if MODE == "blanket":
            self._send(200, WIN_INI, "text/plain")
            return
        target = resolve(path)
        if MODE != "vuln" and not target.startswith(WEBROOT + "/"):
            content = None  # fixed: paths confined to the web root
        else:
            content = FILES.get(target)
        if content is None:
            self._send(404, "<html><body><h1>404 File Not Found</h1></body></html>")
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
