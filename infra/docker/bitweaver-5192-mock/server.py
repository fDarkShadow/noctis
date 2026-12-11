#!/usr/bin/env python3
# Mock for CVE-2012-5192 — Bitweaver gmap/view_overlay.php overlay_type
# directory traversal (Bitweaver <= 2.8.1).
#
# BW5192_MODE
#   vuln    : overlay_type is included after a NUL cut, so "..%2F" sequences reach
#             any file the web server user can read (printed as-is).
#   patched : overlay_type is reduced to [A-Za-z0-9_-]; a missing overlay prints nothing.
#   blanket : a tarpit printing /etc/passwd and win.ini on every request.
#   honeypot: serves a fake /etc/passwd for any value ENDING in etc/passwd.
# BW5192_OS   linux (default) : /etc/passwd exists; windows : only c:/windows/win.ini.
# BW5192_DIR  install folder, default "" (web root); other paths answer 404.
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("BW5192_MODE", "patched")
OS = os.environ.get("BW5192_OS", "linux")
DIR = os.environ.get("BW5192_DIR", "")
SCRIPT = DIR + "/gmap/view_overlay.php"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
    "[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}
OVERLAYS = {"default": "<div id=\"overlay\">Bitweaver gmap overlay</div>\n"}


def lookup(v):
    v = v.split("\x00", 1)[0].replace("\\", "/")  # PHP < 5.3.4 truncates at NUL
    if OS == "windows":
        low = v.lower()
        full = low[2:] if low.startswith("c:") else low
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not v.startswith("/"):
        v = "/var/www/bitweaver" + DIR + "/gmap/overlays/" + v
    return FILES.get(posixpath.normpath("/" + v.lstrip("/")))


def page(inner):
    return "<html><head><title>bitweaver</title></head><body>\n" + inner + "\n</body></html>\n"


class Handler(BaseHTTPRequestHandler):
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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        ov = dict(parse_qsl(parts.query, keep_blank_values=True, errors="surrogateescape")).get("overlay_type")
        if MODE == "blanket":
            self._send(200, page(PASSWD + WIN_INI))
            return
        if MODE == "honeypot":
            self._send(200, page(PASSWD if ov and ov.split("\x00", 1)[0].endswith("etc/passwd") else ""))
            return
        if ov is None:
            self._send(200, page("<p>gmap</p>"))
            return
        if MODE != "vuln":
            content = OVERLAYS.get(re.sub(r"[^A-Za-z0-9_-]", "", ov))
        else:
            content = lookup(ov)
        self._send(200, page("<div id=\"content\">gmap</div>\n" + (content or "")))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
