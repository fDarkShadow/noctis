#!/usr/bin/env python3
# Mock for CVE-2012-5972 — SpecView web server directory traversal.
#
# SPECVIEW_MODE
#   vuln    : a request path of "..." segments leaves the web root and
#             returns the file (present files only; missing -> 404).
#   patched : the traversal is rejected (404), like a missing file.
#   blanket : a tarpit that returns win.ini for every path other than "/".
# SPECVIEW_OS
#   windows (default) : only c:\windows\win.ini exists.
#   winnt             : only c:\winnt\win.ini exists.
#   bootini           : only c:\boot.ini exists.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SPECVIEW_MODE", "patched")
OS = os.environ.get("SPECVIEW_OS", "windows")
WEBROOT = "/program files/specview/webroot"

WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
)
FILES = {
    "windows": {"/windows/win.ini": WIN_INI},
    "winnt": {"/winnt/win.ini": WIN_INI},
    "bootini": {"/boot.ini": BOOT_INI},
}.get(OS, {"/windows/win.ini": WIN_INI})
FILES[WEBROOT + "/index.html"] = "<html><head><title>SpecView</title></head><body>SpecView</body></html>"


def resolve(path):
    p = unquote(path.split("?")[0]).lower().replace("/.../", "/../")
    while "/.../" in p:
        p = p.replace("/.../", "/../")
    return posixpath.normpath(WEBROOT + "/" + p.lstrip("/"))


class Handler(BaseHTTPRequestHandler):
    server_version = "SpecView"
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
        if MODE == "blanket" and self.path != "/":
            self._send(200, WIN_INI, "text/plain")
            return
        target = resolve(self.path if self.path != "/" else "/index.html")
        if MODE != "vuln" and not target.startswith(WEBROOT + "/"):
            target = None
        content = FILES.get(target) if target else None
        if content is None:
            self._send(404, "<html><body>Not Found</body></html>")
        else:
            self._send(200, content, "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
