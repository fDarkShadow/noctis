#!/usr/bin/env python3
# Mock for CVE-2011-3487 — PlantVisor Enhanced web server directory traversal.
#
# PLANTVISOR_MODE
#   vuln    : a request path of backslash "..\" sequences leaves the web root and
#             returns the file (present files only; missing -> 404).
#   patched : the traversal is rejected (404), like a missing file.
#   blanket : a tarpit that returns win.ini for every path other than "/".
# PLANTVISOR_OS
#   windows (default) : only c:\windows\win.ini exists.
#   winnt             : only c:\winnt\win.ini exists.
#   bootini           : only c:\boot.ini exists.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("PLANTVISOR_MODE", "patched")
OS = os.environ.get("PLANTVISOR_OS", "windows")
WEBROOT = "/program files/carel/plantvisor/www"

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
FILES[WEBROOT + "/index.html"] = "<html><head><title>PlantVisor Enhanced</title></head><body>PlantVisor</body></html>"


def resolve(path):
    p = unquote(path.split("?")[0]).replace("\\", "/").lower()
    return posixpath.normpath(WEBROOT + "/" + p.lstrip("/"))


class Handler(BaseHTTPRequestHandler):
    server_version = "CarelDataServer"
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
