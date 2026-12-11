#!/usr/bin/env python3
# Mock for CVE-2007-6483 — SafeNet Sentinel Protection Server / Keys Server
# embedded HTTP daemon directory traversal.
#
# SENTINEL_MODE
#   vuln    : "../" in the URL path resolves against the web root and escapes it.
#   patched : the path is confined to the web root; traversals give 404.
#   blanket : tarpit returning win.ini for every request (control must catch it).
# SENTINEL_SERVER : Server header value (default "Sentinel Keys Server").
# SENTINEL_OS     : windows (default) | winnt | bootini — which file exists.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SENTINEL_MODE", "patched")
OS = os.environ.get("SENTINEL_OS", "windows")
SERVER = os.environ.get("SENTINEL_SERVER", "Sentinel Keys Server")
WEBROOT = "/program files/sentinel/keys server/web"

WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
    "[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows\" /fastdetect\r\n"
)
if OS == "winnt":
    FILES = {"/winnt/win.ini": WIN_INI}
elif OS == "bootini":
    FILES = {"/boot.ini": BOOT_INI}
else:
    FILES = {"/windows/win.ini": WIN_INI}
FILES[WEBROOT + "/index.html"] = "<html><body>Sentinel Keys Server</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER
    sys_version = ""

    def version_string(self):
        return SERVER

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "blanket":
            self._send(200, WIN_INI, "text/plain")
            return
        raw = self.path.split("?", 1)[0]
        target = posixpath.normpath(WEBROOT + "/" + raw.lstrip("/")).lower()
        if MODE != "vuln" and not target.startswith(WEBROOT):
            self._send(404, "Not found")
            return
        if raw in ("/", ""):
            target = WEBROOT + "/index.html"
        content = FILES.get(target)
        if content is None:
            self._send(404, "Not found")
        else:
            self._send(200, content, "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
