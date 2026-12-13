#!/usr/bin/env python3
# Mock for CVE-2012-10061 — Sockso /file/ directory traversal.
#
# SOCKSO_MODE
#   vuln    : /file/<path> is resolved with "../" sequences against the music
#             library root, so system files outside it are served (present
#             files only; missing -> 404).
#   patched : the "../" sequences are rejected (404).
#   blanket : a tarpit that returns /etc/passwd for every /file/ path.
# SOCKSO_OS
#   linux (default) : only /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   winnt           : only c:/winnt/win.ini exists.
#   bootini         : only c:/boot.ini exists.
# SOCKSO_SERVER : Server header value (default "Sockso"; "Apache" must not be
#                 reported).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SOCKSO_MODE", "patched")
OS = os.environ.get("SOCKSO_OS", "linux")
SERVER = os.environ.get("SOCKSO_SERVER", "Sockso")
ROOT = "/home/user/music"

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
FILES = {
    "linux": {"/etc/passwd": PASSWD},
    "windows": {"/windows/win.ini": WIN_INI},
    "winnt": {"/winnt/win.ini": WIN_INI},
    "bootini": {"/boot.ini": BOOT_INI},
}.get(OS, {"/etc/passwd": PASSWD})
FILES[ROOT + "/song.mp3"] = "ID3"


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER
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
        path = unquote(self.path.split("?")[0])
        if not path.startswith("/file/"):
            self._send(200, "<html><head><title>Sockso</title></head><body>Sockso</body></html>")
            return
        rel = path[len("/file/"):]
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        if MODE == "patched" and ".." in rel:
            self._send(404, "Not found")
            return
        target = posixpath.normpath(ROOT + "/" + rel)
        content = FILES.get(target)
        if content is None:
            self._send(404, "Not found")
        else:
            self._send(200, content, "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
