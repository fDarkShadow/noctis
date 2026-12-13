#!/usr/bin/env python3
# Mock for CVE-2013-2619 — Aspen < 0.22 directory traversal.
#
# ASPEN_MODE
#   vuln    : ".." segments leave the web root; present files are returned.
#   patched : the traversal is rejected (404), like a missing file.
#   blanket : a tarpit that returns /etc/passwd for every path other than "/".
# ASPEN_OS
#   linux (default) : only /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
# ASPEN_SERVER
#   header sent in Server: (default "Aspen!"); "other" simulates a non-Aspen server
#   whose traversal still works (the fingerprint gate must stop the feed).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("ASPEN_MODE", "patched")
OS = os.environ.get("ASPEN_OS", "linux")
SERVER = os.environ.get("ASPEN_SERVER", "Aspen!")
WEBROOT = "/srv/aspen/www"

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {WEBROOT + "/index.html": "<html><body>Greetings, program!</body></html>"}
if OS == "windows":
    FILES["/windows/win.ini"] = WIN_INI
else:
    FILES["/etc/passwd"] = PASSWD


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
        # Route on the raw request line: http.server keeps ".." untouched.
        path = unquote(self.path.split("?")[0])
        if MODE == "blanket" and path != "/":
            self._send(200, PASSWD, "text/plain")
            return
        target = posixpath.normpath(WEBROOT + "/" + (path.lstrip("/") or "index.html"))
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
