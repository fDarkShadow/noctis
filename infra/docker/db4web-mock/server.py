#!/usr/bin/env python3
# Mock for CVE-2002-1483 — DB4Web db4web_c CGI directory traversal.
#
# Windows build: <base>/db4web_c.exe/c%3A%5C<path with %5C separators> returns
# the file; Unix build: <base>/db4web_c//<absolute path> returns the file.
#
# DB4WEB_MODE
#   vuln    : serves the file named after the script.
#   patched : the script rejects any path after its name (404).
#   blanket : returns the same file content for every request under the script.
#   honeypot: fake win.ini / passwd for any path ENDING in win.ini / passwd.
# DB4WEB_OS    windows (default) or unix — which build is emulated.
# DB4WEB_BASE  CGI directory, default "/scripts" ("" = web root).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("DB4WEB_MODE", "patched")
OS = os.environ.get("DB4WEB_OS", "windows")
BASE = os.environ.get("DB4WEB_BASE", "/scripts")

WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_FILES = {"c:\\windows\\win.ini": WININI, "c:\\winnt\\win.ini": WININI}
UNIX_FILES = {"/etc/passwd": PASSWD}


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
        path = self.path.split("?", 1)[0]
        if OS == "windows":
            prefix, files, blanket = BASE + "/db4web_c.exe/", WIN_FILES, WININI
            tail_end = "win.ini"
        else:
            prefix, files, blanket = BASE + "/db4web_c//", UNIX_FILES, PASSWD
            tail_end = "passwd"
        if not path.startswith(prefix):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        tail = unquote(path[len(prefix):])
        if OS != "windows":
            tail = "/" + tail
        content = None
        if MODE == "vuln":
            content = files.get(tail.lower() if OS == "windows" else tail)
        elif MODE == "blanket":
            content = blanket
        elif MODE == "honeypot" and tail.endswith(tail_end):
            content = blanket
        if content is None:
            self._send(404, "<html><body>File not found.</body></html>")
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
