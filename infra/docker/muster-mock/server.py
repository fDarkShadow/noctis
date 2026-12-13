#!/usr/bin/env python3
# Mock for CVE-2011-4714 — Virtual Vertex Muster web interface traversal.
#
# MUSTER_MODE
#   vuln    : a path of backslash "..\" sequences leaves the web root and returns
#             muster.db (present files only; missing -> 404).
#   patched : the traversal is rejected (404).
#   blanket : returns an SQLite header for every path other than the login page.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("MUSTER_MODE", "patched")
WEBROOT = "/muster/web"
LOGIN = "<html><head><title>Muster 6 Integrated Web server</title></head><body>Login</body></html>"
DB = b"SQLite format 3\x00\x10\x00\x01\x01\x00\x40\x20\x20" + b"\x00" * 64
FILES = {"/muster/muster.db": DB}


def resolve(path):
    p = unquote(path.split("?")[0]).replace("\\", "/")
    return posixpath.normpath(WEBROOT + "/" + p.lstrip("/"))


class Handler(BaseHTTPRequestHandler):
    server_version = "Muster"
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
        if self.path == "/dologin.html":
            self._send(200, LOGIN)
            return
        if MODE == "blanket":
            self._send(200, DB, "application/octet-stream")
            return
        target = resolve(self.path)
        if MODE != "vuln" and not target.startswith(WEBROOT + "/"):
            target = None
        content = FILES.get(target) if target else None
        if content is None:
            self._send(404, "<html><body>Not Found</body></html>")
        else:
            self._send(200, content, "application/octet-stream")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
