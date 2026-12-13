#!/usr/bin/env python3
# Mock for CVE-2004-2253 — SurgeLDAP user.cgi "page" directory traversal.
#
# SURGELDAP_MODE
#   vuln    : ../ in page escapes the web root (files served from FILES).
#   patched : page reduced to a base name — nothing read, error page.
#   blanket : prints /etc/passwd on every user.cgi request.
#   honeypot: fake /etc/passwd for any page ENDING in etc/passwd.
# SURGELDAP_SCRIPT
#   URL path of the script, default "/user.cgi"; other paths 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SURGELDAP_MODE", "patched")
SCRIPT = os.environ.get("SURGELDAP_SCRIPT", "/user.cgi")
ROOT = "/opt/surgeldap/html"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WININI = "[fonts]\r\n[extensions]\r\n[files]\r\n"
FILES = {"/etc/passwd": PASSWD, "/windows/win.ini": WININI}
PAGE_ERR = "<html><body>Page not found.</body></html>\n"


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
        page = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "page":
                page = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            self._send(200, PASSWD if page.endswith("etc/passwd") else PAGE_ERR)
            return
        content = None
        if page:
            if MODE == "patched":
                page = posixpath.basename(page)
            content = FILES.get(posixpath.normpath(ROOT + "/" + page))
        self._send(200, PAGE_ERR if content is None else content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
