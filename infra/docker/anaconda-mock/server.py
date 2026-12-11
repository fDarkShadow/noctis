#!/usr/bin/env python3
# Mock for CVE-2000-0975 — Anaconda Foundation Directory apexec.pl "template"
# double-NULL traversal.
#
# apexec.pl builds the template path from the "template" parameter; "../"
# sequences and an encoded NUL byte (%00) before the ".html" suffix reach any
# file the web server (root) can read.
#
# ANACONDA_MODE
#   vuln    : traversal works (path cut at the NUL byte).
#   patched : parameter reduced to a base name — nothing read, error page.
#   blanket : prints /etc/passwd on every apexec.pl request.
#   honeypot: fake /etc/passwd for any template ENDING in etc/passwd.
# ANACONDA_SCRIPT
#   URL path of the script, default "/cgi-local/apexec.pl"; other paths 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ANACONDA_MODE", "patched")
SCRIPT = os.environ.get("ANACONDA_SCRIPT", "/cgi-local/apexec.pl")
ROOT = "/usr/local/anaconda/templates"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
FILES = {"/etc/passwd": PASSWD}
PAGE_ERR = "<html><body>Template not found.</body></html>\n"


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
        tpl = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "template":
                tpl = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            if tpl.split("\0")[0].endswith("etc/passwd"):
                self._send(200, PASSWD)
            else:
                self._send(200, PAGE_ERR)
            return
        content = None
        if tpl:
            if MODE == "patched":
                tpl = posixpath.basename(tpl)
            path = ROOT + "/" + tpl
            if "\0" in path:
                path = path.split("\0")[0] if MODE == "vuln" else None
            if path:
                content = FILES.get(posixpath.normpath(path))
        self._send(200, PAGE_ERR if content is None else content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
