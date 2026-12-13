#!/usr/bin/env python3
# Mock for CVE-2000-0922 — Byte's Interactive Web Shopper shopper.cgi "newpage"
# traversal.
#
# shopper.cgi opens the file named by the "newpage" parameter; "../" sequences
# are not removed, so any file the web server user can read is returned.
#
# WEBSHOPPER_MODE
#   vuln    : traversal works.
#   patched : parameter reduced to a base name — nothing read, error page.
#   blanket : prints /etc/passwd on every shopper.cgi request.
#   honeypot: fake /etc/passwd for any template ENDING in etc/passwd.
# WEBSHOPPER_SCRIPT
#   URL path of the script, default "/cgi-bin/shopper.cgi"; other paths 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBSHOPPER_MODE", "patched")
SCRIPT = os.environ.get("WEBSHOPPER_SCRIPT", "/cgi-bin/shopper.cgi")
ROOT = "/var/www/shopper/pages"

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
            if k == "newpage":
                tpl = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            if tpl.endswith("etc/passwd"):
                self._send(200, PASSWD)
            else:
                self._send(200, PAGE_ERR)
            return
        content = None
        if tpl:
            if MODE == "patched":
                tpl = posixpath.basename(tpl)
            path = ROOT + "/" + tpl
            if path:
                content = FILES.get(posixpath.normpath(path))
        self._send(200, PAGE_ERR if content is None else content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
