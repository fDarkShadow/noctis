#!/usr/bin/env python3
# Mock for CVE-2002-0934 — AlienForm / AlienForm2 (af.cgi, alienform.cgi) _browser_out traversal.
#
# The Perl script rejects a _browser_out that contains "..", then removes "|"
# characters, so ".|." survives the check and becomes "..". The result is
# opened relative to the script's data directory, so "../" reads any file.
#
# ALIEN_MODE
#   vuln    : check ".." first, then strip "|" (the flaw), then read the file.
#   patched : strip "|" first, then reject ".." — traversal is refused.
#   blanket : prints /etc/passwd on every request to the script.
#   honeypot: serves a fake /etc/passwd for any value ending in etc/passwd.
# ALIEN_PATH
#   script path, default /cgi-bin/af.cgi; any other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ALIEN_MODE", "patched")
SCRIPT = os.environ.get("ALIEN_PATH", "/cgi-bin/af.cgi")
DATA_DIR = "/var/www/cgi-bin/alienform/data"

# Benign canned file (root's password field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
FILES = {"/etc/passwd": PASSWD}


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
        val = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "_browser_out":
                val = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            self._send(200, PASSWD if val.endswith("etc/passwd") else "<html></html>")
            return
        if MODE == "vuln":
            if ".." in val:
                self._send(200, "<html><body>Error: invalid file name</body></html>")
                return
            val = val.replace("|", "")
        else:
            val = val.replace("|", "")
            if ".." in val:
                self._send(200, "<html><body>Error: invalid file name</body></html>")
                return
        content = FILES.get(posixpath.normpath(posixpath.join(DATA_DIR, val)))
        if content is None:
            self._send(200, "<html><body>Error: cannot open %s</body></html>" % val.replace("<", ""))
        else:
            self._send(200, content)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
