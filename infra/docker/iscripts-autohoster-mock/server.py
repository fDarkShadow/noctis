#!/usr/bin/env python3
"""iScripts AutoHoster 2.4 mock — admin/downloadfile.php directory traversal
(CVE-2013-7190).

AutoHoster 2.4 passes the `fname` GET parameter of admin/downloadfile.php to a
file download without sanitising it, so `fname=../includes/config.php` returns
the PHP source of includes/config.php (database host, name, user, password).
The fixed script refuses names holding a path separator.

Modes (AUTOHOSTER_MODE): vuln | patched | blanket (honeypot that returns the
fake config for ANY fname, absent file included — control-request trap).
AUTOHOSTER_DIR (default "") is the install directory, e.g. "/autohoster".
Canned files only — the host is never read.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("AUTOHOSTER_MODE", "patched")
BASE = os.environ.get("AUTOHOSTER_DIR", "").rstrip("/")
ADMIN_DIR = "/var/www/html" + BASE + "/admin"

FAKE_CONFIG = """<?php
define("HOST","localhost");
define("DATABASE","autohoster");
define("USER","ahuser");
define("PASSWORD","NoctisMockSecret1");
?>
"""
FILES = {"/var/www/html" + BASE + "/includes/config.php": FAKE_CONFIG}

PAGE = """<html><head><title>iScripts AutoHoster</title></head>
<body><h1>Web hosting</h1>
<div class="footer">Powered By <a href="https://www.iscripts.com/autohoster/" target="_blank" class="headingCopy">iScripts Autohoster.</a></div>
</body></html>
"""
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Server", "Apache/2.2.22 (Ubuntu)")
        self.send_header("X-Powered-By", "PHP/5.3.10-1ubuntu3.9")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        if not parts.path.startswith(BASE + "/"):
            self._send(404, NOT_FOUND)
            return
        rel = parts.path[len(BASE):]
        if rel in ("/", "/index.php"):
            self._send(200, PAGE)
        elif rel == "/admin/downloadfile.php":
            fname = q.get("fname", "")
            if MODE == "blanket":
                self._send(200, FAKE_CONFIG, "application/octet-stream")
            elif MODE == "patched" and ("/" in fname or "\\" in fname or ".." in fname):
                self._send(200, "Invalid file name.")
            else:
                path = posixpath.normpath(posixpath.join(ADMIN_DIR, fname))
                if path in FILES:
                    self._send(200, FILES[path], "application/octet-stream",
                               (("Content-Disposition", 'attachment; filename="%s"' % posixpath.basename(path)),))
                else:
                    self._send(200, "<br />\n<b>Warning</b>:  filesize(): stat failed for " + fname + "<br />\n")
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
