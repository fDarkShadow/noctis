#!/usr/bin/env python3
# Mock for CVE-2001-1045 — Basilix Webmail basilix.php3 request_id[] file include.
# Reconstructed from the advisory: after an IMAP login, basilix.php3 includes the
# file named by request_id[RequestID] with no check; a bad login or a missing file
# only gives the login page / a PHP warning.
#
# BASILIX_MODE
#   vuln    : include of the raw request_id value (login required).
#   patched : request_id is looked up in a whitelist, nothing is included.
#   blanket : prints /etc/passwd on every request — the absent-file control must
#             keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any request_id ENDING in etc/passwd.
# BASILIX_OS  linux (default) | windows (only c:/windows/win.ini)
# BASILIX_DIR folder of the install, default "/basilix"; other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("BASILIX_MODE", "patched")
OS = os.environ.get("BASILIX_OS", "linux")
DIR = os.environ.get("BASILIX_DIR", "/basilix")
SCRIPT = DIR + "/basilix.php3"
USER, PASSWORD = "admin", "basilix-pw"
DOCROOT = ("c:/inetpub/wwwroot" if OS == "windows" else "/var/www/html") + DIR

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


def lookup(path):
    p = path.replace("\\", "/")
    if OS == "windows":
        full = p.lower()
        if not full.startswith("/"):
            full = DOCROOT[2:] + "/" + full
        return FILES.get("c:" + posixpath.normpath(full))
    if not p.startswith("/"):
        p = DOCROOT + "/" + p
    return FILES.get(posixpath.normpath(p))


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
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        rid = q.get("RequestID", "")
        value = q.get("request_id[%s]" % rid, "")
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            self._send(200, PASSWD if value.replace("\\", "/").endswith("etc/passwd") else "")
            return
        if MODE != "vuln":
            self._send(200, "<html><body>Basilix Webmail</body></html>")
            return
        if q.get("username") != USER or q.get("password") != PASSWORD:
            self._send(200, "<html><body>Login failed: invalid username or password</body></html>")
            return
        content = lookup(value)
        if content is None:
            self._send(200, "<b>Warning</b>:  Failed opening '%s' for inclusion in <b>%s/basilix.php3</b> on line <b>42</b><br>\n" % (value, DOCROOT))
        else:
            self._send(200, content)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
