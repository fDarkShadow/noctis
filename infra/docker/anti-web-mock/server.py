#!/usr/bin/env python3
"""Anti-Web mock — write.cgi `template` path traversal (CVE-2017-9097 /
CVE-2017-9664).

Anti-Web is the embedded web server/HMI of many building-automation and ICS
gateways (HMS NetBiter FGW200/WS100/WS200/EC150/EC250, ABB SREA-01/SREA-50,
Ouman EH-net, Sauter, Carlo Gavazzi SIU-DLG, ...). Its /cgi-bin/write.cgi
stores the posted values, then answers with the page named by the `template`
field. Up to Anti-Web 3.8.7 the template name was opened relative to the
template directory without any check, so
    POST /cgi-bin/write.cgi   page=/&template=../../../../../../etc/passwd
returns /etc/passwd (which on these firmwares still holds root's crypt hash).
The mock resolves the path against a fake template directory and serves a
canned passwd file — the host's files are never read.

Modes (ANTIWEB_MODE):
  vuln     follows ../ in `template` (file read).
  patched  only accepts plain template names (letters, digits, _ - . and /
           without ".."); any other name gets the error page.
  blanket  honeypot: returns the fake passwd for ANY template containing
           "passwd", even an absent file (control FP trap).
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("ANTIWEB_MODE", "patched")

TEMPLATE_DIR = "/opt/antiweb/templates"
FAKE_FILES = {
    "/etc/passwd": (
        "root:$1$Nx3kQ9aZ$2hYw8u1fKcVZbQyq0pEFt/:0:0:root:/:/bin/sh\n"
        "daemon:*:1:1:daemon:/usr/sbin:/bin/false\n"
        "nobody:*:65534:65534:nobody:/nonexistent:/bin/false\n"
    ),
    TEMPLATE_DIR + "/index.html": "<html><head><title>Anti-Web</title></head>"
    "<body><h1>Anti-Web</h1><p>Values saved.</p></body></html>\n",
}
LOGIN_PAGE = """<html><head><title>Anti-Web</title></head><body>
<h1>Anti-Web</h1>
<form method="post" action="/cgi-bin/write.cgi">
<input type="hidden" name="page" value="/"><input type="hidden" name="template" value="index.html">
<input type="text" name="user"><input type="password" name="pass"><input type="submit" value="Login">
</form></body></html>
"""
ERROR_PAGE = "<html><head><title>Anti-Web</title></head><body><h1>Error</h1><p>Template not found.</p></body></html>\n"


def render(template):
    """Return (status, body) for the template write.cgi answers with."""
    if MODE == "blanket":
        if "passwd" in template:
            return 200, FAKE_FILES["/etc/passwd"]
        return 200, FAKE_FILES[TEMPLATE_DIR + "/index.html"]
    if MODE != "vuln" and (".." in template or not re.fullmatch(r"[A-Za-z0-9_./-]*", template)):
        return 200, ERROR_PAGE
    path = posixpath.normpath(TEMPLATE_DIR + "/" + (template or "index.html"))
    if path in FAKE_FILES:
        return 200, FAKE_FILES[path]
    return 200, ERROR_PAGE


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Anti-Web/3.8.7")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/", "/index.html"):
            self._send(200, LOGIN_PAGE)
            return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        path = urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        if path != "/cgi-bin/write.cgi":
            self.do_GET()
            return
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        code, body = render(form.get("template", ""))
        self._send(code, body)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
