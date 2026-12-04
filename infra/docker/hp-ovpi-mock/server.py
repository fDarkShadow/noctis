#!/usr/bin/env python3
"""Mock HP OpenView Performance Insight Server — hidden account hch908v and
HelpManagerServlet arbitrary file write (CVE-2011-0276).

The reports web application (Tomcat, Basic auth) knows the hidden user
hch908v / z6t0j$+i (roles user + admin) in vulnerable builds. With it,
POST /reports/helpmanager (multipart: "filename" file part + "location" text
part) writes the file under the help tree, served at /help/<location>/<file>,
where Tomcat compiles and runs a .jsp.

Modes (OVPI_MODE):
  vuln       — hidden account works; uploads are written and a .jsp is
               "executed" on GET: the mock evaluates the
               `out.print("NOCTIS" + (A + B) + "END")` line the way Jasper
               would and honours the self-delete (`.delete()`).
  static     — hidden account works and uploads are written, but /help serves
               files as plain text (no JSP engine): the GET returns the source.
  loginonly  — hidden account works, /reports/helpmanager answers 403.
  anycreds   — any password is accepted for any user (misconfigured proxy /
               honeypot): the hidden-account page comes back for every login.
  patched    — 5.41.002 hotfix: the hidden account is gone (401).
"""
import base64
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("OVPI_MODE", "patched")

HIDDEN = ("hch908v", "z6t0j$+i")
FILES = {}  # "/help/<dir>/<name>" -> bytes

JSP_PRINT_RE = re.compile(
    r'out\.print\(\s*"NOCTIS"\s*\+\s*\(\s*(\d+)\s*\+\s*(\d+)\s*\)\s*\+\s*"END"\s*\)'
)

HOME_PAGE = (
    "<html><head><title>OpenView Performance Insight</title></head><body>"
    '<table class="header"><tr><td>HP OpenView Performance Insight</td>'
    '<td><a href="/reports/admin">Administration</a></td>'
    '<td><a href="/reports/logoff">Log off {user}</a></td></tr></table>'
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache-Coyote/1.1"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _unauthorized(self):
        self._send(
            401,
            "<html><head><title>Apache Tomcat - Error report</title></head>"
            "<body><h1>HTTP Status 401 - </h1></body></html>",
            extra={"WWW-Authenticate": 'Basic realm="OVPI"'},
        )

    def _user(self):
        """Return the authenticated user name, or None."""
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "):
            return None
        try:
            user, _, pw = base64.b64decode(h[6:]).decode("latin-1").partition(":")
        except Exception:
            return None
        if MODE == "anycreds":
            return user
        if MODE in ("vuln", "static", "loginonly") and (user, pw) == HIDDEN:
            return user
        return None

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/reports/home":
            user = self._user()
            if user is None:
                self._unauthorized()
            else:
                self._send(200, HOME_PAGE.format(user=user))
            return
        if path.startswith("/help/"):
            key = posixpath.normpath(path)
            if key not in FILES:
                self._send(404, "<html><body><h1>HTTP Status 404 - %s</h1></body></html>" % path)
                return
            src = FILES[key].decode("utf-8", "replace")
            if MODE == "vuln" and key.endswith(".jsp"):
                out = ""
                m = JSP_PRINT_RE.search(src)
                if m:
                    out = "NOCTIS%dEND" % (int(m.group(1)) + int(m.group(2)))
                if ".delete()" in src:
                    FILES.pop(key, None)
                self._send(200, out)
            else:
                self._send(200, src, ct="text/plain")
            return
        self._send(404, "<html><body><h1>HTTP Status 404 - %s</h1></body></html>" % path)

    def do_POST(self):
        path = urlsplit(self.path).path
        data = self._body()
        if path != "/reports/helpmanager":
            self._send(404, "Not found")
            return
        if self._user() is None:
            self._unauthorized()
            return
        if MODE not in ("vuln", "static"):
            self._send(403, "<html><body><h1>HTTP Status 403 - Access denied</h1></body></html>")
            return
        ctype = self.headers.get("Content-Type", "")
        m = re.search(r"boundary=([^;\s]+)", ctype)
        if not m:
            self._send(400, "Bad request")
            return
        delim = b"--" + m.group(1).encode()
        fname, content, location = None, None, None
        for part in data.split(delim):
            head, sep, body = part.partition(b"\r\n\r\n")
            if not sep:
                continue
            if body.endswith(b"\r\n"):
                body = body[:-2]
            hm = re.search(rb'name="([^"]+)"(?:; filename="([^"]*)")?', head)
            if not hm:
                continue
            if hm.group(2) is not None:
                fname, content = hm.group(2).decode(), body
            elif hm.group(1) == b"location":
                location = body.decode().strip()
        if not fname or content is None or not location:
            self._send(400, "Bad request")
            return
        key = posixpath.normpath("/help/%s/%s" % (location, posixpath.basename(fname)))
        if key.startswith("/help/"):
            FILES[key] = content
        self._send(200, "<html><body>File uploaded.</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
