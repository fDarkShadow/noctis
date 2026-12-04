#!/usr/bin/env python3
"""Mock for the WAGO I/O System 758 series Web Based Management.

Feed: tests/vulnerabilities/wago/CVE-2012-3013.yaml (CVE-2012-3013).

/cgi-bin/ssi.cgi/title.ssi always shows the "Wago IO-IPC" title (product gate).
/security.htm (the web security page) depends on WAGO_MODE:
  vuln     — HTTP Basic auth; the default accounts root:admin, admin:admin,
             user:user, user:user00 and guest:guest open the page
  patched  — HTTP Basic auth; the default passwords were changed: every
             default pair (and any other credential) gets 401
  anycred  — broken auth: any credential opens the page (feed must not report
             a default credential)
  noauth   — the page is served without any login (feed reports the
             "not protected" finding, not a default credential)
  nopage   — /security.htm is a plain 404 page (feed must stay silent:
             a missing page is not an unprotected one)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WAGO_MODE", "patched")
REALM = 'Basic realm="Wago IO-IPC"'
DEFAULTS = {("root", "admin"), ("admin", "admin"), ("user", "user"),
            ("user", "user00"), ("guest", "guest")}

TITLE_PAGE = (
    "<html><head><title>Wago IO-IPC</title></head><body>"
    "<h2>Wago IO-IPC</h2><p>758-870 Web Based Management</p></body></html>"
)
SECURITY_PAGE = (
    "<html><head><title>Configuration side for the web security</title></head>"
    "<body><h2>Webserver security functions</h2>"
    "<form action='/cgi-bin/ssi.cgi/security.ssi' method='post'>"
    "<p>Change password for user: <select name='user'><option>admin</option>"
    "<option>user</option><option>guest</option></select></p></form></body></html>"
)
DENIED_PAGE = "<html><head><title>401 Unauthorized</title></head><body><h1>Unauthorized</h1></body></html>"


def _creds(header):
    if not header or not header.startswith("Basic "):
        return None
    try:
        user, sep, pw = base64.b64decode(header[6:].strip()).decode("latin1").partition(":")
    except Exception:
        return None
    return (user, pw) if sep else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        if MODE == "noauth":
            return True
        c = _creds(self.headers.get("Authorization"))
        if c is None:
            return False
        if MODE == "vuln":
            return c in DEFAULTS
        if MODE == "anycred":
            return True
        return False

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/cgi-bin/ssi.cgi/title.ssi":
            return self._send(200, TITLE_PAGE)
        if path == "/security.htm" and MODE == "nopage":
            return self._send(404, "<html><head><title>404 Not Found</title></head><body>Not Found</body></html>")
        if path == "/security.htm":
            if not self._authorized():
                return self._send(401, DENIED_PAGE, extra={"WWW-Authenticate": REALM})
            return self._send(200, SECURITY_PAGE)
        return self._send(404, "Not found", ct="text/plain")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
