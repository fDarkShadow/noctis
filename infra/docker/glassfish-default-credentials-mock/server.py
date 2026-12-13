#!/usr/bin/env python3
"""GlassFish administration console mock — / and /j_security_check.

GFDC_MODE:
  vuln     admin with the password "admin" or an empty password logs the session in (a new JSESSIONID is issued)
  patched  default passwords refused (the login form is shown again)
  always   every login succeeds (must stay clean)
"""
import itertools
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("GFDC_MODE", "patched")
COUNTER = itertools.count(1)
AUTHED = set()
LOGIN = "<html><head><title>Login</title></head><body><form action=\"j_security_check\" method=\"POST\"></form></body></html>"
CONSOLE = "<html><head><title>GlassFish Console - Common Tasks</title></head><body>Common Tasks</body></html>"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        for part in self.headers.get("Cookie", "").split(";"):
            part = part.strip()
            if part.startswith("JSESSIONID="):
                return part[len("JSESSIONID="):]
        return None

    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not found")
        sid = self._sid()
        extra = []
        if sid is None:
            sid = "s%d" % next(COUNTER)
            extra = [("Set-Cookie", "JSESSIONID=%s; Path=/; HttpOnly" % sid)]
        self._send(200, CONSOLE if sid in AUTHED else LOGIN, extra)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True))
        if self.path != "/j_security_check":
            return self._send(404, "Not found")
        ok = MODE == "always" or (MODE == "vuln" and form.get("j_username") == "admin" and form.get("j_password") in ("admin", ""))
        extra = [("Location", "/" if ok else "/loginError.jsf")]
        if ok:
            sid = "s%d" % next(COUNTER)
            AUTHED.add(sid)
            extra.append(("Set-Cookie", "JSESSIONID=%s; Path=/; HttpOnly" % sid))
        self._send(302, "<a href=\"/\">here</a>" if ok else "<a href=\"/loginError.jsf\">here</a>", extra)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
