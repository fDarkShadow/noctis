#!/usr/bin/env python3
"""METIS WIC database viewer mock (CVE-2026-2250).

METIS_MODE:
  vuln      /dbviewer/ form without login, debug traceback on an incomplete query
  nodebug   form without login, plain error page
  patched   /dbviewer/ redirects to the login page
  other     an unrelated Django page with a CSRF token on /dbviewer/
"""
import os

from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("METIS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")

    TOKEN = "Zr3kP0qLmN8vXc2bHs5TyUaW9dEfGh1JkL4oQi7RpSuVwYxZ0123456789abcdef"[:64]

    def do_GET(self):
        if self.path != "/dbviewer/":
            self._send(404, "Not Found")
        elif MODE == "patched":
            self._send(302, "", extra=[("Location", "/accounts/login/?next=/dbviewer/")])
        elif MODE == "other":
            self._send(200, '<form method="post"><input type="hidden" name="csrfmiddlewaretoken" value="%s">'
                       '<input name="username"></form>' % self.TOKEN)
        else:
            self._send(200, '<!DOCTYPE html><title>DB Viewer</title><form method="post">'
                       '<input type="hidden" name="csrfmiddlewaretoken" value="%s">'
                       '<select name="dbqid"><option>zeroBroker_meas</option></select>'
                       '<select name="dbkatina"><option>local</option></select></form>' % self.TOKEN,
                       extra=[("Set-Cookie", "csrftoken=%s; Path=/" % self.TOKEN)])

    def do_POST(self):
        body = self._body()
        if self.path != "/dbviewer/" or MODE == "patched":
            self._send(403, "Forbidden")
        elif "csrfmiddlewaretoken=" + self.TOKEN not in body or "csrftoken=" not in self.headers.get("Cookie", ""):
            self._send(403, "CSRF verification failed")
        elif MODE == "vuln" and "dbqid=" not in body:
            self._send(500, "<title>MultiValueDictKeyError at /dbviewer/</title><h2>Traceback</h2>"
                       "views.py in getdbviewer")
        else:
            self._send(500, "<h1>Server Error (500)</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
