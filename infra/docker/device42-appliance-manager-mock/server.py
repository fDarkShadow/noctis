#!/usr/bin/env python3
"""Device42 Appliance Manager login mock (Django-style csrftoken + d42amid session cookies).
D42_MODE: vuln (d42admin/default logs in), patched (other password), acceptall (every login succeeds).
D42_PING: /ping/ behind the login — "vuln" runs a backquoted `expr N \\* M` from pingip and prints the result in the
"ping: unknown host" error (default when D42_MODE=vuln), "safe" prints pingip literally (default otherwise)."""
import os
import random
import re
import string
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("D42_MODE", "patched")
REAL = "default" if MODE == "vuln" else "Str0ng-" + "x" * 8
PING = os.environ.get("D42_PING", "vuln" if MODE == "vuln" else "safe")
SESSIONS = set()


def tok(n=32):
    return "".join(random.choice(string.ascii_letters + string.digits) for _ in range(n))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _cookie(self, name):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    def _form(self, csrf=None):
        csrf = csrf or tok()
        html = ('<html><head><title>Device42 Appliance Manager - Login</title></head><body><form method="post">'
                '<input type="hidden" name="csrfmiddlewaretoken" value="%s"><input name="username"><input name="password" type="password"></form></body></html>' % csrf)
        self._send(200, html, [("Set-Cookie", "csrftoken=%s; Path=/" % csrf), ("Set-Cookie", "d42amid=%s; Path=/; HttpOnly" % tok())])

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/accounts/login/":
            return self._form()
        if path == "/" and self._cookie("d42amid") in SESSIONS:
            return self._send(200, "<html><head><title>Device42 Appliance Manager</title></head><body>Dashboard</body></html>")
        if path == "/":
            return self._send(302, "", [("Location", "/accounts/login/?next=/")])
        self._send(404, "Not found")

    def _ping(self, f):
        csrf = (f.get("csrfmiddlewaretoken") or [""])[0]
        if self._cookie("d42amid") not in SESSIONS:
            return self._send(302, "", [("Location", "/accounts/login/?next=/ping/")])
        if not csrf or csrf != self._cookie("csrftoken"):
            return self._send(403, "CSRF verification failed")
        pingip = (f.get("pingip") or [""])[0]
        if PING == "vuln":
            def run(m):
                return str(int(m.group(1)) * int(m.group(2)))
            pingip = re.sub(r"`expr (\d+) \\\* (\d+)`", run, pingip)
        self._send(200, "<html><head><title>Device42 Appliance Manager - Ping</title></head><body><pre>ping: unknown host %s</pre></body></html>" % pingip)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if urlsplit(self.path).path == "/ping/":
            return self._ping(f)
        if urlsplit(self.path).path != "/accounts/login/":
            return self._send(404, "Not found")
        csrf = (f.get("csrfmiddlewaretoken") or [""])[0]
        user = (f.get("username") or [""])[0]
        pw = (f.get("password") or [""])[0]
        if not csrf or csrf != self._cookie("csrftoken"):
            return self._send(403, "CSRF verification failed")
        if MODE == "acceptall" or (user == "d42admin" and pw == REAL):
            sid = tok()
            SESSIONS.add(sid)
            return self._send(302, "", [("Location", "/"), ("Set-Cookie", "d42amid=%s; Path=/; HttpOnly" % sid)])
        self._form(csrf)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
