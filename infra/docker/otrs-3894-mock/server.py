#!/usr/bin/env python3
"""OTRS 2.0.x agent interface mock — CVE-2005-3894 (QueueID reflected XSS).

POST /index.pl Action=Login&User=..&Password=..  -> Set-Cookie: Session=<id>
GET  /index.pl?QueueID=<v> with that cookie       -> agent page reflecting QueueID

OTRS_MODE: vuln reflects QueueID raw; patched HTML-encodes it.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("OTRS_MODE", "patched") == "vuln"
USER, PASSWORD, SID = "root@localhost", "otrs-agent-pw", "a1b2c3d4e5f60718293a4b5c6d7e8f90"

PAGE = """<!DOCTYPE html><html><head><title>Queue view - OTRS 2.0.3</title></head>
<body><a href="index.pl?Action=Logout">Logout</a>
<h1>Queue view</h1><p>QueueID: %s</p></body></html>
"""
LOGIN = "<html><head><title>Login - OTRS 2.0.3</title></head><body><form>Login</form></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/index.pl":
            return self._send(404, "Not found")
        if f"Session={SID}" not in self.headers.get("Cookie", ""):
            return self._send(200, LOGIN)
        qid = parse_qs(u.query).get("QueueID", [""])[0]
        self._send(200, PAGE % (qid if VULN_MODE else html.escape(qid)))

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode())
        if self.path.startswith("/index.pl") and f.get("User") == [USER] and f.get("Password") == [PASSWORD]:
            return self._send(200, "<html>OK</html>", [("Set-Cookie", f"Session={SID}")])
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
