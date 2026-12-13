#!/usr/bin/env python3
"""OTRS 2.0.x AgentTicketMailbox Subaction XSS mock (CVE-2007-2524, authenticated).

OTRS2524_MODE:
  vuln     after a login (admin / otrs-agent-pw) the mailbox screen prints Subaction unencoded
  patched  Subaction is HTML-encoded
  echo     honeypot: every path answers 200 and prints every query value unencoded, no login
OTRS2524_DIR: OTRS folder, default "/otrs"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OTRS2524_MODE", "patched")
DIR = os.environ.get("OTRS2524_DIR", "/otrs")
USER, PASSWORD, SESSION = "admin", "otrs-agent-pw", "a1b2c3d4e5f60718"


class Handler(BaseHTTPRequestHandler):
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

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/index.pl":
            self._send(404, "Not found")
            return
        if "Session=" + SESSION not in (self.headers.get("Cookie") or ""):
            self._send(200, "<html><body><form>Login</form></body></html>")
            return
        sub = params.get("Subaction", "")
        if MODE != "vuln":
            sub = html.escape(sub)
        self._send(200, "<html><body><a href=\"?Action=Logout\">Logout</a><div>Mailbox %s</div></body></html>" % sub)

    def do_POST(self):
        parts = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True)) if n else {}
        if MODE == "echo" or parts.path != DIR + "/index.pl":
            self._send(404 if MODE != "echo" else 200, "<html><body>nope</body></html>")
            return
        if form.get("User") == USER and form.get("Password") == PASSWORD:
            self._send(302, "", [("Set-Cookie", "OTRSBrowserTest=1; path=/"),
                                 ("Set-Cookie", "Session=%s; path=/" % SESSION),
                                 ("Location", DIR + "/index.pl")])
        else:
            self._send(200, "<html><body><form>Login failed</form></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
