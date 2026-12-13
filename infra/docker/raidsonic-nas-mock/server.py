#!/usr/bin/env python3
"""NAS timeHandler.cgi timeZone command injection mock (time based).

NAS_MODE:
  vuln     the timeZone field reaches a shell: `sleep N` delays the reply by N seconds
  patched  the field is validated, the reply is immediate
  slow     honeypot that delays every POST by 4 seconds whatever it carries
  echo     honeypot answering the user administration page for every /cgi/ path
Also: in vuln mode /cgi/user/user.cgi is served without a login (authentication bypass);
in patched mode it redirects to /login.cgi.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NAS_MODE", "patched")
LOGIN = ("<html><head><title>IB-NAS5220</title></head><body><script>function focusLogin(){}</script>"
         "<form action='/loginHandler.cgi' method='post'></form></body></html>")


USERS = ("<html><body><form action='/cgi/user/userHandler.cgi'><select name='user'>"
         "<option>admin</option><option>guest</option></select></form></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/login.cgi":
            self._send(200, LOGIN)
        elif MODE == "echo" and path.startswith("/cgi/"):
            self._send(200, USERS)
        elif path == "/cgi/user/user.cgi":
            if MODE == "vuln":
                self._send(200, USERS)
            else:
                self.send_response(302)
                self.send_header("Location", "/login.cgi")
                self.send_header("Content-Length", "0")
                self.end_headers()
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        if urlsplit(self.path).path != "/cgi/time/timeHandler.cgi":
            return self._send(404, "<html><body>Not Found</body></html>")
        tz = parse_qs(raw).get("timeZone", [""])[0]
        if MODE == "slow":
            time.sleep(4)
        elif MODE == "vuln":
            m = re.search(r"`sleep (\d+)`", tz)
            if m:
                time.sleep(min(int(m.group(1)), 10))
        self._send(200, "<html><body>Time settings saved</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
