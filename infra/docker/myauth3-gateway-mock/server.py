#!/usr/bin/env python3
"""MyAuth3 Gateway login 'pass' SQL injection mock (no CVE).

MYAUTH_MODE
  vuln     pass is pasted into the login query: `' or 1=1#` logs in and shows the user panel
  patched  pass is escaped, only valid credentials log in
  blanket  accept-all honeypot: the user panel answers every POST
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MYAUTH_MODE", "patched")
PANEL = "<html><body><h1>Painel</h1><p>cotas</p><a href=x>Alterar senha&amp;dados</a></body></html>"
LOGIN = "<html><body><div>>MyAuth3 Gateway</</div><form method=post>login</form></body></html>"
FAIL = "<html><body><div>>MyAuth3 Gateway</</div>Login invalido</body></html>"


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
        if urlsplit(self.path).path == "/index.php":
            return self._send(200, LOGIN)
        self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if u.path != "/index.php":
            return self._send(404, "Not found")
        if MODE == "blanket":
            return self._send(200, PANEL)
        pw = form.get("pass", [""])[0]
        if MODE == "vuln" and re.search(r"'\s*or\s+1\s*=\s*1", pw, re.I):
            return self._send(200, PANEL)
        self._send(200, FAIL)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
