#!/usr/bin/env python3
"""osCMax admin login mock (CVE-2012-1664): reflected username in the error page."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OSCMAX_MODE", "patched")  # vuln | patched | static
DIR = os.environ.get("OSCMAX_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if u.path != DIR + "/admin/login.php" or "process" not in parse_qs(u.query).get("action", []):
            return self._send(404, "Not found")
        user = form.get("username", [""])[0]
        if MODE == "vuln":
            shown = user
        elif MODE == "static":
            shown = "admin"  # never reflects
        else:
            shown = html.escape(user)
        self._send(200, "<html><body><table><tr><td class=\"messageStackError\">"
                        "Error: Wrong Username or password: %s</td></tr></table></body></html>" % shown)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
