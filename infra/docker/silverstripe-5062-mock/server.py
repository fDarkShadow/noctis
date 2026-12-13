#!/usr/bin/env python3
"""SilverStripe installer mock — CVE-2015-5063 (install.php admin fields XSS).

SILVERSTRIPE_MODE:
  vuln       POST /silverstripe/install.php prints admin[username] / admin[password]
             back into the form inputs unescaped.
  patched    same page, the values are HTML-escaped.
  static     the page always prints the document.cookie payload — a per-scan marker
             is required.
  reflector  not SilverStripe: the raw request body is echoed back.
SilverStripe is served under /silverstripe.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SILVERSTRIPE_MODE", "patched")
BASE = "/silverstripe"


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
        self._send(404, "Not Found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        if MODE == "reflector":
            return self._send(200, "<html><title>SilverStripe CMS</title><body>%s</body></html>" % raw)
        if self.path != BASE + "/install.php":
            return self._send(404, "Not Found")
        q = parse_qs(raw)
        user = q.get("admin[username]", [""])[0]
        pw = q.get("admin[password]", [""])[0]
        if MODE == "static":
            user = pw = '"><script>alert(document.cookie)</script>'
        if MODE == "patched":
            user, pw = html.escape(user), html.escape(pw)
        self._send(200, "<html><head><title>SilverStripe CMS / Framework Installation</title></head><body>"
                        "<form action=\"install.php\" method=\"post\">"
                        "<input type=\"text\" name=\"admin[username]\" value=\"%s\">"
                        "<input type=\"password\" name=\"admin[password]\" value=\"%s\">"
                        "</form></body></html>" % (user, pw))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
