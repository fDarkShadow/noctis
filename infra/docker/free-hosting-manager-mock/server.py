#!/usr/bin/env python3
"""Free Hosting Manager mock — clients/packages.php id parameter SQL injection.

FHM_MODE:
  vuln     the id parameter is placed in a quoted SQL string: an 18-column UNION ALL SELECT whose last column
           is CONCAT(0x4e4f43544953,A*B) shows NOCTIS<A*B> in the page (the product is computed here).
  patched  the id parameter is escaped: no injected value is ever shown.
  echo     honeypot printing the whole query string on every page (never a computed value).
FHM_DIR  install folder, default "" (web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote_plus

from mocklib import serve

MODE = os.environ.get("FHM_MODE", "patched")
DIR = os.environ.get("FHM_DIR", "")

HOME = "<html><head><title>Welcome to Free Hosting Manager</title></head><body>Login</body></html>"
UNION = re.compile(r"CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\)", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><head><title>Free Hosting Manager</title></head><body>"
                       + unquote_plus(u.query) + "</body></html>")
            return
        if u.path == DIR + "/index.php":
            self._send(200, HOME)
        elif u.path == DIR + "/clients/packages.php":
            q = unquote_plus(u.query)
            m = UNION.search(q) if MODE == "vuln" and q.startswith("id=-1'") else None
            extra = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else ""
            self._send(200, "<html><body><h1>Packages</h1><table><tr><td>%s</td></tr></table></body></html>" % extra)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
