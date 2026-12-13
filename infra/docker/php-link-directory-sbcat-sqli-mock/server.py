#!/usr/bin/env python3
"""PHP Link Directory mock — /directory/showcats.php?sbcat_id=<value> SQL injection.

PLD_MODE:
  vuln     sbcat_id is pasted into a four-column query: UNION SELECT 1,concat(0x4e4f43544953,A*B),3,4 shows NOCTIS<A*B>
  patched  sbcat_id is cast to an integer, nothing computed
  always   echo/honeypot: prints the whole query string back (must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("PLD_MODE", "patched")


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
        u = urlsplit(self.path)
        if u.path == "/directory/index.php":
            return self._send(200, "<html><body><h1>PHP Link Directory software</h1></body></html>")
        if u.path != "/directory/showcats.php":
            return self._send(404, "Not found")
        ident = parse_qs(u.query).get("sbcat_id", [""])[0]
        out = ""
        if MODE == "always":
            out = u.query
        elif MODE == "vuln":
            m = re.fullmatch(r"-9999 UNION ALL SELECT 1,concat\(0x4e4f43544953,(\d+)\*(\d+)\),3,4-- -", ident)
            if m:
                out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, "<html><body>Categories <a>%s</a></body></html>" % out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
