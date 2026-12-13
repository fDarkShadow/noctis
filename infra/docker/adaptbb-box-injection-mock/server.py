#!/usr/bin/env python3
"""AdaptBB profile box-parameter code injection mock.

The vulnerable page "evaluates" the box value: this mock emulates the only PHP the check sends,
echo "NOCTIS".(A*B), by computing the product itself (no code is executed).

ADAPTBB_BOX_MODE:
  vuln     the box value is evaluated: the page prints NOCTIS<A*B>
  patched  the box value is shown HTML-escaped, nothing is evaluated
  echo     honeypot: the raw box value is reflected (the source text, never the product)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ADAPTBB_BOX_MODE", "patched")
EXPR = re.compile(r'echo\s+"NOCTIS"\s*\.\s*\(\s*(\d+)\s*\*\s*(\d+)\s*\)')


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
        q = parse_qs(u.query)
        if u.path != "/index.php" or q.get("do") != ["profile"]:
            return self._send(404, "<html><body>Not found</body></html>")
        box = q.get("box", [""])[0]
        if MODE == "vuln":
            m = EXPR.search(box)
            out = "<pre>NOCTIS%d</pre>" % (int(m.group(1)) * int(m.group(2))) if m else ""
            return self._send(200, "<html><body>Profile %s</body></html>" % out)
        shown = box if MODE == "echo" else html.escape(box)
        self._send(200, "<html><body>Profile of %s: %s</body></html>" % (q.get("user", [""])[0], shown))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
