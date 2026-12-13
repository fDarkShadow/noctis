#!/usr/bin/env python3
"""php-Charts wizard/index.php type-parameter code injection mock.

The vulnerable wizard "evaluates" the type value: this mock emulates the only PHP the check sends,
';exit("NOCTIS".(A*B));// , by computing the product itself (no code is executed).

PHPCHARTS_MODE:
  vuln     the type value breaks out of its string: the page prints NOCTIS<A*B>
  patched  the type value is shown HTML-escaped, nothing is evaluated
  echo     honeypot: the raw type value is reflected (the source text, never the product)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPCHARTS_MODE", "patched")
EXPR = re.compile(r"^';\s*exit\(\s*\"NOCTIS\"\s*\.\s*\(\s*(\d+)\s*\*\s*(\d+)\s*\)\s*\)\s*;\s*//")
PAGE = "<html><head><title>php-Charts Wizard</title></head><body>Chart wizard %s</body></html>"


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
        if u.path != "/wizard/index.php":
            return self._send(404, "<html><body>Not found</body></html>")
        t = parse_qs(u.query).get("type", [""])[0]
        if MODE == "vuln":
            m = EXPR.match(t)
            if m:  # exit("NOCTIS".(A*B)) prints the string and stops the script
                return self._send(200, "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))))
            return self._send(200, PAGE % "")
        self._send(200, PAGE % (t if MODE == "echo" else html.escape(t)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
