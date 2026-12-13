#!/usr/bin/env python3
"""EditWrx Lite wrx.cgi download command-injection mock (route on the raw request line).

The vulnerable CGI hands download to a shell; this mock only emulates the one command the check sends,
;echo NOCTIS$((A*B))| (the product is computed here, no command runs).

EDITWRX_MODE:
  vuln     /editwrx/wrx.cgi is identified and the injected echo prints NOCTIS<A*B>
  patched  download is validated (400), the CGI is still identified
  echo     honeypot: reflects the raw download value, never the product
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("EDITWRX_MODE", "patched")
PAGE = "/editwrx/wrx.cgi"
DL = "/editwrx/wrx.cgi?download="
EXPR = re.compile(r"^;echo NOCTIS\$\(\((\d+)\*(\d+)\)\)\|$")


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
        raw = self.requestline.split(" ")[1]
        if raw == PAGE:
            return self._send(200, "<html><head><title>My Site - EditWrx</title></head><body></body></html>")
        if raw.startswith(DL):
            if MODE == "patched":
                return self._send(400, "bad request")
            val = unquote(raw[len(DL):])
            if MODE == "echo":
                return self._send(200, "<html><body>Download %s</body></html>" % val)
            m = EXPR.match(val)
            out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else ""
            return self._send(200, "<html><body>%s</body></html>" % out)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
