#!/usr/bin/env python3
# Mock for Webshop hun 1.062S index.php reflected cross-site scripting
# (CVE-2015-2244; the same release also has CVE-2015-2242 SQL injection and
# CVE-2015-2243 directory traversal, not modelled here).
#
# No source of the product is reachable; the mock follows the advisory text:
# index.php prints the param, center, lap, termid and nyelv_id parameters
# into the page without escaping, and every page carries the
# "Powered by Webshop hun" credit.
#
# WEBSHOP_MODE
#   vuln      : lap is printed unescaped.
#   patched   : lap is HTML-escaped.
#   reflector : not Webshop hun — every *.php path, existing or not, prints
#               its parameters unescaped (generic reflector, must not be
#               reported thanks to the feed's absent-script control); the
#               landing page still carries the credit.
# WEBSHOP_DIR  folder of the shop, default "" (web root); "/webshop" also works.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBSHOP_MODE", "patched")
DIR = os.environ.get("WEBSHOP_DIR", "")

PAGE = """<html>
<head><title>Webshop</title></head>
<body>
<h1>Webshop</h1>
<div id="content">{content}</div>
<hr>
<font size="1">Powered by Webshop hun</font>
</body>
</html>
"""

NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.10"
    sys_version = ""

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
        parts = urlsplit(self.path)
        path = parts.path
        params = dict(parse_qsl(parts.query, keep_blank_values=True))

        if MODE == "reflector" and path.endswith(".php"):
            self._send(200, "<html><body>Request: " + " ".join(params.values()) + "</body></html>")
            return

        if path in (DIR + "/", DIR + "/index.php"):
            lap = params.get("lap", "")
            shown = lap if MODE in ("vuln", "reflector") else html.escape(lap)
            content = "Welcome to our shop." if not lap else 'Page: <a href="index.php?lap=%s">%s</a>' % (shown, shown)
            self._send(200, PAGE.format(content=content))
            return

        self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
