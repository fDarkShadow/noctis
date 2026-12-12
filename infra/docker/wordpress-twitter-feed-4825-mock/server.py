#!/usr/bin/env python3
# Mock for the WordPress Twitter Feed plugin (wp-twitter-feed 0.3.1) bundled
# MagpieRSS script magpie/scripts/magpie_debug.php, url parameter reflected XSS
# (CVE-2010-4825).
#
# TWFEED_MODE
#   vuln      : magpie_debug.php prints the url parameter unescaped.
#   patched   : same page, url is HTML-escaped.
#   reflector : every *.php path prints url unescaped (generic reflector,
#               stopped by the absent-script witness).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("TWFEED_MODE", "patched")
PAGE = ('<html><body><form>RSS URL: <input type="text" size="50" name="url" value="{u}"><br />'
        '<input type="submit" value="Parse RSS"></form></body></html>')
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"
DIR = "/wp-content/plugins/wp-twitter-feed/magpie/scripts/"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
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
        u = dict(parse_qsl(parts.query, keep_blank_values=True)).get("url", "")
        if parts.path == DIR + "magpie_debug.php":
            self._send(200, PAGE.format(u=html.escape(u) if MODE == "patched" else u))
        elif MODE == "reflector" and parts.path.endswith(".php"):
            self._send(200, PAGE.format(u=u))
        else:
            self._send(404, NOT_FOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
