#!/usr/bin/env python3
"""WordPress DZS Videogallery (<= 8.60) ajax.php type reflected XSS mock (no CVE).

DZS_MODE
  vuln      ajax.php prints the type value raw in a player markup that names the plugin
  patched   the type value is HTML-encoded
  echo      catch-all: every path prints the query values raw and names the plugin
DZS_BASE    WordPress folder, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DZS_MODE", "patched")
BASE = os.environ.get("DZS_BASE", "").rstrip("/")
AJAX = BASE + "/wp-content/plugins/dzs-videogallery/ajax.php"


def page(t):
    return ('<html><body><div class="videogallery" data-src="/wp-content/plugins/dzs-videogallery/player.swf" '
            'data-type="%s"></div></body></html>' % t)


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
        t = parse_qs(u.query, keep_blank_values=True).get("type", [""])[0]
        if MODE == "echo":
            return self._send(200, page(t))
        if u.path == AJAX:
            return self._send(200, page(t if MODE == "vuln" else html.escape(t, quote=True)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
