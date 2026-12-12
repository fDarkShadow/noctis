#!/usr/bin/env python3
"""WordPress Facebook Promotion Generator plugin swarm-settings.php XSS mock (CVE-2014-4528).

FBPROMO4528_MODE:
  vuln     <dir>/wp-content/plugins/fbpromotions/admin/swarm-settings.php prints promo_type, fb_edit_action and promo_id unencoded
  patched  the values are HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
FBPROMO4528_DIR: WordPress folder, default ""; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

KEYS = ("promo_type", "fb_edit_action", "promo_id")

MODE = os.environ.get("FBPROMO4528_MODE", "patched")
DIR = os.environ.get("FBPROMO4528_DIR", "")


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/wp-content/plugins/fbpromotions/admin/swarm-settings.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        vals = [params.get(k, "") for k in KEYS]
        if MODE != "vuln":
            vals = [html.escape(v) for v in vals]
        self._send(200, "<html><body><h2>SETTINGS<</h2><input value='%s'><input value='%s'><input value='%s'></body></html>" % tuple(vals))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
