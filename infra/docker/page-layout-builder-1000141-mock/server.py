#!/usr/bin/env python3
"""Page Layout Builder layout-settings.php XSS mock (CVE-2016-1000141).

PLB1000141_MODE:
  vuln     <dir>/wp-content/plugins/page-layout-builder/includes/layout-settings.php prints the layout_settings_id parameter unencoded
  patched  layout_settings_id is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no plugin path)
PLB1000141_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PLB1000141_MODE", "patched")
DIR = os.environ.get("PLB1000141_DIR", "")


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
        if parts.path != DIR + "/wp-content/plugins/page-layout-builder/includes/layout-settings.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        search = params.get("layout_settings_id", "")
        if MODE != "vuln":
            search = html.escape(search)
        self._send(200, "<html><body><form action=\"" + DIR + "/wp-content/plugins/page-layout-builder/includes/layout-settings.php\">"
                        '<input type="hidden" name="layout_settings_id" value="%s"></form></body></html>' % search)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
