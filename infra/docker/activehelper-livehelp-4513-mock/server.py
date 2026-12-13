#!/usr/bin/env python3
"""ActiveHelper LiveHelp offline.php MESSAGE XSS mock (CVE-2014-4513).

AH4513_MODE:
  vuln     <dir>/wp-content/plugins/activehelper-livehelp/server/offline.php prints the MESSAGE parameter unencoded
  patched  MESSAGE is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no LiveHelp title text)
AH4513_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("AH4513_MODE", "patched")
DIR = os.environ.get("AH4513_DIR", "")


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
        if parts.path != DIR + "/wp-content/plugins/activehelper-livehelp/server/offline.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        search = params.get("MESSAGE", "")
        if MODE != "vuln":
            search = html.escape(search)
        self._send(200, "<html><head><title>Offline</title></head><body><h1>www.activehelper.com Live Help</h1>"
                        '<form><textarea name="MESSAGE">%s</textarea></form></body></html>' % search)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
