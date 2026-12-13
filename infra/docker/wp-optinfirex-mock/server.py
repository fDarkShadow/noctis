#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# OPT_MODE: vuln (id printed raw), patched (HTML-encoded), absent (plugin not installed)
MODE = os.environ.get("OPT_MODE", "patched")
DIR = os.environ.get("OPT_DIR", "").rstrip("/")
PATH = DIR + "/wp-content/plugins/optinfirex/lp/index.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == PATH and MODE != "absent":
            v = parse_qs(u.query).get("id", [""])[0]
            if MODE == "patched":
                v = html.escape(v, quote=True)
            return self._send(200, '<html><body><h1>Signing Up!</h1><input type="hidden" name="id" value="' + v + '"/></body></html>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
