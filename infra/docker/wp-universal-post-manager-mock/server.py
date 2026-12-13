#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

# UPM_MODE: vuln (number printed raw), patched (HTML-encoded), absent (plugin not installed),
#           echo (honeypot: every path answers 200 with the raw request target)
MODE = os.environ.get("UPM_MODE", "patched")
DIR = os.environ.get("UPM_DIR", "").rstrip("/")
PATH = DIR + "/wp-content/plugins/universal-post-manager/template/bookmarks_slider_h.php"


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
        if MODE == "echo":
            return self._send(200, "<html><body><pre>GET " + unquote(self.path) + "</pre></body></html>")
        if u.path == PATH and MODE != "absent":
            v = parse_qs(u.query).get("number", [""])[0]
            if MODE == "patched":
                v = html.escape(v, quote=True)
            return self._send(200, "<html><body><div>" + v + "</div></body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
