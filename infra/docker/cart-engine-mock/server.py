#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

# CARTENGINE_MODE: vuln (query string printed raw in a script), patched (query string HTML-encoded),
# noprod (reflects raw but is not Cart Engine)
MODE = os.environ.get("CARTENGINE_MODE", "patched")
DIR = os.environ.get("CARTENGINE_DIR", "").rstrip("/")
FOOT = "<p>powered by qEngine - CartEngine 3.0</p>"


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
        if self.path.split("?")[0] != DIR + "/index.php":
            return self._send(404, "Not found")
        q = unquote(self.path.split("?", 1)[1]) if "?" in self.path else ""
        if MODE != "vuln" and MODE != "noprod":
            q = html.escape(q, quote=True)
        foot = FOOT if MODE != "noprod" else ""
        self._send(200, "<html><body>" + foot + "<script>var q='" + q + "';</script></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
