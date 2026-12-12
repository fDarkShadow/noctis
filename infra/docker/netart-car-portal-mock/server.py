#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CARPORTAL_MODE", "patched") == "vuln"
DIR = os.environ.get("CARPORTAL_DIR", "/car_portal")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == DIR + "/index.php":
            return self._send(200, "<html><head><title>NetArt Media</title></head>"
                                   "<body><h1>Car Portal</h1></body></html>")
        if u.path == DIR + "/include/images.php":
            y = parse_qs(u.query).get("y", [""])[0]
            shown = y if VULN_MODE else escape(y)
            return self._send(200, "<html><body><img alt='x'>%s</body></html>" % shown)
        self._send(404, "<html><body>404 Not Found</body></html>")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
