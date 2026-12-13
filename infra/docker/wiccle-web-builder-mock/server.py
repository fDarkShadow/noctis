#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("WICCLE_MODE", "patched") == "vuln"
DIR = os.environ.get("WICCLE_DIR", "/wiccle")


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
            q = parse_qs(u.query)
            if q.get("module") == ["site"] and q.get("show") == ["post_search"]:
                txt = q.get("post_text", [""])[0]
                shown = txt if VULN_MODE else escape(txt)
                return self._send(200, "<html><head><title>Wiccle Web Builder</title></head>"
                                       "<body><b>%s</b></body></html>" % shown)
        self._send(404, "<html><body>404 Not Found</body></html>")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
