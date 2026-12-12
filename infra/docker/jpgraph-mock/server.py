#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

VULN_MODE = os.environ.get("JPGRAPH_MODE", "patched") == "vuln"
DIR = os.environ.get("JPGRAPH_DIR", "/jpgraph/src/Examples")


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
        if u.path == DIR + "/csim_in_html_ex1.php":
            keys = [k for k, _ in parse_qsl(u.query, keep_blank_values=True)]
            shown = "".join(k if VULN_MODE else escape(k) for k in keys)
            self._send(200, "<html><body><h3>Image map example</h3>"
                            "<form action=\"?%s\"></form></body></html>" % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
