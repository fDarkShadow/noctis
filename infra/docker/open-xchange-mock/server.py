#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("OXMOCK_MODE", "patched") == "vuln"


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
        if u.path in ("/ox6/index.html", "/ox.html"):
            self._send(200, "<html><head><title>Open-Xchange Server</title></head>"
                            "<body>Open-Xchange Server login</body></html>")
        elif u.path == "/servlet/TestServlet":
            q = parse_qs(u.query)
            out = "".join("<li>%s=%s</li>" % (escape(k), v if VULN_MODE else escape(v))
                          for k, vs in q.items() for v in vs)
            self._send(200, "<html><body><h1>TestServlet</h1><ul>%s</ul></body></html>" % out)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
