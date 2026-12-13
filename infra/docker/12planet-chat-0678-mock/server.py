#!/usr/bin/env python3
"""12Planet Chat Server InfoServlet page parameter XSS mock (CVE-2004-0678).

PLANET0678_MODE:
  vuln     InfoServlet prints the page parameter unencoded
  patched  the page parameter is HTML-encoded
  echo     honeypot: every path prints every query value unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PLANET0678_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Jetty/4.2"
    sys_version = ""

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
        # raw request line: http.server does not decode the query
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        elif parts.path == "/servlet/one2planet.infolet.InfoServlet":
            page = params.get("page", "")
            if MODE != "vuln":
                page = html.escape(page)
            self._send(200, "<html><head><title>12Planet Chat Server</title></head>"
                            "<body>Info: %s</body></html>" % page)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
