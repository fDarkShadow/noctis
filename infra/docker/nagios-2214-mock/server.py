#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
DIR = os.environ.get("MOCK_DIR", "/nagios/cgi-bin")

GRID = ("<html><body><div>Current Network Status</div>"
        "<div>Status Grid For All Service Groups</div>"
        "<table><tr><td>web01</td><td>HTTP</td></tr></table></body></html>")
DENIED = ("<html><body><div>Current Network Status</div>"
          "<div>Status Grid For All Service Groups</div>"
          "<p>It appears as though you do not have permission to view information for any of the hosts "
          "you requested...</p></body></html>")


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
        q = parse_qs(u.query)
        if u.path == DIR + "/status.cgi" and q.get("servicegroup") == ["all"] and q.get("style") == ["grid"]:
            self._send(200, GRID if VULN_MODE else DENIED)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
