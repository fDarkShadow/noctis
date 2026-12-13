#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("WD_MODE", "patched") == "vuln"
DIR = os.environ.get("WD_DIR", "/helpdesk")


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
        if urlsplit(self.path).path == DIR + "/wonderdesk.cgi":
            self._send(200, "<html><head><title>WonderDesk SQL</title></head><body>"
                            "<h1>>Help Desk</h1><p>WonderDesk SQL 4.14</p></body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if urlsplit(self.path).path == DIR + "/wonderdesk.cgi" and form.get("do", [""])[0] == "cust_lostpw":
            v = form.get("cus_email", [""])[0]
            shown = v if VULN_MODE else escape(v)
            self._send(200, "<html><body><p>No customer with the e-mail address %s was found.</p></body></html>" % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
