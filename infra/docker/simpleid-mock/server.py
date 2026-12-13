#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("SIMPLEID_MODE", "patched") == "vuln"
DIR = os.environ.get("SIMPLEID_DIR", "/simpleid/www")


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
            state = q.get("s", [""])[0]
            shown = state if VULN_MODE else escape(state, quote=True)
            if q.get("q", [""])[0] == "login":
                self._send(200, "<html><body><form action=\"index.php\" method=\"post\">"
                                "<input type=\"hidden\" name=\"q\" value=\"login\"/>"
                                "<input type=\"hidden\" name=\"s\" value=\"%s\"/>"
                                "<input type=\"hidden\" name=\"nonce\" id=\"edit-nonce\" value=\"n\"/>"
                                "</form></body></html>" % shown)
            else:
                self._send(200, "<html><body>SimpleID</body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
