#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# vuln: assets/*.php answer without a session; patched: they redirect to the home page.
VULN = os.environ.get("SMS_MODE", "patched") == "vuln"
OTHER = os.environ.get("SMS_OTHER") == "1"  # same handlers, another product's login page
CATCHALL = os.environ.get("SMS_CATCHALL") == "1"  # "No_Record" for everything


class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}

    def _redirect(self):
        self.send_response(302)
        self.send_header("Location", "../")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if urlsplit(self.path).path == "/login.php":
            title = "Library Portal" if OTHER else "School Management"
            return self._send(200, "<html><head>\n<title>%s</title>\n</head><body></body></html>" % title)
        self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if CATCHALL:
            return self._send(200, '["No_Record"]')
        if urlsplit(self.path).path != "/assets/fetchTeachers.php":
            return self._send(404, "Not found")
        if not VULN:
            return self._redirect()
        self._send(200, '["No_Record"]' if "name" in form else "No name")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
