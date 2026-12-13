#!/usr/bin/env python3
# Mock for the Oracle Identity Management 10g forgotpassword username reflected XSS.
#
# OIDM_MODE
#   vuln    : the username is printed unescaped in the "Your username" message.
#   patched : the username is HTML-escaped.
#   echo    : every path (GET and POST) prints the request body and query unescaped (control must catch it).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OIDM_MODE", "patched")
TITLE = "<html><head><title>x</title></head><body><h1>Oracle Identity Management</h1>"


class Handler(BaseHTTPRequestHandler):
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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, TITLE.replace("<h1>", "<h1>>") + "Your username '</body></html>")
        if path == "/index.html":
            return self._send(200, TITLE + "</body></html>")
        self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        form = dict(parse_qsl(raw, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>Your username '%s' %s</body></html>" % (form.get("username", ""), raw))
        if urlsplit(self.path).path != "/usermanagement/forgotpassword/index.jsp":
            return self._send(404, "<html><body>Not found</body></html>")
        u = form.get("username", "")
        shown = u if MODE == "vuln" else html.escape(u)
        self._send(200, "<html><body><p>Your username '%s' was not found.</p></body></html>" % shown)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
