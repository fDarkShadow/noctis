#!/usr/bin/env python3
# Mock for the OSSEC Web UI index.php?f=s searchid reflected XSS.
#
# OSSW_DIR  folder, default "" (web root); other paths answer 404 (echo answers everywhere).
# OSSW_MODE
#   vuln    : searchid is printed unescaped inside the form.
#   patched : searchid is HTML-escaped.
#   echo    : every path prints the decoded POST body unescaped (control must catch it).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("OSSW_MODE", "patched")
DIR = os.environ.get("OSSW_DIR", "")
PAGE = "/index.php"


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
        self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        form = dict(parse_qsl(raw, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body><h2>OSSEC Web UI</h2>%s</body></html>" % unquote_plus(raw))
        sp = urlsplit(self.path)
        if sp.path != DIR + PAGE or sp.query != "f=s":
            return self._send(404, "<html><body>Not found</body></html>")
        u = form.get("searchid", "")
        shown = u if MODE == "vuln" else html.escape(u)
        self._send(200, "<html><body><h2>OSSEC Web UI</h2><input name=\"searchid\" value=\"%s\"></body></html>" % shown)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
