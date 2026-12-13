#!/usr/bin/env python3
# Mock for phpAlbum.net main.php?cmd=setup var3 reflected XSS.
#
# PA_MODE
#   vuln     : var3 is printed unescaped inside an input attribute.
#   patched  : var3 is HTML-escaped.
#   echo     : every path prints every query value unescaped, with no product marker.
#   other    : not phpAlbum.net (no title), otherwise vuln behaviour.
# PA_DIR  install folder, default "/phpAlbum" ("" = web root); other paths answer 404 (echo answers everywhere).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PA_MODE", "patched")
DIR = os.environ.get("PA_DIR", "/phpAlbum")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(q.values()))
            return
        if parts.path != DIR + "/main.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        title = "" if MODE == "other" else "<title>phpAlbum.net</title>"
        v = q.get("var3", "") if q.get("cmd") == "setup" else ""
        shown = v if MODE in ("vuln", "other") else html.escape(v)
        self._send(200, "<html><head>%s</head><body><form><input name=\"var3\" value=\"%s\"></form></body></html>" % (title, shown))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
