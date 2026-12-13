#!/usr/bin/env python3
"""FlatPress comment form mock — reflected 'name' field.

FLATPRESS_MODE:
  vuln     — the posted name is echoed raw in the comment form (FlatPress < 0.1010.2).
  patched  — the name is HTML-encoded.
  noform   — not FlatPress (no generator tag): echoes POST bodies raw anywhere.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FLATPRESS_MODE", "patched")
ENTRY = "entry110603-123922"
GEN = '<meta name="generator" content="FlatPress" />'


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        url = urlsplit(self.path)
        p = url.path
        if p.startswith("/flatpress/"):
            p = p[len("/flatpress"):]
        return p, url.query

    def do_GET(self):
        p, _ = self._path()
        if p in ("/", "/index.php") and MODE != "noform":
            return self._send(200, "<html><head>%s</head><body><a href=\"index.php?entry=%s\">Hello</a></body></html>" % (GEN, ENTRY))
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        p, q = self._path()
        n = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}
        name = form.get("name", "")
        if MODE == "noform":
            return self._send(200, "<html><body>%s</body></html>" % name)
        if p == "/index.php" and ("entry:" + ENTRY) in q:
            shown = name if MODE == "vuln" else esc(name)
            return self._send(200, "<html><head>%s</head><body><form method=\"post\"><input name=\"name\" value=\"%s\"/></form></body></html>" % (GEN, shown))
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
