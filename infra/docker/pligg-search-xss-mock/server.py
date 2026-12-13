#!/usr/bin/env python3
"""Pligg 1.0.4 search.php mock — reflected 'search' parameter.

PLIGG_SEARCH_MODE:
  vuln     — the search term is echoed raw in the results page (Pligg 1.0.4).
  patched  — the term is HTML-encoded.
  noform   — not Pligg (no login form): echoes everything raw on any page.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PLIGG_SEARCH_MODE", "patched")

LOGIN = (
    "<!DOCTYPE html><html><head><title>Login | Pligg</title></head><body>"
    '<form action="/login.php" method="post">'
    '<input type="hidden" name="processlogin" value="1"/>'
    '<input type="hidden" name="return" value=""/>'
    '<input type="text" name="username"/><input type="password" name="password"/>'
    "</form></body></html>"
)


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

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if path.startswith("/pligg/"):
            path = path[len("/pligg"):]
        get = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        term = get.get("search", "")
        if MODE == "noform":
            return self._send(200, "<html><body>%s</body></html>" % term)
        if path == "/login.php":
            return self._send(200, LOGIN)
        if path == "/search.php":
            shown = term if MODE == "vuln" else esc(term)
            return self._send(200, '<html><head><title>Search | Pligg</title></head><body>'
                                   '<form action="search.php"><input type="text" name="search" '
                                   'value="%s"/></form></body></html>' % shown)
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
