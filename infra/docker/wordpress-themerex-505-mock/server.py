#!/usr/bin/env python3
"""style.css headers of the Qwery, Photolia and Buzz Stone themes (lot 505).

THEME_MODE: vuln (last affected release), patched (next release),
other (another vendor's theme under the same folder name).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("THEME_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    THEMES = {"qwery": ("Qwery", "3.6.1", "3.6.2"), "photolia": ("Photolia", "1.0.3", "1.0.4"),
              "buzzstone": ("Buzz Stone", "1.0.2", "1.0.3")}

    def do_GET(self):
        for slug, (name, old, new) in self.THEMES.items():
            if self.path == "/wp-content/themes/%s/style.css" % slug:
                author = "Somebody Else" if MODE == "other" else "ThemeREX"
                return self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n"
                                  % (name, author, new if MODE == "patched" else old), "text/css")
        self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
