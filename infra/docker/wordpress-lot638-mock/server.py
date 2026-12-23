#!/usr/bin/env python3
"""ThemeREX theme stylesheets. THEME_MODE: <vuln|patched|other>-<reisen|plumbing>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("THEME_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        mode, _, theme = MODE.partition("-")
        slug, name, old, new = {"reisen": ("reisen", "Reisen", "1.4.1", "1.5.15"),
                                "plumbing": ("plumbing-parts", "Plumbing", "1.6", "4.20.0")}.get(theme or "reisen")
        if self.path.split("?", 1)[0] != "/wp-content/themes/%s/style.css" % slug:
            return self._send(404, "Not found")
        author = "Another Author" if mode == "other" else "ThemeREX"
        version = new if mode == "patched" else old
        self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, author, version), "text/css")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
