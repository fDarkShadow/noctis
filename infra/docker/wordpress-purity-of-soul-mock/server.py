#!/usr/bin/env python3
"""WordPress with the Purity Of Soul theme (CVE-2024-43348).

POS_MODE=reflect writes the request path into the sidebar search form as the 1.9 sidebar.php does
($_SERVER['PHP_SELF'], quotes slashed by WordPress); "escape" encodes it.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

VERSION = os.environ.get("POS_VERSION", "1.9")
MODE = os.environ.get("POS_MODE", "escape")
NAME = os.environ.get("POS_NAME", "Purity Of Soul")
PREFIX = os.environ.get("POS_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self):
        path = self.path.split("?", 1)[0]
        if path == PREFIX + "/wp-content/themes/purity-of-soul/style.css":
            return self._send(200, f"/*\nTheme Name: {NAME}\nVersion: {VERSION}\n*/\n", "text/css")
        script = PREFIX + "/index.php"
        if path != script and not path.startswith(script + "/"):
            return self._send(404, "Not found", "text/plain")
        self_path = unquote(path)
        if MODE == "reflect":
            self_path = self_path.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
        else:
            self_path = html.escape(self_path)
        self._send(200, f'<div id="sidebar">\n<form action="{self_path}" method="post">\n</form>\n</div>\n', "text/html")

    def do_GET(self):
        self._page()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._page()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
