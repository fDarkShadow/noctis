#!/usr/bin/env python3
"""NUUO NVRmini 2 css_parser.php mock. NCP_MODE: vuln (css= returns the named file, incl. the script itself),
patched (css= only serves style sheets), echo (same source page for every css value -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("NCP_MODE", "patched")
SOURCE = (b"<?php\n/* please use an absolute address for your css /*\n$css = $_GET['css'];\nreadfile($css);\n?>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/css_parser.php":
            return self._send(404, b"Not found")
        css = (parse_qs(u.query).get("css") or [""])[0]
        if MODE == "echo":
            return self._send(200, SOURCE)
        if MODE == "vuln" and css == "css_parser.php":
            return self._send(200, SOURCE)
        self._send(200, b"", "text/css")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
