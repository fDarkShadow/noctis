#!/usr/bin/env python3
"""GLPI js/common.js mock for CVE-2024-41678.

GLPI41678_MODE: vuln | patched | other (another product serving a script with the same size units)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GLPI41678_MODE", "patched")
HEADER = "/**\n * GLPI - Gestionnaire Libre de Parc Informatique\n */\n"
OLD = "function getSize(size) {\n    var bytes   = ['o', 'Kio', 'Mio', 'Gio', 'Tio'];\n}\n"
NEW = "function getSize(size) {\n    var bytes = [\n        _x('size', 'B'),\n        _x('size', 'KiB'),\n    ];\n}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = 404, "Not found"
        if self.path == "/js/common.js":
            code = 200
            body = OLD if MODE == "other" else HEADER + (OLD if MODE == "vuln" else NEW)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/javascript")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
