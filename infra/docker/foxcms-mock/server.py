#!/usr/bin/env python3
"""FoxCMS error page for an unknown plus controller (CVE-2025-55422). Modes: vuln (1.2.6), patched (1.3.x), echo."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("FOXCMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            # not the product: reflects the decoded request on every path
            return self._send(200, "<html><body>%s</body></html>" % unquote(self.path))
        prefix = "/index.php/plus/"
        if not parts.path.startswith(prefix):
            return self._send(404, "Not found")
        name = parts.path[len(prefix):]
        if MODE == "vuln":
            name = unquote(name)
        self._send(500, "<html><head><title>FoxCMS\u7cfb\u7edf\u63d0\u793a</title></head><body><div>\n"
                        "            \u63a7\u5236\u5668\u4e0d\u5b58\u5728:%s        </div><p>Powered by FoxCMS V1.2.6</p></body></html>" % name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
