#!/usr/bin/env python3
"""iWeb Server backslash traversal mock (CVE-2009-4053).

IWEB_MODE: vuln (Server: iWeb, ..%5C resolved against the host file system) | patched (traversal 404) |
blanket (honeypot: Server: iWeb and every path answers with win.ini content)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("IWEB_MODE", "patched")
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
FILES = {"windows/win.ini": WININI}


class Handler(BaseHTTPRequestHandler):
    server_version = "iWeb"
    sys_version = ""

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
        path = unquote(self.path.split("?")[0])
        if MODE == "blanket":
            self._send(200, WININI)
        elif path == "/":
            self._send(200, "<html><body>iWeb</body></html>")
        elif MODE == "vuln" and path.startswith("/..\\"):
            name = path.replace("..\\", "").lstrip("/")
            body = FILES.get(name)
            if body is None:
                self._send(404, "not found")
            else:
                self._send(200, body)
        else:
            self._send(404, "not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
