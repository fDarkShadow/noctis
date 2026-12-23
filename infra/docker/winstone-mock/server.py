#!/usr/bin/env python3
"""Winstone Servlet Engine static file mock (CVE-2026-56122).

WINSTONE_MODE: vuln (../ escapes the webroot) | patched (../ is refused).
WINSTONE_OS: linux (default) | windows.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("WINSTONE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Winstone Servlet Engine v0.9.10"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct, extra=()):
        body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        windows = os.environ.get("WINSTONE_OS") == "windows"
        target = "windows/win.ini" if windows else "etc/passwd"
        content = "; for 16-bit app support\n[fonts]\n" if windows else "root:x:0:0:root:/root:/bin/bash\n"
        if self.path == "/":
            return self._send(200, "<html>app</html>", "text/html")
        if MODE == "vuln" and self.path.startswith("/" + "../" * 8) and self.path.lstrip("./") == target:
            return self._send(200, content, "text/html;charset=ISO-8859-1")
        return self._send(404, "<html>Status Code: 404</html>", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
