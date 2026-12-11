#!/usr/bin/env python3
"""SafeNet Sentinel Protection Server / Keys Server HTTP mock (CVE-2007-6483).

vuln: "../" in the path is resolved against a fake Windows drive, so
      windows/win.ini or winnt/win.ini is served; patched: the traversal is refused.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SENTINEL_MODE", "patched") == "vuln"

FILES = {
    "windows/win.ini": b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Sentinel Keys Server"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            return self._send(200, "<html><title>Sentinel Keys Server</title></html>")
        if VULN_MODE and ".." in self.path:
            # resolve the traversal against the drive root, like the real service
            rel = posixpath.normpath("/" + self.path.lstrip("/")).lstrip("/")
            if rel in FILES:
                return self._send(200, FILES[rel], "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
