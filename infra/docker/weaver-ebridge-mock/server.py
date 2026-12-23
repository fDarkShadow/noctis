#!/usr/bin/env python3
"""Weaver e-Bridge mock (CVE-2020-37278). EBRIDGE_MODE: vuln (Linux), windows, patched (saveYZJFile refused),
catchall (every path returns passwd: must stay clean), other (no e-Bridge cookie)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EBRIDGE_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        if MODE != "other":
            self.send_header("Set-Cookie", "eBridge_JSessionid=0123; Path=/")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path
        if MODE == "catchall":
            self._send(200, PASSWD + '{"id":"x"}', [("Content-Disposition", "attachment; filename=noctis.txt")])
        elif path.startswith("/wxjsapi/saveYZJFile?") and MODE in ("vuln", "other", "windows"):
            if "etc/passwd" in path and MODE != "windows":
                self._send(200, '{"id":"abc123","filepath":"x"}')
            elif "file:///C:/" in path and MODE == "windows":
                self._send(200, '{"id":"win123","filepath":"x"}')
            else:
                self._send(200, '{"status":"error"}')
        elif path == "/file/fileNoLogin/abc123" and MODE in ("vuln", "other"):
            self._send(200, PASSWD, [("Content-Disposition", "attachment; filename=noctis.txt")])
        elif path == "/file/fileNoLogin/win123" and MODE == "windows":
            self._send(200, "Program Files\nWindows\n", [("Content-Disposition", "attachment; filename=noctis.txt")])
        elif path == "/":
            self._send(200, "<html></html>")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
