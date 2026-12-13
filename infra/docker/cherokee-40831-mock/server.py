#!/usr/bin/env python3
"""Cherokee backslash-encoded traversal mock. CHEROKEE_MODE: vuln (/%5C../ prefix reads files),
patched (404), echo (every traversal path returns a passwd line -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CHEROKEE_MODE", "patched")
FILES = {
    "etc/passwd": b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "windows/win.ini": b"[fonts]\n[extensions]\n",
}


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
        p = self.path
        if p == "/":
            return self._send(200, b"<html>Cherokee 0.5.4</html>", "text/html")
        if MODE in ("vuln", "echo") and p.startswith("/%5C../"):
            name = p.replace("/%5C../", "").lstrip("/")
            if MODE == "echo":
                return self._send(200, FILES["etc/passwd"])
            if name in FILES:
                return self._send(200, FILES[name])
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
