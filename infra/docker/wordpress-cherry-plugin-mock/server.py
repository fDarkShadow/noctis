#!/usr/bin/env python3
"""wordpress-cherry-plugin mock. CHERRY_MODE: vuln (script downloads the file), patched (prints Error), echo (catch-all download)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("CHERRY_MODE", "patched")
PASSWD = b"root:x:0:0:root:/root:/bin/bash\n"
SCRIPT = "/wp-content/plugins/cherry-plugin/admin/import-export/download-content.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", headers=None):
        self.send_response(code)
        for k, v in (headers or {"Content-Type": "text/html"}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        name = (parse_qs(u.query).get("file") or [""])[0]
        download = {"Content-Type": "application/octet-stream",
                    "Content-Disposition": "attachment; filename=" + name.rsplit("/", 1)[-1]}
        if MODE == "echo":
            return self._send(200, PASSWD, download)
        if u.path != SCRIPT:
            return self._send(404, b"Not found")
        if MODE != "vuln":
            return self._send(200, b"Error")
        if name.endswith("/etc/passwd"):
            return self._send(200, PASSWD, download)
        self._send(200, b"error")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
