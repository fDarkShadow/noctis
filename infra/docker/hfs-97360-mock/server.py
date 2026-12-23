#!/usr/bin/env python3
"""Rejetto HFS mock (CVE-2026-97360). HFS_MODE: vuln (2.3m), patched (refusal echoes the raw name, as HFS 3 would
not run macros), other (a different server that echoes the request body).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HFS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "HFS 2.3m" if MODE != "other" else "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, body):
        body = body.encode("utf-8", "replace")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send("<html><body>HttpFileServer</body></html>")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other":
            return self._send(body)
        name = re.search(r'filename="([^"]*)"', body).group(1)
        if MODE == "vuln":
            name = name.replace("{.chr|92.}", "\\")
            name = name.replace("{.filesize|C:\\windows\\win.ini.}", "92")
            name = re.sub(r"\{\.filesize\|C:\\[^.]*\.\}", "0", name)
        name = re.split(r"[\\/]", name)[-1]
        self._send(f"<h1>Upload results</h1><ul><li class='bad'>{name}<br />Not allowed.</ul>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
