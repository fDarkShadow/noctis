#!/usr/bin/env python3
"""@vitejs/plugin-rsc dev server mock. RSC_MODE: vuln | vuln_win | vuln_hosts (Host: localhost only) | patched |
catchall (every filename returns a passwd file) | other (another web server)."""
import os
import json
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RSC_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _file(self, name, content):
        self._send(200, json.dumps({"version": 3, "sources": [name], "sourcesContent": [content],
                                    "mappings": "AAAA"}, separators=(",", ":")))

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other" or url.path != "/__vite_rsc_findSourceMapURL":
            return self._send(404, "Not found", "text/plain")
        if MODE == "vuln_hosts" and self.headers.get("Host") != "localhost":
            return self._send(403, "Blocked request. This host is not allowed.", "text/plain")
        name = parse_qs(url.query).get("filename", [""])[0]
        if MODE == "catchall":
            return self._file("/etc/passwd", PASSWD)
        if MODE in ("vuln", "vuln_hosts") and name == "file:///etc/passwd":
            return self._file("/etc/passwd", PASSWD)
        if MODE == "vuln_win" and name == "file:///C:/Windows/win.ini":
            return self._file("C:\\Windows\\win.ini", WININI)
        self._send(404, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443
