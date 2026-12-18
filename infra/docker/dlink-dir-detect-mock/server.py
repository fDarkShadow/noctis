#!/usr/bin/env python3
"""D-Link DIR Devices Detection mock (no CVE).

DLINK_DIR_MODE
  vuln         Server header "Linux, HTTP/1.1, DIR-615 Ver 4.00" (header method)
  vuln_page    Server "Mathopd/1.5p6", / carries <title>D-LINK (page method)
  vuln_temp    Server "Mathopd/1.5p6", / has no marker but /index_temp.php does
  patched      generic server, nothing D-Link
  echo         Mathopd server answering every path with the D-LINK page (control must suppress)
  partial      Mathopd server, 200 pages without the markers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DLINK_DIR_MODE", "patched")
PAGE = "<html><head><title>D-LINK</title></head><body>LOGIN_USER</body></html>"
SERVERS = {
    "vuln": "Linux, HTTP/1.1, DIR-615 Ver 4.00",
    "vuln_page": "Mathopd/1.5p6",
    "vuln_temp": "Mathopd/1.5p6",
    "echo": "Mathopd/1.5p6",
    "partial": "Mathopd/1.5p6",
    "patched": "nginx",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVERS.get(MODE, "nginx")

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln_page" and path == "/":
            return self._send(200, PAGE)
        if MODE == "vuln_temp" and path == "/index_temp.php":
            return self._send(200, PAGE)
        if MODE in ("vuln", "partial") and path == "/":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
