#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MLDONKEY_MODE", "patched")
VULN_MODE = MODE == "vuln"
BLANKET = MODE == "blanket"  # answers every path with a passwd file (control must reject it)

PASSWD = "root:x:0:0:root:/root:/bin/bash\nmldonkey:x:1000:1000::/home/mldonkey:/bin/sh\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "MLDonkey"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # http.server collapses a leading "//" in self.path: route on the raw request line.
        parts = self.requestline.split(" ")
        raw = parts[1] if len(parts) > 1 else self.path
        if BLANKET:
            self._send(200, PASSWD)
        elif VULN_MODE and raw == "//etc/passwd":
            self._send(200, PASSWD)
        elif raw == "/":
            self._send(200, "<html><title>MLDonkey</title></html>", "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
