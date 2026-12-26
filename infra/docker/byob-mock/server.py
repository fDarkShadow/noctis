#!/usr/bin/env python3
"""BYOB web interface mock (CVE-2024-45256). BYOB_MODE: vuln, patched (/api/ requires a login), other (another
application that answers 500), catchall (every POST answers the BYOB error page)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("BYOB_MODE", "patched")
META = '<meta name="description" content="Build Your Own Botnet"/>'
PAGE = "<html><head>%s<title>Build Your Own Botnet</title></head><body>%s</body></html>"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def do_GET(self):
        if self.path == "/":
            return self._send(200, "<html><head><title>Portal</title></head></html>" if MODE == "other" else PAGE % (META, "home"))
        self._send(404, PAGE % (META, "404"))

    def do_POST(self):
        data = parse_qs(self._form()).get("data", [""])[0]
        if MODE == "other":
            return self._send(500, "Internal error")
        if MODE == "catchall":
            return self._send(500, PAGE % (META, "500"))
        if self.path != "/api/file/add":
            return self._send(404, PAGE % (META, "404"))
        if MODE == "patched":
            return self._send(401, "Unauthorized")
        if data == "a":
            return self._send(500, PAGE % (META, "500"))
        self._send(400, "unexpected")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
