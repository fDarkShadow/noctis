#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("SALON_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # vuln: 10.22 runs the handler; patched: 10.24 refuses; catchall: a server that answers success to anything
    def do_POST(self):
        data = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if MODE == "catchall":
            return self._send(200, '{"success":true}', "application/json")
        path = self.path
        if MODE == "vuln_subdir" and path.startswith("/blog"):
            path = path[5:]
        if path == "/wp-admin/admin-ajax.php" and data.get("action") == ["salon"] and data.get("method") == ["UploadFile"]:
            if MODE.startswith("vuln"):
                return self._send(200, '{"success":true,"errors":[],"file":""}', "application/json")
            if MODE == "patched":
                return self._send(403, '{"success":false,"data":"Not authorized"}', "application/json")
        self._send(400, "0")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
