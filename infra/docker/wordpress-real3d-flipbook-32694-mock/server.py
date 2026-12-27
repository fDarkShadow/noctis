#!/usr/bin/env python3
"""Mock of a WordPress site with Real 3D FlipBook. MOCK_MODE: vuln, patched (action removed), escaped (tags
escaped in the reply), echo (server that echoes the raw request body)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        fields = dict(parse_qsl(body))
        if MODE == "echo":
            self._send(200, body + ' "viewMode": "pdfUrl": ' + "".join(fields.values()))
        elif self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif fields.get("action") != "r3d_preview" or MODE == "patched":
            self._send(400, "0")
        else:
            out = json.dumps({"pdfUrl": "", "viewMode": "webgl", **fields}, separators=(",", ":"))
            if MODE == "escaped":
                out = out.replace("<", "\\u003C").replace(">", "\\u003E")
            self._send(200, out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
