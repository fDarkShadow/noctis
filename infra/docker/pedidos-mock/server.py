#!/usr/bin/env python3
"""Sistema Web de Pedidos supplier search.

PEDIDOS_MODE is vuln / patched / other (a site printing back whatever it is asked).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PEDIDOS_MODE", "patched")
PREFIX = os.environ.get("PEDIDOS_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if PREFIX:
            if not self.path.startswith(PREFIX + "/"):
                return self._send(404, "Not Found")
            self.path = self.path[len(PREFIX):]
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, unquote(self.path))
        if url.path != "/ajax/load_proveedores.php":
            return self._send(404, "Not Found")
        term = parse_qs(url.query).get("q", [""])[0]
        hit = re.search(r"' UNION SELECT 1,CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\),3,4,5-- ", term)
        if MODE == "vuln" and hit:
            product = int(hit.group(1)) * int(hit.group(2))
            return self._send(200, f'[{{"id":"1","text":"NOCTIS{product}"}}]')
        return self._send(200, "null")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
