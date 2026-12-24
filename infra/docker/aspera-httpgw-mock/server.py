#!/usr/bin/env python3
"""IBM Aspera HTTP Gateway information endpoint."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ASPERA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/aspera/http-gwy/v1/info":
            self._send(404, "Not found", "text/plain")
            return
        name = "IBM Aspera HTTP Gateway"
        version = {"vuln": "2.3.1.251", "patched": "2.3.2.298"}.get(MODE, "2.0.0")
        if MODE == "other":
            # another gateway that only mentions the product
            name = "Proxy for IBM Aspera HTTP Gateway"
        self._send(200, json.dumps({
            "name": name,
            "version": version,
            "endpoints": ["/aspera/http-gwy/v1/info", "/aspera/http-gwy/v1/upload",
                          "/aspera/http-gwy/v2/upload", "/aspera/http-gwy/v1/download"],
        }))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
