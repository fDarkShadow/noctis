#!/usr/bin/env python3
"""RAGFlow (CVE-2025-69286): home page, public configuration and Google Drive OAuth callback.

MODE: vuln (0.21.1) | patched (0.22.0). LAYOUT=restful serves the 0.25 callback path. PRODUCT=other is unrelated.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("MODE", "patched") == "vuln"
OTHER = os.environ.get("PRODUCT") == "other"
CALLBACK = ("/api/v1/connectors" if os.environ.get("LAYOUT") == "restful" else "/v1/connector") + \
    "/google-drive/oauth/web/callback"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, ct="application/json", code=200):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if OTHER:
            if self.path == "/":
                return self._send("<html><head><title>Another product</title></head></html>", "text/html")
            return self._send("Not found", "text/plain", 404)
        if self.path == "/":
            return self._send("<html><head><title>RAGFlow</title></head><body></body></html>", "text/html")
        if self.path == "/v1/system/config":
            return self._send('{"code":0,"data":{"registerEnabled":1},"message":"success"}\n')
        if not VULN and self.path == CALLBACK:
            return self._send("<title>Google Drive Authorization</title><p>Missing OAuth state parameter.</p>",
                              "text/html")
        return self._send('{"code":100,"data":null,"message":"<NotFound \'404: Not Found\'>"}\n')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
