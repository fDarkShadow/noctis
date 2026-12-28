#!/usr/bin/env python3
"""Visionatrix /docs/flows page (CVE-2025-49126). Modes: vuln (2.5.0 page), patched (2.5.1: 400), echo."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("VIX_MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            # not the product: reflects the decoded request on every path
            return self._send(200, "<html><body>%s</body></html>" % unquote(self.path))
        if parts.path != "/docs/flows":
            return self._send(404, "Not found")
        flows = parse_qs(parts.query).get("flows", ["*"])[0]
        if MODE != "vuln" and not all(c.isalnum() or c in "_*," for c in flows):
            return self._send(400, "{\"detail\":\"Invalid characters in 'flows' query parameter.\"}")
        self._send(200, "<html><head><title>Flows Documentation</title></head><body><script>\n"
                        "const ui = SwaggerUIBundle({\n        url: '/openapi/flows.json?flows=%s',\n"
                        "})\n</script></body></html>" % flows)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
