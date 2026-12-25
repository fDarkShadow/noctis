#!/usr/bin/env python3
"""DC/OS Admin Router mock in front of Marathon.

DCOS_MODE  vuln     DC/OS 1.8.8, Marathon answers without credentials
           patched  DC/OS 1.9.0, Marathon asks for a token
DCOS_VARIANT "" | service (only /service/marathon/ is routed) | auth (1.8.8 with authentication on) |
             open (1.9.0 with authentication switched off) | other (200 page on every path)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("DCOS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("DCOS_VARIANT", "")
VERSION = "1.8.8" if VULN else "1.9.0"
OPEN = (VULN and VARIANT != "auth") or VARIANT == "open"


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

    def do_GET(self):
        if VARIANT == "other":
            return self._send(200, "<html>Welcome</html>", "text/html")
        if self.path == "/dcos-metadata/dcos-version.json":
            return self._send(200, json.dumps({
                "version": VERSION,
                "dcos-image-commit": "602edc1b4da9364297d166d4857fc8ed7b0b65ca",
                "bootstrap-id": "5df43052907c021eeb5de145419a3da1898c58a5",
            }, indent=2))
        prefix = "/service/marathon" if VARIANT == "service" else "/marathon"
        if self.path in (prefix + "/v2/info", prefix + "/v2/apps"):
            if not OPEN:
                return self._send(401, "<html>401 Authorization Required</html>", "text/html")
            if self.path.endswith("info"):
                return self._send(200, '{"name":"marathon","version":"1.3.6","frameworkId":"f-0001"}')
            return self._send(200, '{"apps":[]}')
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self._send(405, "Method Not Allowed", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
