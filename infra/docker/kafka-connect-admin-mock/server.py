#!/usr/bin/env python3
"""Mock of a Kafka Connect admin listener (CVE-2026-115644).

KC_MODE=vuln answers /admin/loggers without credentials while the basic auth extension is loaded,
KC_MODE=patched refuses with 401, KC_MODE=noauth is a worker with no authentication extension.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("KC_MODE", "patched")
NAMES = ["org.apache.kafka.clients.ClientUtils",
         "org.apache.kafka.connect.runtime.rest.RestServer",
         "org.apache.kafka.connect.runtime.rest.resources.LoggingResource"]
# The extension class is listed on every worker; the filter only once the extension is registered.
NAMES.append("org.apache.kafka.connect.rest.basic.auth.extension.BasicAuthSecurityRestExtension")
if MODE != "noauth":
    NAMES.append("org.apache.kafka.connect.rest.basic.auth.extension.JaasBasicAuthFilter")
LOGGERS = json.dumps({n: {"level": "INFO", "last_modified": None} for n in NAMES}, separators=(",", ":"))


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
        if self.path != "/admin/loggers":
            return self._send(404, '{"error_code":404,"message":"HTTP 404 Not Found"}')
        if MODE == "patched":
            return self._send(401, "User cannot access the resource.", "text/plain")
        return self._send(200, LOGGERS)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
