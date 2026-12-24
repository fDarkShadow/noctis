#!/usr/bin/env python3
import os, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSA_MODE = os.environ.get("VERSA_MODE", "patched")
VULN_MODE = VERSA_MODE == "vuln"

ACTUATOR_BODY = b'{"_links":{"self":{"href":"/portalapi/actuator","templated":false},"heapdump":{"href":"/portalapi/actuator/heapdump","templated":false},"env":{"href":"/portalapi/actuator/env","templated":false},"health":{"href":"/portalapi/actuator/health","templated":false}}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json", extra_headers=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        # Role list (CVE-2025-34027): the authentication filter of an affected build treats a path ending in
        # ";%2fv1%2fping" as the public ping endpoint while the application serves the protected one.
        if path.split(";")[0] == "/portalapi/v1/roles/option":
            suffixed = path.lower().endswith(";%2fv1%2fping")
            if VERSA_MODE == "open_error" and not suffixed:
                self._send(500, b'{"error": "Internal Server Error"}')
            elif (VULN_MODE or VERSA_MODE == "open_error") and suffixed:
                self._send(200, b'[{"key":"ENTERPRISE_ADMINISTRATOR","value":"Enterprise Administrator"}]',
                           extra_headers={"EECP-CSRF-TOKEN": "noctis-csrf-token"})
            else:
                self._send(401, b'{"error": "Unauthorized"}', extra_headers={"EECP-CSRF-TOKEN": "noctis-csrf-token"})
            return
        if path != "/portalapi/actuator":
            self._send(404, b"Not found")
            return

        connection_hdr = self.headers.get("Connection", "")
        bypass_active = "X-Real-Ip" in connection_hdr or "x-real-ip" in connection_hdr.lower()

        if VULN_MODE and bypass_active:
            self._send(200, ACTUATOR_BODY, extra_headers={"EECP-CSRF-TOKEN": "noctis-csrf-token"})
        else:
            self._send(401, b'{"error": "Unauthorized"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
