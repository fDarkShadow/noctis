#!/usr/bin/env python3
"""InfiniteWP Client readme and add_site endpoint (CVE-2026-15038). MOCK_VARIANT: other = another plugin."""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("IWP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/iwp-client/readme.txt":
            version = "1.13.5" if VULN else "1.13.6"
            title = "Another Plugin" if VARIANT == "other" else "InfiniteWP Client"
            self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (title, version, version), "text/plain")
        elif self.path == "/?rest_route=/wp/v2/users":
            self._send(200, '[{"id":1,"name":"Admin","slug":"netadmin"}]', "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if "_IWP_JSON_PREFIX_" not in body:
            self._send(200, "home")
            return
        req = json.loads(base64.b64decode(body.split("_IWP_JSON_PREFIX_")[1]))
        params = req.get("params", {})
        if params.get("username") != "netadmin":
            code = "username_does_not_have_administrative_access"
        elif VULN and params.get("activation_key") == "" and "signature" not in params and VARIANT != "connected":
            code = "iwp_mmb_add_site_invalid_message_signature"
        else:
            code = "iwp_mmb_add_site_invalid_activation_key"
        payload = base64.b64encode(json.dumps({"error": "no", "error_code": code}).encode()).decode()
        self._send(200, "<IWPHEADER>_IWP_JSON_PREFIX_%s<ENDIWPHEADER>" % payload, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
