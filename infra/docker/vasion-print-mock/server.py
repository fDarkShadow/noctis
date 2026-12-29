#!/usr/bin/env python3
"""Vasion Print (PrinterLogic) Virtual Appliance mock. VASION_MODE=vuln (20.0.2140), patched (20.0.2253),
vuln_badge (20.0.1976), badge_fixed (20.0.2014) or other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VASION_MODE", "patched")
APP, HOST = {
    "vuln": ("20.0.2140", "22.0.893"),
    "vuln_badge": ("20.0.1976", "22.0.843"),
    "badge_fixed": ("20.0.2014", "22.0.862"),
}.get(MODE, ("20.0.2253", "22.0.913"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other" or self.path != "/admin/design/management_accountts_pcabout.php":
            return self._send(404, "Not found")
        versions = ('{"appliance":{"previous":"unavailable","current":"%s","latest":"unavailable"},'
                    '"host":{"current":"%s","latest":"unavailable"}}' % (APP, HOST)).replace('"', "&quot;")
        self._send(500, "About PrinterLogic Virtual Appliance\n<div\n    id=\"va-react-content\"\n"
                        f"    versions='{versions}'\n    date='12/13/2023'\n></div>\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
