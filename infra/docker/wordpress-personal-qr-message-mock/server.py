#!/usr/bin/env python3
"""WordPress + Personal QR message mock (CVE-2026-16250): readme, ?wc-ajax=upload_media and media/. No PHP runs."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("PQRM_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
FILES = {}
PLUGIN = "/wp-content/plugins/personal-qr-message/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "other":
            return self._send(200, "<html>Welcome</html>")
        if self.path == PLUGIN + "readme.txt":
            # The vendor shipped no fix: the "patched" mock models a later release
            version = "1.0" if VULN else "1.1"
            return self._send(200, f"=== Personal QR Message ===\n\nStable tag: {version}\n", "text/plain")
        name = self.path[len(PLUGIN + "media/"):] if self.path.startswith(PLUGIN + "media/") else ""
        if name in FILES:
            a, b = FILES.pop(name)  # the probe deletes itself
            return self._send(200, f"NOCTIS{a * b}")
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        # WooCommerce off (no_handler): the AJAX action does not exist and WordPress serves the home page
        if VARIANT in ("other", "no_handler") or not VULN or self.path != "/?wc-ajax=upload_media":
            return self._send(200, "<html>Welcome</html>")
        up = re.search(r'filename="(noctis[0-9a-f]+\.php)".*?\((\d+)\*(\d+)\)', data, re.S)
        if up and 'name="action"\r\n\r\nadd\r\n' in data:
            FILES[up.group(1)] = (int(up.group(2)), int(up.group(3)))
            return self._send(200, '{"status":"success"}', "application/json; charset=UTF-8")
        if data.startswith("action=delete"):
            name = data.partition("&fileName=")[2]
            FILES.pop(name, None)
            status = "success" if name else "File not found"
            return self._send(200, '{"status":"%s"}' % status, "application/json; charset=UTF-8")
        self._send(500, "critical error")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
