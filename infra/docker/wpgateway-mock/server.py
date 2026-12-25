#!/usr/bin/env python3
"""WPGateway CVE-2022-3180: vuln (readme), vuln_noreadme, patched (no plugin), catchall, other (newer readme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPGATEWAY_MODE", "patched")
D = "/wp-content/plugins/wpgateway/"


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
        if MODE == "catchall":
            return self._send(200, "<html>home</html>")
        if self.path == D + "readme.txt" and MODE in ("vuln", "other"):
            return self._send(200, "=== WPGateway ===\nStable tag: %s\n" % ("3.5" if MODE == "vuln" else "3.6"), "text/plain")
        if self.path == D + "wpgateway-webservice-new.php" and MODE.startswith("vuln"):
            return self._send(200, "")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
