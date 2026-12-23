#!/usr/bin/env python3
"""SSL Wireless SMS Notification readme mock. SSLW_MODE: vuln | patched | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SSLW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/ssl-wireless-sms-notification/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 3.8.1\n")
            return self._send(200, "=== SSL Wireless SMS Notification ===\nStable tag: %s\n" % ("3.8.1" if MODE == "vuln" else "3.8.2"))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
