#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: 4.0.2; patched: 4.0.3; asset: 4.0.2 without readme; libs: only a bundled library version; other: no plugin.
MODE = os.environ.get("SMSALERT_MODE", "patched")
VERSION = "4.0.3" if MODE == "patched" else "4.0.2"
README = "=== SMS Alert Order Notifications ===\nContributors: cozyvision1\nStable tag: %s\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE in ("vuln", "patched") and path == "/wp-content/plugins/sms-alert/readme.txt":
            return self._send(200, README % VERSION)
        if path == "/" and MODE != "other":
            asset = "js/intlTelInput-jquery.min.js" if MODE == "libs" else "js/otp-sms.min.js"
            return self._send(200, '<script src="/wp-content/plugins/sms-alert/%s?ver=%s"></script>' % (asset, VERSION), "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
