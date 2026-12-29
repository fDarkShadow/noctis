#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve   # provided by noctis/py-mock-base

# vuln | patched | rebuilt | other | catchall | subdir
MODE = os.environ.get("M11994_MODE", "patched")
BASE = "/blog" if MODE == "subdir" else ""
README = BASE + "/wp-content/plugins/email-subscription-with-secure-captcha/readme.txt"
# "rebuilt" is the fixed 1.3 package: same number, readme with "Requires PHP".
VERSION = "1.3.1" if MODE == "patched" else "1.3"
EXTRA = "Requires PHP: 5.6\n" if MODE in ("patched", "rebuilt") else ""
TITLE = "=== Another Plugin ===" if MODE == "other" else "===== Easy Email Subscription =========="


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        if self.path.split("?")[0] == README:
            return self._send(200, TITLE + "\nContributors: x\nStable Tag: " + VERSION + "\n" + EXTRA + "\nText.\n")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
