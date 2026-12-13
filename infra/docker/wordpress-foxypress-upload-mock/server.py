#!/usr/bin/env python3
"""WordPress FoxyPress plugin uploadify script mock (no CVE).

FOXYPRESS_MODE
  vuln      plugin readme.txt and /uploadify/uploadify.php answer 200
  patched   plugin present, upload.php removed (404)
  catchall  every path answers 200 (the nonexistent-path control must keep it clean)
FOXYPRESS_BASE  WordPress folder, default "" (web root)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FOXYPRESS_MODE", "patched")
BASE = os.environ.get("FOXYPRESS_BASE", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/foxypress"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall":
            if path == PLUGIN + "/readme.txt":
                self._send(200, "=== FoxyPress ===", "text/plain")
            else:
                self._send(200, "<html>ok</html>")
            return
        if path == PLUGIN + "/readme.txt":
            self._send(200, "=== FoxyPress ===\nStable tag: 0.4.2.5", "text/plain")
        elif path == PLUGIN + "/uploadify/uploadify.php" and MODE == "vuln":
            self._send(200, "")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(405, "no")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
