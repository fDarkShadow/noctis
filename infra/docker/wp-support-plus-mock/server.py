#!/usr/bin/env python3
"""WP Support Plus mock. Modes: vuln (9.1.2, injected SLEEP runs), vuln_nodelay (9.1.2, no delay observable),
patched (9.1.3, keys escaped), other (plugin absent)."""
import os
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("WPSP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/wp-support-plus-responsive-ticket-system/readme.txt" and MODE != "other":
            tag = "9.1.3" if MODE == "patched" else "9.1.2"
            self._send(200, f"=== WP Support Plus Responsive Ticket System ===\nStable tag: {tag}\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path != "/wp-admin/admin-ajax.php" or MODE == "other":
            self._send(404, "Not found")
            return
        form = urllib.parse.parse_qsl(data, keep_blank_values=True)
        found = re.search(r"filter\[elements\]\[x' OR \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\)-- -\]",
                          " ".join(key for key, _ in form))
        if MODE == "vuln" and found and ("action", "wpsp_get_tickets") in form:
            time.sleep(int(found[1]))
        self._send(200, '<div class="row">No tickets found</div>', "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
