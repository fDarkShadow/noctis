#!/usr/bin/env python3
# Pods form handler. vuln: 3.3.9.2, pod "book" runs the query; nopod: 3.3.9.2, no usable content type; patched: 3.3.9.3; backport: 3.2.8.5.
import os
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("PODS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            self._send(404, "Not found")
        elif self.path == "/wp-content/plugins/pods/readme.txt":
            version = {"patched": "3.3.9.3", "backport": "3.2.8.5"}.get(MODE, "3.3.9.2")
            self._send(200, "=== Pods - Custom Content Types and Fields ===\nStable tag: %s\n" % version)
        elif self.path == "/?rest_route=/wp/v2/types":
            self._send(200, '{"post":{"slug":"post"},"page":{"slug":"page"},"wp_block":{"slug":"wp_block"},"book":{"slug":"book"}}', "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        if self.path != "/wp-admin/admin-ajax.php" or MODE == "other":
            self._send(404, "Not found")
            return
        match = re.fullmatch(r"SELECT SLEEP\((\d)\)", form.get("_pods_id[sql]", [""])[0])
        if MODE == "vuln" and form.get("_pods_pod") == ["book"] and match:
            time.sleep(int(match.group(1)))
        self._send(200, "<e>Invalid submission</e>", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
