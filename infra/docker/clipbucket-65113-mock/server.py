#!/usr/bin/env python3
# ClipBucket v5 flag_object mock (CVE-2025-65113): replies copied from real 5.5.1 and 5.5.2 instances.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("CLIPBUCKET65113_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
HOME = '<html><head><meta name="copyright" content="ClipBucketV5, maintained by Oxygenz"></head></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            return self._send(200, "<html>Welcome</html>" if MODE == "other" else HOME)
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        # 5.5.1 serves /ajax.php, 5.5.2 moved it to /actions/ajax.php
        route = "/ajax.php" if VULN else "/actions/ajax.php"
        if self.path != route or form.get("mode") != ["flag_object"]:
            return self._send(404, "File not found.\n")
        msg = "Please select a report category" if VULN else "Please login to flag"
        self._send(200, '<div class="error">%s</div>' % msg)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
