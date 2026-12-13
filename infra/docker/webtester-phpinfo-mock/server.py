#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# WEBTESTER_MODE: vuln (phpinfo.php served), patched (phpinfo.php removed),
# noprod (phpinfo page present but index.php is not WebTester)
MODE = os.environ.get("WEBTESTER_MODE", "patched")
DIR = os.environ.get("WEBTESTER_DIR", "").rstrip("/")
INDEX = "<html><head><title>x</title></head><body><h1 class=t>>WebTester 5.0</h1></body></html>"
INFO = "<html><body><h1 class=\"p\">>phpinfo()<</h1><table><tr><td>>Configuration File (php.ini) Path</td></tr></table></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == DIR + "/index.php":
            return self._send(200, INDEX if MODE != "noprod" else "<html>other app</html>")
        if p == DIR + "/phpinfo.php" and MODE in ("vuln", "noprod"):
            return self._send(200, INFO)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
