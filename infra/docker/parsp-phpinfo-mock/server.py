#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# PARSP_MODE: vuln (phpinfo.php served), patched (phpinfo.php removed), nobanner (phpinfo served but not Parsp)
MODE = os.environ.get("PARSP_MODE", "patched")
DIR = os.environ.get("PARSP_DIR", "").rstrip("/")
HOME = '<html><body><p>powered by <a href="http://www.parsp.com">www.parsp.com</a></p></body></html>'
INFO = "<html><head><title>phpinfo()</title></head><body><h2>PHP Core</h2></body></html>"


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
        u = urlsplit(self.path)
        if u.path == DIR + "/index.php":
            return self._send(200, "<html><body>Shop</body></html>" if MODE == "nobanner" else HOME)
        if u.path == DIR + "/phpinfo.php" and MODE != "patched":
            return self._send(200, INFO)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
