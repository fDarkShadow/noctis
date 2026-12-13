#!/usr/bin/env python3
# Mock for OSClass <= 2.3.5 combine.php traversal (config.php disclosure).
#   vuln    : /oc-content/themes/modern/combine.php with type=./../../../combine.php returns PHP source;
#             /combine.php?files=config.php returns the configuration (placeholder values) for config.php only.
#   patched : same site, combine.php answers 404.
#   echo    : /combine.php?files=<anything> returns the configuration constants (the control must discard it).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

MODE = os.environ.get("OSCLASS_MODE", "patched")

INDEX = b'<html><head><meta name="generator" content="OSClass 2.3.5" /></head><body>This website is proudly using the <a href="http://osclass.org">free classifieds scripts</a> software <strong>OSClass</strong></body></html>'
SRC = b"<?php\n// combine.php\n$files = $_GET['files'];\n"
CFG = b"define('DB_USER', 'placeholder');\ndefine('DB_PASSWORD', 'placeholder');\n"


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
        u = urlparse(self.path)
        q = parse_qs(u.query)
        files = q.get("files", [""])[0]
        if u.path == "/index.php":
            self._send(200, INDEX)
        elif MODE in ("vuln", "echo") and u.path == "/oc-content/themes/modern/combine.php" and q.get("type", [""])[0] == "./../../../combine.php":
            self._send(200, SRC, "text/plain")
        elif MODE == "vuln" and u.path == "/combine.php" and files == "config.php":
            self._send(200, CFG, "text/plain")
        elif MODE == "echo" and u.path == "/combine.php":
            self._send(200, CFG, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
