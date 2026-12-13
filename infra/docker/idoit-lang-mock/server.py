#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# IDOIT_MODE: vuln (traversal in lang reads files), patched (parameter ignored), echo (every request returns passwd),
#             nobanner (vulnerable script but not recognisable as i-doit)
MODE = os.environ.get("IDOIT_MODE", "patched")
DIR = os.environ.get("IDOIT_DIR", "/idoit").rstrip("/")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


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
            if MODE == "nobanner":
                return self._send(200, "<html><head><title>Portal</title></head></html>")
            return self._send(200, '<html><head><title>i-doit - </title></head><body><a href="http://www.i-doit.org">i-doit.org</a></body></html>')
        if u.path == DIR + "/controller.php":
            if MODE == "echo":
                return self._send(200, PASSWD)
            if MODE in ("vuln", "nobanner") and "lang=" in u.query:
                tail = u.query.split("lang=", 1)[1].replace("%00.jpg", "")
                if tail.endswith("etc/passwd"):
                    return self._send(200, PASSWD)
                if tail.endswith("windows/win.ini"):
                    return self._send(200, WININI)
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
