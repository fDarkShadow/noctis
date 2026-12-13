#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# RUUBIK_MODE: vuln (traversal in f reads files), patched (parameter ignored), echo (every request returns passwd)
MODE = os.environ.get("RUUBIK_MODE", "patched")
DIR = os.environ.get("RUUBIK_DIR", "/ruubikcms").rstrip("/")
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
        if u.path == DIR + "/extra/image.php":
            if MODE == "echo":
                return self._send(200, PASSWD)
            if MODE == "vuln" and u.query.startswith("f="):
                f = u.query[2:]
                if f.endswith("etc/passwd"):
                    return self._send(200, PASSWD)
                if f.endswith("windows/win.ini"):
                    return self._send(200, WININI)
                return self._send(404, "No such file")
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
