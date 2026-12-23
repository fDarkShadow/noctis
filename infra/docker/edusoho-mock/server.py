#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("EDUSOHO_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")

    def do_GET(self):
        url = urlsplit(self.path)
        name = parse_qs(url.query).get("fileNames[]", [""])[0]
        if MODE == "everywhere":
            self._send(200, PASSWD, "text/csv")
        elif url.path != "/export/classroom-course-statistics":
            self._send(404, "Not found")
        elif MODE == "patched":
            self._send(403, '{"message":"permission denied"}', "application/json")
        elif name.startswith("../") and name.endswith("etc/passwd"):
            self._send(200, PASSWD, "text/csv")
        else:
            self._send(200, '{"success":0,"message":"empty file"}', "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
