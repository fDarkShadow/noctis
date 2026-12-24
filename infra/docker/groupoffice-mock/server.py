#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("GROUPOFFICE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("GROUPOFFICE_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    HEADER = "text/css; charset: UTF-8;charset=UTF-8"

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/compress.php":
            self._send(404, "Not found")
            return
        name = parse_qs(u.query).get("file", [""])[0]
        if VARIANT == "everywhere":
            self._send(200, self.PASSWD, self.HEADER)
        elif VARIANT == "other":
            self._send(200, self.PASSWD if name.endswith("etc/passwd") else "", "text/plain")
        elif VULN and name.startswith("../") and name.endswith("/etc/passwd"):
            self._send(200, self.PASSWD, self.HEADER)
        else:
            self._send(200, "<b>Warning</b>: readfile(): failed to open stream", self.HEADER)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
