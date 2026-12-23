#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("WGD_MODE", "patched") == "vuln"
# "everywhere": answers the passwd file to every download request. "other": another application.
VARIANT = os.environ.get("MOCK_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        name = parse_qs(url.query).get("file", [""])[0]
        if VARIANT == "other":
            self._send(404, "Not found", "text/plain")
        elif url.path == "/api/getDashboardVersion":
            self._send(200, '{"data":"%s","message":null,"status":true}\n' % ("v4.3.1" if VULN else "v4.3.2"))
        elif url.path != "/fileDownload":
            self._send(404, "Not found", "text/plain")
        elif VARIANT == "everywhere":
            self._send(200, PASSWD, "application/octet-stream")
        elif not VULN:
            self._send(401, '{"data":null,"message":"Unauthorized access.","status":false}\n')
        elif name.endswith("/etc/passwd"):
            self._send(200, PASSWD, "application/octet-stream")
        else:
            self._send(200, '{"data":null,"message":"File does not exist","status":false}\n')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
