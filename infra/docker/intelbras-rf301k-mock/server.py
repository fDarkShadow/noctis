#!/usr/bin/env python3
import os
import re
from hashlib import md5
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("RF301K_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    CONFIG = ("#The following line must not be removed.\n#Default\nvendor=Intelbras\n"
              "lan_gateway=192.0.2.1\nhttp_username=admin\nhttp_passwd=NOCTIS_MOCK_SECRET\n")

    def do_GET(self):
        if MODE == "everywhere":
            return self._send(200, self.CONFIG, "application/octet-stream")
        if self.path == "/":
            return self._send(200, "<title>Intelbras RF 301K</title>")
        if self.path == "/cgi-bin/DownloadCfg/RouterCfm.cfg" and MODE == "vuln":
            return self._send(200, self.CONFIG, "application/octet-stream")
        self._send(302, "", headers={"Location": "/login.asp"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
