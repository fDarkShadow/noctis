#!/usr/bin/env python3
"""D-Link DCS /frame/GetConfig configuration download mock.

DCS_MODE: vuln (GetConfig serves Config.CFG without login) | patched (401 Basic realm) |
blanket (honeypot: every path answers with a Config.CFG download)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DCS_MODE", "patched")
CONFIG = b"\x00NOCTISCFG\x01\x02admin=secret\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "dcs-lig-httpd"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _config(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Transfer-Encoding", "binary")
        self.send_header("Content-Disposition", 'attachment; filename="Config.CFG"')
        self.send_header("Content-Length", str(len(CONFIG)))
        self.end_headers()
        self.wfile.write(CONFIG)

    def _plain(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "blanket":
            self._config()
        elif path == "/frame/GetConfig" and MODE == "vuln":
            self._config()
        elif path == "/frame/GetConfig":
            self._plain(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="DCS"')])
        else:
            self._plain(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
