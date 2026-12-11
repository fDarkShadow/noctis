#!/usr/bin/env python3
# Mock for CVE-2021-3019 — LanProxy 0.1 web admin: GET /../conf/config.properties
# (the static-file handler joins the request path to its web root without
# normalising "..", so the raw "/../conf/config.properties" reads the config).
#
# LANPROXY_MODE
#   vuln     : /../conf/config.properties returns the properties file; any other
#              traversal target → 404.
#   patched  : the traversal is rejected (404).
#   blanket  : returns the properties file for every request — the control must keep it clean.
#   honeypot : returns it for any path ending in config.properties — the control
#              (absent name) must keep it clean.
# Needs the request line verbatim, so it is parsed from the raw line, not a URL parser.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LANPROXY_MODE", "patched")

CONFIG = (
    "server.bind=0.0.0.0\n"
    "server.port=4900\n"
    "server.ssl.enable=true\n"
    "server.ssl.bindIp=0.0.0.0\n"
    "server.ssl.port=4993\n"
    "server.ssl.jksPath=test.jks\n"
    "server.ssl.keyStorePassword=NOCTIS_MOCK_SECRET\n"
    "server.ssl.keyManagerPassword=NOCTIS_MOCK_SECRET\n"
    "config.server.bind=0.0.0.0\n"
    "config.server.port=8090\n"
    "config.admin.username=admin\n"
    "config.admin.password=NOCTIS_MOCK_SECRET\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1] if " " in self.requestline else self.path
        if MODE == "blanket":
            self._send(200, CONFIG)
        elif MODE == "honeypot" and raw.endswith("config.properties"):
            self._send(200, CONFIG)
        elif MODE == "vuln" and raw == "/../conf/config.properties":
            self._send(200, CONFIG)
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
