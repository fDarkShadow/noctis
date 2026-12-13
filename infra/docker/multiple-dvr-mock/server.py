#!/usr/bin/env python3
# Mock for CVE-2013-1391 — multiple DVR /DVR.cfg configuration disclosure.
#
# DVR_MODE
#   vuln    : /DVR.cfg returns the configuration with the web admin settings.
#   patched : /DVR.cfg is 404.
#   blanket : every path returns the configuration (tarpit; must not be reported).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DVR_MODE", "patched")

CFG = "[SYSTEM]\nDEVICE_NAME=DVR\nWEB_ADMIN_ID=admin\nWEB_ADMIN_PWD=hunter2hunter2\nWEB_PORT=80\n"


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
        path = self.path.split("?")[0]
        if MODE == "blanket" or (MODE == "vuln" and path == "/DVR.cfg"):
            self._send(200, CFG)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
