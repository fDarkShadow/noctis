#!/usr/bin/env python3
# Mock for CVE-2017-17974 — BA Systems BAS920 /isc/get_sid_js.aspx disclosure.
#
# BASYSTEMS_MODE
#   vuln    : /isc/get_sid_js.aspx returns user records without authentication.
#   patched : the script is refused (401).
#   blanket : every .aspx path returns the user records.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BASYSTEMS_MODE", "patched")
USERS = '[{"name":"admin","pass":"noctis-test","sid":"0123456789","email":"admin@example.test"}]'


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
        path = self.path.split("?", 1)[0]
        if MODE == "blanket" and path.endswith(".aspx"):
            self._send(200, USERS, "application/json")
        elif path == "/isc/get_sid_js.aspx":
            if MODE == "vuln":
                self._send(200, USERS, "application/json")
            else:
                self._send(401, "Unauthorized")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
