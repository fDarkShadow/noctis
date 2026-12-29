#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: both forms answer without a session. patched: they redirect to the login page.
# catchall / catchall_mfg: every /goform/ path answers the telnet / ate message, whatever the form name.
MODE = os.environ.get("TENDA_MODE", "patched")
FORMS = {"/goform/telnet": "load telnetd success.", "/goform/ate": "load mfg success."}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE.startswith("catchall") and self.path.startswith("/goform/"):
            return self._send(200, FORMS["/goform/ate" if MODE == "catchall_mfg" else "/goform/telnet"])
        if MODE == "vuln" and self.path in FORMS:
            return self._send(200, FORMS[self.path])
        if self.path.startswith("/goform/"):
            self.send_response(302)
            self.send_header("Location", "/login.html")
            self.send_header("Content-Length", "0")
            return self.end_headers()
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
