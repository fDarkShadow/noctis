#!/usr/bin/env python3
"""QuantaStor login stand-in: the user name of the Basic header is what the SQL query sees."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("QS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if not self.path.startswith("/qstorapi/login") or not auth.startswith("Basic "):
            self._send(404, "Not found")
            return
        user = base64.b64decode(auth[6:]).decode("utf-8", "replace").rsplit(":", 1)[0]
        head = "Authentication request from IP 10.0.0.1 failed: "
        if MODE == "vuln" and "load_extension(1)" in user:
            if "1=1 " in user:
                self._send(401, head + "[Specified name '%s' contains one or more invalid characters.] (err=21)" % user)
            else:
                self._send(401, "Read from table User with query\nSELECT * FROM User WHERE name = '%s'\nfailed [not authorized] [err=5]" % user)
        elif MODE == "other":
            self._send(401, head + "[Specified name contains one or more invalid characters.]")
        else:
            self._send(401, head + "[Specified name '%s' contains one or more invalid characters.] (err=21)" % user.replace("'", "''"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
