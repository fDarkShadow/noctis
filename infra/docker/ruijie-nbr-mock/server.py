#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RUIJIE_MODE", "patched")
LIST = "webmaster level 0 username admin password s3cret\nwebmaster level 2 username guest password guest\n"
GUEST = "Basic Z3Vlc3Q6Z3Vlc3Q="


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
        self._send(404, "Not found")

    def do_POST(self):
        cmd = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        if MODE == "other" or self.path != "/WEB_VMS/LEVEL15/":
            self._send(404, "Not found")
        elif MODE == "catchall":
            self._send(200, LIST)
        elif self.headers.get("Authorization") != GUEST:
            self._send(401, "Unauthorized")
        elif MODE == "vuln" and cmd.startswith("command=show webmaster user&"):
            self._send(200, LIST)
        else:
            self._send(200, "% Invalid input detected at '^' marker.\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
