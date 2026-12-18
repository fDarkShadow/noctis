#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("AIRPLAY_MODE", "patched") == "vuln"
PLIST = b"bplist00\xd2\x01\x02\x03\x04SnameUmodelXAirPlay\x08\x0b\x10\x15\x00\x00\x00\x00"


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
        if self.path == "/info" and VULN_MODE:
            self._send(200, PLIST, "application/x-apple-binary-plist")
        elif self.path == "/info":
            # a plain web app answering 200 on /info, without a property list
            self._send(200, "<html>info</html>", "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
