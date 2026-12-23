#!/usr/bin/env python3
import json, os, re, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GEN3C_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def do_GET(self):
        self._send(404, '{"detail":"Not Found"}', "application/json")

    def do_POST(self):
        body = self._body()
        if MODE == "other" or not self.path.startswith("/request-inference"):
            return self.do_GET()
        # The pickle is never loaded: only the two integers it multiplies are read back.
        m = re.search(rb"S'NOCTIS%d'\n.*?\(I(\d+)\nI(\d+)\n", body, re.S)
        if MODE == "vuln" and m:
            name = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
            return self._send(400, "'%s' object has no attribute 'request_id'" % name, "text/plain")
        self._send(400, "Unsupported Content-Type: " + self.headers.get("Content-Type", "<missing>"), "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
