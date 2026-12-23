#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KESTRA73246_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    pass
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        worker = '{"runningCount":1,"runnings":[{"type":"task","task":{"id":"s","env":"{\\"TOKEN\\":\\"mock\\"}"}}]}'
        if MODE == "catchall":
            self._send(200, worker)
        elif self.path == "/worker" and MODE == "vuln":
            self._send(200, worker)
        elif self.path == "/worker" and MODE == "patched":
            self._send(401, "")
        elif self.path == "/worker" and MODE == "other":
            self._send(200, '{"workers":[]}')
        else:
            self._send(404, '{"message":"Not Found"}')

if __name__ == "__main__":
    serve(Handler, HTTPServer)
