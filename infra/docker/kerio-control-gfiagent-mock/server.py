#!/usr/bin/env python3
# Mock for the Kerio Control HTTP proxy in front of the loopback GFIAgent service.
#   KERIO_MODE=vuln     : a proxy request for 127.0.0.1:7995/appliances returns the appliance list.
#   KERIO_MODE=patched  : the proxy refuses to reach loopback services (403).
#   KERIO_MODE=catchall : unrelated server answering every path with the same identifier list.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KERIO_MODE", "patched")
LIST = b'[{"id":"6f1c2a9e-4b7d-4e0a-9c3f-2d8b5a1e7c40","type":"Kerio-Control","status":"NOT REGISTERED","version":"1.2.113"}]'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, LIST)
        if MODE == "vuln" and self.path == "http://127.0.0.1:7995/appliances":
            return self._send(200, LIST)
        if MODE == "vuln":
            return self._send(404, b"Not found", "text/plain")
        self._send(403, b"<html><body>Access denied<HR><i>Kerio Control</i></body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
