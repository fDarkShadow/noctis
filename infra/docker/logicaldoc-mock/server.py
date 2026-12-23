#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOGICALDOC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
VERSION = os.environ.get("MOCK_VERSION") or ("9.3.0" if VULN else "9.3.1")
PRODUCT = "OtherDMS" if VARIANT == "other" else "LogicalDOC"



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def route(self):
        prefix = "/logicaldoc" if VARIANT == "context" else ""
        if self.path != prefix + "/androidstatus.jsp":
            return self._send(404, "Not found")
        self._send(200, '\n\n{"installed":true,"maintenance":false,"version":"%s","versionstring":"%s","productname":"%s","product":"%s"}\n'
                   % (VERSION[:3], VERSION + ".0", PRODUCT, PRODUCT))

    def do_GET(self): self.route()

    def do_POST(self):
        self.data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self.route()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
