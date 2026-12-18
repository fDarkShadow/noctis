#!/usr/bin/env python3
"""Alpha Networks ASL-26555 mock — /APIS/returnJSON.htm serves the router JSON.

AAS_MODE:
  vuln     the JSON is served to anyone
  patched  the JSON path answers 401
  always   every request returns the same page with the JSON text (honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AAS_MODE", "patched")
JSON = '{"RETURN":"OK","USER":"admin","USERNAME":"admin","PASSWORD":"s3cret"}'
HOME = "<HTML><HEAD><TITLE>ASL-26555</TITLE></HEAD><BODY>Login</BODY></HTML>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, text, ct="text/html"):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "always":
            return self._send(200, "<HTML><HEAD><TITLE>ASL-26555</TITLE></HEAD><BODY>%s %s</BODY></HTML>" % (self.path, JSON))
        path = self.path.split("?")[0]
        if path == "/":
            return self._send(200, HOME)
        if path == "/APIS/returnJSON.htm":
            if MODE == "vuln":
                return self._send(200, JSON, "application/json")
            return self._send(401, "Unauthorized")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
