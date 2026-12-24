#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln | vuln_old (releases before 17) | patched | catchall (200 everywhere) | other (not a Metro server)
MODE = os.environ.get("METRO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body=""):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/status" and MODE != "other":
            self._send(200, "packager-status:running")
        elif MODE == "catchall":
            self._send(200)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self._send(200)
        if MODE == "other" or self.path != "/open-url":
            return self._send(404, "Not found")
        try:
            url = json.loads(raw).get("url")
        except (ValueError, AttributeError):
            return self._send(500 if MODE == "vuln_old" else 400, "SyntaxError: Unexpected end of JSON input")
        if MODE == "vuln_old":
            return self._send(200, "OK")
        if MODE == "patched" and not str(url).startswith(("http://", "https://")):
            return self._send(400, "Invalid URL protocol")
        self._send(200)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
