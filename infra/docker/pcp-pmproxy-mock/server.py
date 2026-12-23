#!/usr/bin/env python3
"""PCP pmproxy REST mock. PMPROXY_MODE: vuln (no auth) | patched (--reqauth) | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PMPROXY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(400, '{"message":"unknown parameter","success":false}')
        if MODE != "vuln":
            return self._send(403, '{"message":"(none)","success":false}\r\n')
        if url.path == "/pmapi/store":
            name = parse_qs(url.query).get("name", [""])[0]
            return self._send(400, '{"context":497783583,"message":"%s - failed to lookup metric","success":false}\r\n' % name)
        self._send(404, '{"success":false}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
