#!/usr/bin/env python3
"""Cloudflare /cdn-cgi/trace mock. CFTRACE_MODE: vuln (trace reply), patched (404), echo (every path answers the trace text)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CFTRACE_MODE", "patched")
TRACE = (b"fl=123f45\nh=example.org\nip=203.0.113.7\nts=1700000000.123\nvisit_scheme=http\nuag=curl/8.0\n"
         b"colo=FRA\nsliver=none\nhttp=http/1.1\nloc=DE\ntls=off\nsni=off\nwarp=off\ngateway=off\nrbi=off\nkex=none\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo" or (MODE == "vuln" and path == "/cdn-cgi/trace"):
            return self._send(200, TRACE)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
