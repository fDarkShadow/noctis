#!/usr/bin/env python3
"""Data Center Expert. vuln: /plugins forwards to Host (<=8.3); patched: 9.0; catchall: every path answers an SMTP greeting."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DCE_MODE", "patched")
SMTP = "220 dce.example.com ESMTP Sendmail 8.14.4/8.14.4\r\n501 5.0.0 Invalid domain name\r\n221 2.0.0 closing connection\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/isxg/v1/internal/server":
            return self._send(200, '{"isxcMacAddress":"00:00:5E:00:53:01"}')
        return self._send(404, "Not found", "text/html")

    def do_EHLO(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        smtp = self.headers.get("Host") == "127.0.0.1:25"
        if smtp and (MODE == "catchall" or (MODE == "vuln" and self.path == "/plugins")):
            return self._send(200, SMTP, "text/plain")
        return self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
