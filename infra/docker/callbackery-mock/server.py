#!/usr/bin/env python3
"""CallBackery /doc mock (CVE-2026-118988). Replies follow the real 0.56.6 / 0.63.1 plugin.

CALLBACKERY_MODE  vuln | patched | catchall (every /doc path returns the corelist page) | other"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CALLBACKERY_MODE", "patched")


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
        index = "<title>CallBackery::Index - Application Builder Toolkit</title>"
        leak = "<p>corelist - a commandline frontend to Module::CoreList</p>"
        if MODE == "other":
            self._send(404, "Not found", "text/html")
        elif self.path == "/doc/CallBackery::Index":
            self._send(200, index, "text/html")
        elif MODE == "catchall" and self.path.startswith("/doc/"):
            self._send(200, leak, "text/html")
        elif MODE == "vuln" and self.path.startswith("/doc/..::") and self.path.endswith("::usr::bin::corelist"):
            self._send(200, leak, "text/html")
        elif MODE == "vuln" and self.path.startswith("/doc/"):
            self.send_response(302)
            self.send_header("Location", "http://search.cpan.org/perldoc")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(404, "Page Not Found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
