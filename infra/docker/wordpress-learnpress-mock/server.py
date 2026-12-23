#!/usr/bin/env python3
"""LearnPress mock for CVE-2026-13765.
Modes (LEARNPRESS_MODE): vuln (4.4.1), noroute (4.4.1 with the REST route unreachable),
patched (4.4.2), other (not WordPress)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LEARNPRESS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and self.path == "/wp-content/plugins/learnpress/readme.txt":
            version = "4.4.2" if MODE == "patched" else "4.4.1"
            self._send(200, "=== LearnPress - WordPress LMS Plugin for Create and Sell Online Courses ===\n"
                            "Stable tag: %s\n" % version, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE in ("vuln", "patched") and self.path == "/wp-json/lp/v1/users/check-answer":
            message = ("Call to a member function is_no_required_enroll() on false" if MODE == "vuln"
                       else "Exception::__construct(): Argument #2 ($code) must be of type int, string given")
            self._send(200, '{"status":"error","message":"%s"}' % message, "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
