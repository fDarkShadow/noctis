#!/usr/bin/env python3
"""WTI Camera Control mock (CVE-2025-70796). Modes: vuln, patched, honeypot (passwd for any path), other (traversal on a web server that is not WTI)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WTI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # Route on the raw request line: the ../ segments must arrive untouched.
        raw = self.requestline.split(" ")[1]
        passwd = "root:x:0:0:root:/root:/bin/sh\n"
        if MODE == "honeypot":
            self._send(200, passwd, "text/plain")
        elif raw == "/":
            title = "Index" if MODE == "other" else "WTI Camera Control"
            self._send(200, "<html><title>%s</title></html>" % title)
        elif MODE in ("vuln", "other") and raw == "/../../../../../../../../etc/passwd":
            self._send(200, passwd, "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
