#!/usr/bin/env python3
"""Mock for CVE-2018-7171 / CVE-2018-7203 — Twonky Server contentbase traversal."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("TWONKY_MODE", "patched") == "vuln"
STATE = {"contentbase": "/media"}
ROOT = ["bin", "dev", "etc", "home", "lib", "proc", "sbin", "tmp", "usr", "var"]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        if u.path == "/rpc/get_option" and "contentbase" in q:
            self._send(200, STATE["contentbase"] + "\n")
        elif u.path == "/rpc/set_option" and "contentbase" in q:
            if VULN_MODE:
                STATE["contentbase"] = q["contentbase"][0]
                self._send(200, "contentbase=" + STATE["contentbase"] + "\n")
            else:
                self._send(403, "Forbidden")
        elif u.path == "/rpc/dir" and q.get("path") == ["/"]:
            if STATE["contentbase"].startswith("/../"):
                self._send(200, "".join("200D/%s\n" % d for d in ROOT))
            else:
                self._send(200, "200D/media\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
