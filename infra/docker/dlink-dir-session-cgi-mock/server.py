#!/usr/bin/env python3
"""D-Link DIR web interface mock (/session.cgi plaintext login).
DLD_MODE: vuln (admin accepts DLD_PASS, default empty) | patched (admin needs another password) |
acceptall (every login is accepted -> the random-password control suppresses it) | other (no session.cgi)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("DLD_MODE", "patched")
PASS = os.environ.get("DLD_PASS", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        if urlsplit(self.path).path != "/session.cgi" or MODE == "other":
            return self._send(404, "Not found", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        user = (f.get("USER") or [""])[0]
        pw = (f.get("PASSWD") or [""])[0]
        ok = MODE == "acceptall" or (MODE == "vuln" and user == "admin" and pw == PASS)
        res = "SUCCESS" if ok else "FAIL"
        self._send(200, "<?xml version=\"1.0\"?><report><RESULT>%s</RESULT><REASON></REASON></report>" % res)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
