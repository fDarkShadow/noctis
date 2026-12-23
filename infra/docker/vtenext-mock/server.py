#!/usr/bin/env python3
"""Mock of the vtenext password recovery page (CVE-2025-71457).

VTENEXT_MODE: vuln, patched, other (a different product)."""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VTENEXT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    TOKEN = "key:0123456789abcdef,1798055157;ip:fedcba9876543210,1798055157"

    def do_GET(self):
        if MODE != "other" and self.path == "/hub/rpwd.php":
            return self._send(200, "<script>VTE.CSRF.initialize('__csrf_token', '%s');</script>"
                                   '<form><input type="hidden" name="__csrf_token" value="%s"></form>' % (self.TOKEN, self.TOKEN))
        if MODE == "other":
            return self._send(200, '<form><input type="hidden" name="__csrf_token" value="abc"></form>')
        self._send(404, "Not Found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        form = dict(urllib.parse.parse_qsl(data))
        if MODE == "other" or self.path != "/hub/rpwd.php":
            return self._send(404, "Not Found")
        if form.get("__csrf_token") != self.TOKEN:
            return self._send(403, "CSRF check failed")
        if MODE == "vuln" and form.get("action") == "change_password":
            return self._send(200, "The password does not meet the safety criteria: use at least 8 characters, with no reference to User Name, Name or Last name.")
        self._send(200, "Session timed out. Please repeat the password recovery process.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
