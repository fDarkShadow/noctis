#!/usr/bin/env python3
"""SecGate3600 authManageSet.cgi for CVE-2023-7308.

MODE: vuln (account table without a session) | patched (session required) |
catchall (the same table whatever is asked)."""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("SECGATE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    TABLE = ('<?xml version="1.0" encoding="UTF-8"?>\n<rows><page>1</page><total>1</total><records>1</records>'
             '<row id="1">\n<cell>1</cell>\n<cell>admin</cell>\n<cell>NOCTIS_DUMMY_PASSWORD</cell></row></rows>')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "catchall":
            return self._send(200, self.TABLE, "text/xml")
        if self.path != "/cgi-bin/authUser/authManageSet.cgi":
            return self._send(404, "Not found")
        kind = parse_qs(body).get("type", [""])[0]
        if MODE == "vuln" and kind == "getAllUsers":
            return self._send(200, self.TABLE, "text/xml")
        return self._send(200, "<script>top.location='/login.html';</script>")

    def do_GET(self):
        return self._send(200, "<html><body>login</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
