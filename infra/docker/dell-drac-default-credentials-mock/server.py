#!/usr/bin/env python3
"""Dell DRAC / iDRAC web mock. DRAC_MODE: vuln (root/calvin accepted), patched (default refused),
acceptall (every login accepted), echo (success marker printed whatever is sent).
DRAC_GEN: idrac9, idrac8, idrac7 (WEBSES), idrac5, idrac4 (default idrac9)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("DRAC_MODE", "patched")
GEN = os.environ.get("DRAC_GEN", "idrac9")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        p = urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)

        def ok(pw):
            return MODE in ("acceptall", "echo") or (MODE == "vuln" and pw == "calvin")

        if GEN == "idrac9" and p == "/sysmgmt/2015/bmc/session":
            pw = (self.headers.get("Password") or "").strip('"')
            return self._send(201 if ok(pw) else 401, '{"authResult":%d}' % (0 if ok(pw) else 1), "application/json")
        if GEN == "idrac8" and p == "/data/login":
            pw = (f.get("password") or [""])[0]
            return self._send(200, "<?xml version='1.0'?><root><status>ok</status><authResult>%d</authResult></root>" % (0 if ok(pw) else 1), "text/xml")
        if GEN == "idrac7" and p == "/Applications/dellUI/RPC/WEBSES/create.asp":
            pw = (f.get("WEBVAR_PASSWORD") or [""])[0]
            return self._send(200, "var x = { 'USERNAME' : 'root', 'PRIV' : 4 };" if ok(pw) else "var x = { 'USERNAME' : '' };")
        if GEN == "idrac5" and p == "/cgi-bin/webcgi/login":
            pw = (f.get("password") or [""])[0]
            return self._send(200, "<RC>0x0</RC>" if ok(pw) else "<RC>0x140004</RC>", "text/xml")
        if GEN == "idrac4" and p == "/cgi/login":
            pw = (f.get("hash") or [""])[0]
            return self._send(200, '<script>top.location.replace("/cgi/main");</script>' if ok(pw) else "<html>Login failed</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
