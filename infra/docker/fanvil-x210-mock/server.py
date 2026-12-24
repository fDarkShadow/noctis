#!/usr/bin/env python3
"""Fanvil X210 web interface status page (CVE-2025-64055).

FANVIL_MODE: vuln (2.12.20, /cgi-bin answers anyone), patched (401 under /cgi-bin), fixed (status served but
firmware 2.12.22.2), other (another phone model), catchall (every path returns the status text).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FANVIL_MODE", "patched")


def status(model, version):
    return ("<html><table><tr><td>Model:</td><td>%s</td></tr><tr><td>Software Version:</td><td width='60%%'>%s</td></tr>"
            "</table><input type='password' name='sip_pwd'></html>" % (model, version))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, status("X210", "2.12.20"))
        elif self.path != "/cgi-bin/webconfig?page=status":
            self._send(404, "Not found")
        elif MODE == "patched":
            self._send(401, "Authorization required")
        else:
            model = "X3S" if MODE == "other" else "X210"
            self._send(200, status(model, "2.12.22.2" if MODE == "fixed" else "2.12.20"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
