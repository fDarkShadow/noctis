#!/usr/bin/env python3
"""ADAudit Plus login page CVE-2026-6516: vuln (build 8605), patched (8606), other product."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ADAUDIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if code != 204 and self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, '<html><head><title>ADManager Plus</title><script src="js/ADAPLogin.js?v=8000"></script></head></html>')
        if self.path != "/":
            return self._send(404, "Not Found")
        build = "8606" if MODE == "patched" else "8605"
        self._send(200, (
            '<html><head><title>ADAudit Plus</title>\n'
            '<link type="text/css" rel="stylesheet" href="assets/common-styles-auditplus.css?v=%s">\n'
            '<script type="text/javascript" src="js/ADAPLogin.js?v=%s"></script></head>\n'
            '<body><form name="login" action="j_security_check" method="post"><select id="domainName">\n'
            '<option value="ADAuditPlus Authentication">ADAuditPlus Authentication</option></select></form></body></html>') % (build, build))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
